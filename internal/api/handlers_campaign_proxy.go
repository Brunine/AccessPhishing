package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"phishforge/internal/aitmproxy"
	"phishforge/internal/audit"
	"phishforge/internal/auth"
	"phishforge/internal/campaign"
	"phishforge/internal/domain"
	"phishforge/internal/events"
	"phishforge/internal/httpx"
	"phishforge/internal/profiles"
)

// Capture implements aitmproxy.CaptureSink. It routes one in-process AiTM proxy
// capture event through the SAME names-only ingest path the external engine
// reporter uses (ingestCapture -> sanitizeEnginePayload strips values; the
// launch-time profile checksum/version are stamped), tagged source="proxy". The
// proxy therefore cannot widen the capture boundary. Best-effort, like the
// public tracking path: an unattributable capture (stale token, rejected
// transition) is dropped, never surfaced to the victim's connection.
func (s *Server) Capture(ctx context.Context, kind, token string, payload, provenance map[string]any, ts time.Time) {
	var evType events.Type
	switch kind {
	case aitmproxy.KindCreds:
		evType = events.TypeCreds
	case aitmproxy.KindSession:
		evType = events.TypeSessionHijacked
	default:
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = s.ingestCapture(ctx, evType, token, ts, raw, "proxy", provenance)
}

// --- M5 Phase 1 AiTM proxy lifecycle (operator, tenant-scoped, audited) ----

// startCampaignProxy compiles the campaign's bound application profile and
// brings up an in-process reverse proxy on a port from the configured range.
// Fail closed: the campaign must be bound to an authorized engagement and to a
// runtime-supported profile (mirroring the launch gate — 403/409 engagement,
// 409 missing profile, 409/501 unsupported auth/MFA method).
//
// Optional body (M12 Phase F): {"expose_host": "..."} additionally serves the
// proxy through the shared public HTTPS front. The hostname must normalize
// (SNI-safe, no wildcard/IP) AND be (or be a subdomain of) a tenant-owned
// verified/authorized/active inventory domain; a certificate or front-bind
// failure rolls the whole start back — nothing is left running (ADR-0004).
func (s *Server) startCampaignProxy(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if s.aitm == nil {
		httpx.Problem(w, r, http.StatusServiceUnavailable, "unavailable", "AiTM proxy runtime is not configured")
		return
	}

	// Optional exposure request. An absent body keeps the classic
	// localhost-only start.
	var req struct {
		ExposeHost string `json:"expose_host"`
	}
	if r.ContentLength > 0 {
		if !decode(w, r, &req) {
			return
		}
	}
	exposeHost := ""
	if h := strings.TrimSpace(req.ExposeHost); h != "" {
		host, err := aitmproxy.NormalizeHostname(h)
		if err != nil {
			httpx.Problem(w, r, http.StatusBadRequest, "bad request", "invalid expose_host: "+err.Error())
			return
		}
		exposeHost = host
	}

	// Public-exposure gate (M12 Phase F): a hostname may only be served when
	// the front is configured AND the name is (or is a subdomain of) a
	// tenant-owned inventory domain whose status permits use. Fail closed:
	// anything else is refused before a listener exists.
	if exposeHost != "" {
		if s.aitmFront == nil {
			httpx.Problem(w, r, http.StatusBadRequest, "bad request", "public HTTPS front is not configured")
			return
		}
		allowed, err := s.exposeHostAllowed(r.Context(), p.TenantID, exposeHost)
		if err != nil {
			httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "check exposure hostname")
			return
		}
		if !allowed {
			httpx.Problem(w, r, http.StatusBadRequest, "bad request",
				"expose_host is not a verified domain in this tenant's inventory: "+exposeHost)
			return
		}
	}

	// M14c: the gates from here (engagement, binding, profile load,
	// InstantiateFlow, compile+stamp, clone generation) are shared verbatim with
	// the reload path — every failure is already written as its problem
	// response, and the built instance has no listener behind it yet.
	inst, prof, ok := s.buildProxyInstance(w, r, p, id, s.cloneDir)
	if !ok {
		return
	}

	state, err := s.aitm.StartWithOptions(r.Context(), id.String(), inst, aitmproxy.StartOptions{ExposeHost: exposeHost})
	switch {
	case errors.Is(err, aitmproxy.ErrAlreadyRunning):
		inst.Cleanup()
		httpx.Problem(w, r, http.StatusConflict, "conflict", "a proxy is already running for this campaign")
		return
	case errors.Is(err, aitmproxy.ErrNoPort):
		inst.Cleanup()
		httpx.Problem(w, r, http.StatusServiceUnavailable, "unavailable", "no free proxy port in the configured range")
		return
	case errors.Is(err, aitmproxy.ErrFrontDisabled):
		inst.Cleanup()
		httpx.Problem(w, r, http.StatusBadRequest, "bad request", "public HTTPS front is not configured")
		return
	case errors.Is(err, aitmproxy.ErrExposeCert):
		inst.Cleanup()
		httpx.Problem(w, r, http.StatusBadGateway, "bad gateway", err.Error())
		return
	case errors.Is(err, aitmproxy.ErrFrontBind):
		inst.Cleanup()
		httpx.Problem(w, r, http.StatusServiceUnavailable, "unavailable", "public HTTPS front failed to bind: "+err.Error())
		return
	case err != nil:
		inst.Cleanup()
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "start proxy")
		return
	}

	meta := map[string]any{"profile_id": prof.ID.String(), "port": state.Port, "upstream": state.Upstream, "clone_snapshot_hash": state.CloneSnapshotHash}
	if state.ExposedHost != "" {
		meta["exposed_host"] = state.ExposedHost
		meta["front_addr"] = state.FrontAddr
	}
	if err := audit.Write(r.Context(), s.pool, audit.Entry{
		TenantID: p.TenantID, ActorID: p.UserID, ActorEmail: p.Email,
		Action: "campaign.proxy.start", TargetType: "campaign", TargetID: id.String(),
		Metadata: meta,
	}); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "audit write")
		return
	}
	httpx.JSON(w, http.StatusOK, state)
}

// stopCampaignProxy tears down the campaign's running proxy and frees its port.
func (s *Server) stopCampaignProxy(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if s.aitm == nil {
		httpx.Problem(w, r, http.StatusServiceUnavailable, "unavailable", "AiTM proxy runtime is not configured")
		return
	}
	// Tenant-scope the action: only a campaign in the caller's tenant can be
	// stopped (prevents cross-tenant teardown by campaign id).
	if _, err := s.campaigns.GetByID(r.Context(), s.pool, p.TenantID, id); err != nil {
		if errors.Is(err, campaign.ErrNotFound) {
			httpx.Problem(w, r, http.StatusNotFound, "not found", "campaign not found")
			return
		}
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load campaign")
		return
	}

	if err := s.aitm.Stop(r.Context(), id.String()); err != nil {
		if errors.Is(err, aitmproxy.ErrNotRunning) {
			httpx.Problem(w, r, http.StatusConflict, "conflict", "no proxy is running for this campaign")
			return
		}
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "stop proxy")
		return
	}
	if err := audit.Write(r.Context(), s.pool, audit.Entry{
		TenantID: p.TenantID, ActorID: p.UserID, ActorEmail: p.Email,
		Action: "campaign.proxy.stop", TargetType: "campaign", TargetID: id.String(),
	}); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "audit write")
		return
	}
	httpx.JSON(w, http.StatusOK, aitmproxy.RunState{Running: false})
}

// proxyStatus reports the running state of a campaign's proxy (read-only, not
// audited — mirrors the other read endpoints).
//
// M14c stale detection: when a proxy is live, the handler loads the campaign's
// bound profile and compares its checksum/version against the running
// instance's stamp. A difference (spec edited, version bumped, or the bound
// profile replaced in place after an unbind/rebind) sets profile_stale — the
// proxy keeps serving the frozen snapshot until an operator reloads. Read-only
// and cheap (one indexed lookup); it never changes what is served.
type proxyStatusBody struct {
	aitmproxy.RunState
	ProfileStale bool `json:"profile_stale"`
}

func (s *Server) proxyStatus(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if _, err := s.campaigns.GetByID(r.Context(), s.pool, p.TenantID, id); err != nil {
		if errors.Is(err, campaign.ErrNotFound) {
			httpx.Problem(w, r, http.StatusNotFound, "not found", "campaign not found")
			return
		}
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load campaign")
		return
	}
	if s.aitm == nil {
		httpx.JSON(w, http.StatusOK, aitmproxy.RunState{Running: false})
		return
	}
	state, live := s.aitm.Status(id.String())
	if !live {
		httpx.JSON(w, http.StatusOK, aitmproxy.RunState{Running: false})
		return
	}
	out := proxyStatusBody{RunState: state}
	// Stale check: drift in either the bound profile's canonical checksum or
	// its monotonic version marks the running snapshot stale. A profile that
	// vanished (ErrNotFound) leaves the flag at the safe default — the proxy
	// is already serving the frozen snapshot either way.
	if profileID, err := s.campaigns.AppProfileBindingByID(r.Context(), s.pool, p.TenantID, id); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "resolve profile binding")
		return
	} else if profileID != nil {
		if prof, err := s.appProfiles.GetByID(r.Context(), s.pool, p.TenantID, *profileID); err != nil {
			if !errors.Is(err, profiles.ErrNotFound) {
				httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load profile")
				return
			}
		} else if prof.Checksum != state.ProfileChecksum || prof.Version != state.ProfileVersion {
			out.ProfileStale = true
		}
	}
	httpx.JSON(w, http.StatusOK, out)
}

// profileStamp builds the aitmproxy profile snapshot marker (M14c) from the
// app_profiles row a proxy instance was compiled from.
func profileStamp(p profiles.Profile) aitmproxy.ProfileStamp {
	return aitmproxy.ProfileStamp{ID: p.ID.String(), Version: p.Version, Checksum: p.Checksum}
}

// buildProxyInstance resolves the campaign's bound profile through the exact
// start-path gates and compiles it into a servable instance WITHOUT touching
// any listener (M14c): engagement gate, exposure gate (caller-side), binding
// lookup, profile load, InstantiateFlow gate, compile + stamp, clone generation
// into the given baseDir. Every error is already written as its problem
// response (403/409/501/502/503 — the same mapping as start); ok is false then.
// The caller owns inst.Cleanup() whenever the instance is not handed to the
// manager (already-running, no port, reload aborted) or IS replaced by a later
// swap (the manager retires the old instance).
func (s *Server) buildProxyInstance(w http.ResponseWriter, r *http.Request, p auth.Principal, id uuid.UUID, cloneBaseDir string) (*aitmproxy.Instance, profiles.Profile, bool) {
	camp, err := s.campaigns.GetByID(r.Context(), s.pool, p.TenantID, id)
	if err != nil {
		if errors.Is(err, campaign.ErrNotFound) {
			httpx.Problem(w, r, http.StatusNotFound, "not found", "campaign not found")
			return nil, profiles.Profile{}, false
		}
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load campaign")
		return nil, profiles.Profile{}, false
	}

	// Engagement authorization gate: a proxy may only run for a campaign bound to
	// an authorized, unexpired engagement (403 unbound/unauthorized, 409 expired/
	// terminated). Checked before resolving the profile.
	if !s.checkEngagementGate(w, r, s.pool, p.TenantID, camp) {
		return nil, profiles.Profile{}, false
	}

	profileID, err := s.campaigns.AppProfileBindingByID(r.Context(), s.pool, p.TenantID, id)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "resolve profile binding")
		return nil, profiles.Profile{}, false
	}
	if profileID == nil {
		httpx.Problem(w, r, http.StatusConflict, "conflict",
			"campaign has no bound application profile; launch it with app_profile_id first")
		return nil, profiles.Profile{}, false
	}
	prof, err := s.appProfiles.GetByID(r.Context(), s.pool, p.TenantID, *profileID)
	if errors.Is(err, profiles.ErrNotFound) {
		httpx.Problem(w, r, http.StatusConflict, "conflict", "bound application profile no longer exists")
		return nil, profiles.Profile{}, false
	}
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load profile")
		return nil, profiles.Profile{}, false
	}

	// Runtime instantiation gate (M10b): reserved auth/MFA methods are storable
	// but not servable. Same 409/501 mapping as launch.
	if err := profiles.InstantiateFlowJSON(prof.Spec); err != nil {
		switch {
		case errors.Is(err, profiles.ErrAuthMethodUnsupported):
			httpx.Problem(w, r, http.StatusConflict, "conflict",
				profiles.CodeAuthMethodUnsupported+": profile auth method is not supported at runtime (form/basic only)")
		case errors.Is(err, profiles.ErrMFAMethodUnsupported):
			httpx.Problem(w, r, http.StatusNotImplemented, "not implemented",
				profiles.CodeMFAMethodUnsupported+": profile MFA mode is not supported at runtime (none/totp_field only)")
		default:
			httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "instantiate profile")
		}
		return nil, profiles.Profile{}, false
	}

	var spec map[string]any
	if err := json.Unmarshal(prof.Spec, &spec); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "decode profile spec")
		return nil, profiles.Profile{}, false
	}
	inst, err := aitmproxy.NewInstance(spec, s, nil, s.PublicTrackingHandler(), profileStamp(prof))
	if err != nil {
		httpx.Problem(w, r, http.StatusConflict, "conflict", "profile could not be compiled for serving: "+err.Error())
		return nil, profiles.Profile{}, false
	}

	// Phase 2: generate the login-page clone BEFORE binding a listener. This runs
	// only after the profile checksum/InstantiateFlow gate above. A reserved
	// clone strategy (llm_assisted) -> 501; an upstream fetch failure -> fail
	// closed (502), with no listener left serving a placeholder.
	if err := inst.GenerateClone(r.Context(), s.cloneHTTP, cloneBaseDir, id.String()); err != nil {
		switch {
		case errors.Is(err, aitmproxy.ErrCloneStrategyUnsupported):
			httpx.Problem(w, r, http.StatusNotImplemented, "not implemented",
				"CLONE-STRATEGY-UNSUPPORTED: clone_strategy is not supported at runtime (mirror/template only)")
		case errors.Is(err, aitmproxy.ErrUpstreamFetch):
			httpx.Problem(w, r, http.StatusBadGateway, "bad gateway",
				"could not fetch the upstream login page to clone: "+err.Error())
		default:
			httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "generate clone")
		}
		return nil, profiles.Profile{}, false
	}
	return inst, prof, true
}

// reloadCampaignProxy swaps the campaign's live proxy instance for one built
// from the campaign's CURRENT bound profile (M14c, ADR-0001 closure): the new
// instance goes through the exact start-path gates (engagement, binding,
// InstantiateFlow, compile, clone — fail closed on any of them with the same
// status mapping as start) BEFORE the live proxy is touched, then the manager
// atomically swaps the serving handler under the SAME listener — port, front
// route and exposure are preserved byte-for-byte (changing exposure stays a
// stop + start decision). No proxy running -> 409. Audited
// campaign.proxy.reload with the old/new profile stamps + the new build's
// port/upstream/clone snapshot. NEVER fires automatically on profile update:
// reload is an explicit operator action preserving the audit trail and the
// frozen-checksum forensic story.
func (s *Server) reloadCampaignProxy(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if s.aitm == nil {
		httpx.Problem(w, r, http.StatusServiceUnavailable, "unavailable", "AiTM proxy runtime is not configured")
		return
	}

	// Gate ordering mirrors start: a foreign/unknown campaign is 404 before the
	// running-proxy check (409), and the engagement/profile gates run before
	// any build work. The Status stamp doubles as the audit's old snapshot.
	if _, err := s.campaigns.GetByID(r.Context(), s.pool, p.TenantID, id); err != nil {
		if errors.Is(err, campaign.ErrNotFound) {
			httpx.Problem(w, r, http.StatusNotFound, "not found", "campaign not found")
			return
		}
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load campaign")
		return
	}
	state, ok := s.aitm.Status(id.String())
	if !ok {
		httpx.Problem(w, r, http.StatusConflict, "conflict", "no proxy is running for this campaign")
		return
	}
	oldChecksum, oldVersion := state.ProfileChecksum, state.ProfileVersion

	// Build the replacement out-of-band into the reload staging base dir — the
	// LIVE instance serves its clone from <cloneDir>/<campaign>, so the new
	// clone must not clobber it before the swap. Dir naming is invisible to
	// victims; the swap's Cleanup of the old instance retires the live dir.
	newInst, prof, ok := s.buildProxyInstance(w, r, p, id, s.cloneDir+"-reload")
	if !ok {
		return
	}

	newState, err := s.aitm.Reload(r.Context(), id.String(), newInst)
	if err != nil {
		newInst.Cleanup()
		switch {
		case errors.Is(err, aitmproxy.ErrNotRunning):
			// Lost a race with a concurrent stop — same 409 as the pre-check.
			httpx.Problem(w, r, http.StatusConflict, "conflict", "no proxy is running for this campaign")
		default:
			httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "reload proxy")
		}
		return
	}

	meta := map[string]any{
		"old":                 map[string]any{"profile_checksum": oldChecksum, "profile_version": oldVersion},
		"new":                 map[string]any{"profile_checksum": prof.Checksum, "profile_version": prof.Version},
		"profile_id":          prof.ID.String(),
		"port":                newState.Port,
		"upstream":            newState.Upstream,
		"clone_snapshot_hash": newState.CloneSnapshotHash,
	}
	if err := audit.Write(r.Context(), s.pool, audit.Entry{
		TenantID: p.TenantID, ActorID: p.UserID, ActorEmail: p.Email,
		Action: "campaign.proxy.reload", TargetType: "campaign", TargetID: id.String(),
		Metadata: meta,
	}); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "audit write")
		return
	}
	httpx.JSON(w, http.StatusOK, newState)
}

// exposeHostAllowed reports whether host may be publicly exposed: it must be
// (or be a subdomain of) a domain in the tenant's inventory whose status
// permits use (verified/authorized/active). The walk strips leading labels so
// login.acme.com matches an authorized acme.com entry; the first EXISTING
// entry decides — an unusable status fails closed even when a parent would be
// usable. Any other lookup error aborts (fail closed).
func (s *Server) exposeHostAllowed(ctx context.Context, tenantID uuid.UUID, host string) (bool, error) {
	labels := strings.Split(host, ".")
	for i := range labels {
		name := strings.Join(labels[i:], ".")
		d, err := s.domains.GetByName(ctx, s.pool, tenantID, name)
		if errors.Is(err, domain.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		switch d.Status {
		case domain.StatusVerified, domain.StatusAuthorized, domain.StatusActive:
			return true, nil
		}
		return false, nil
	}
	return false, nil
}
