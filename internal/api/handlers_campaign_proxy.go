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

	camp, err := s.campaigns.GetByID(r.Context(), s.pool, p.TenantID, id)
	if errors.Is(err, campaign.ErrNotFound) {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "campaign not found")
		return
	}
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load campaign")
		return
	}

	// Engagement authorization gate: a proxy may only run for a campaign bound to
	// an authorized, unexpired engagement (403 unbound/unauthorized, 409 expired/
	// terminated). Checked before resolving the profile.
	if !s.checkEngagementGate(w, r, s.pool, p.TenantID, camp) {
		return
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

	profileID, err := s.campaigns.AppProfileBindingByID(r.Context(), s.pool, p.TenantID, id)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "resolve profile binding")
		return
	}
	if profileID == nil {
		httpx.Problem(w, r, http.StatusConflict, "conflict",
			"campaign has no bound application profile; launch it with app_profile_id first")
		return
	}
	prof, err := s.appProfiles.GetByID(r.Context(), s.pool, p.TenantID, *profileID)
	if errors.Is(err, profiles.ErrNotFound) {
		httpx.Problem(w, r, http.StatusConflict, "conflict", "bound application profile no longer exists")
		return
	}
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load profile")
		return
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
		return
	}

	// Compile the stored canonical spec into a servable instance (fail closed on
	// any structural surprise).
	var spec map[string]any
	if err := json.Unmarshal(prof.Spec, &spec); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "decode profile spec")
		return
	}
	// M14b: mount the public tracking routes (/t/, /px/) on the proxy host too,
	// so victim-facing links can point at the same origin victims visit. The
	// handler carries the same per-IP rate limit as the panel-host group.
	inst, err := aitmproxy.NewInstance(spec, s, nil, s.PublicTrackingHandler(),
		aitmproxy.ProfileStamp{ID: prof.ID.String(), Version: prof.Version, Checksum: prof.Checksum})
	if err != nil {
		httpx.Problem(w, r, http.StatusConflict, "conflict", "profile could not be compiled for serving: "+err.Error())
		return
	}

	// Phase 2: generate the login-page clone BEFORE binding a listener. This runs
	// only after the profile checksum/InstantiateFlow gate above. A reserved
	// clone strategy (llm_assisted) -> 501; an upstream fetch failure -> fail
	// closed (502), with no listener left serving a placeholder.
	if err := inst.GenerateClone(r.Context(), s.cloneHTTP, s.cloneDir, id.String()); err != nil {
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

	meta := map[string]any{"profile_id": profileID.String(), "port": state.Port, "upstream": state.Upstream, "clone_snapshot_hash": state.CloneSnapshotHash}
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
	state, _ := s.aitm.Status(id.String())
	httpx.JSON(w, http.StatusOK, state)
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
