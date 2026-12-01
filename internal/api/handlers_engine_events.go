package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"phishforge/internal/capturevault"
	"phishforge/internal/contact"
	"phishforge/internal/enginerepo"
	"phishforge/internal/events"
	"phishforge/internal/httpx"
	"phishforge/internal/recipient"
	"phishforge/internal/tenant"
)

// newEngineCallbackToken mints a per-run bearer token and its SHA-256 hex
// hash. The plaintext token lives only in the engine process env; the
// orchestrator persists only the hash.
func newEngineCallbackToken() (token, hash string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	token = hex.EncodeToString(buf)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

// engineEventIn is the ingest body posted by an engine proxy.
type engineEventIn struct {
	Type       string          `json:"type"`
	Token      string          `json:"token"` // the victim's _pft value
	OccurredAt *time.Time      `json:"occurred_at,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
}

// proxyEventWire is one element of the batched wire format posted by the
// engineproxy reporter (internal/engineproxy Event).
type proxyEventWire struct {
	EngineID string         `json:"engine_id"`
	Token    string         `json:"recipient_token"`
	Kind     string         `json:"kind"` // "creds" | "session"
	Payload  map[string]any `json:"payload"`
	TS       time.Time      `json:"ts"`
}

// proxyBatchWire is the batched envelope: {"events":[...]}.
type proxyBatchWire struct {
	Events []proxyEventWire `json:"events"`
}

// engineEventResult is the per-item outcome in a batch response.
type engineEventResult struct {
	Index  int    `json:"index"`
	Status string `json:"status"` // accepted | unknown_token | invalid | conflict
	Detail string `json:"detail,omitempty"`
}

// engineEvents is the capture-only ingest endpoint engines call with the
// per-run bearer token. It accepts ONLY credential/session capture events;
// lifecycle events (sent/delivered/opened/clicked) remain the orchestrator's
// exclusive domain via the tracking routes.
//
// Wire format: the engineproxy reporter posts a batched envelope
// {"events":[{engine_id, recipient_token, kind, payload, ts}, ...]}.
// A legacy single {type, token, occurred_at, payload} object is also accepted.
//
// The proxy retries the WHOLE batch on any non-2xx, so per-event problems are
// reported in the response body with HTTP 200 — only authentication and
// request-format failures produce error status codes.
//
// Capture-only boundary: raw captured VALUES are never persisted. The
// orchestrator reduces the payload to field/cookie NAMES before Append.
func (s *Server) engineEvents(w http.ResponseWriter, r *http.Request) {
	authz := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(authz, prefix) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="engine-events"`)
		httpx.Problem(w, r, http.StatusUnauthorized, "unauthorized", "missing bearer token")
		return
	}
	presented := strings.TrimSpace(strings.TrimPrefix(authz, prefix))
	if presented == "" {
		httpx.Problem(w, r, http.StatusUnauthorized, "unauthorized", "missing bearer token")
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "engine not found")
		return
	}
	storedHash, err := s.engineRepo.CallbackHashByID(r.Context(), s.pool, id)
	if errors.Is(err, enginerepo.ErrNotFound) {
		// Same response whether the engine is unknown or simply not running:
		// never reveal which.
		httpx.Problem(w, r, http.StatusUnauthorized, "unauthorized", "invalid token")
		return
	}
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load engine token")
		return
	}
	sum := sha256.Sum256([]byte(presented))
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(storedHash)) != 1 {
		httpx.Problem(w, r, http.StatusUnauthorized, "unauthorized", "invalid token")
		return
	}

	// Dual-format decode: batch envelope first, legacy single object second.
	body, err := readBodyCapped(w, r, 1<<20)
	if err != nil {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request", "read body")
		return
	}
	var batch proxyBatchWire
	if err := json.Unmarshal(body, &batch); err == nil && len(batch.Events) > 0 {
		results := make([]engineEventResult, 0, len(batch.Events))
		accepted := 0
		for i, pe := range batch.Events {
			rawPayload, perr := json.Marshal(pe.Payload)
			if perr != nil {
				rawPayload = []byte("null")
			}
			st, detail := s.ingestCapture(r.Context(), evTypeFromProxyKind(pe.Kind), pe.Token, pe.TS, rawPayload, "engine", nil)
			if st == "accepted" {
				accepted++
			}
			results = append(results, engineEventResult{Index: i, Status: st, Detail: detail})
		}
		httpx.JSON(w, http.StatusOK, map[string]any{
			"accepted": accepted,
			"results":  results,
		})
		return
	}

	// Legacy single-event shape.
	var in engineEventIn
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request", "body is neither a batch envelope nor a single event")
		return
	}
	st, detail := s.ingestCapture(r.Context(), events.Type(in.Type), in.Token, orNow(in.OccurredAt), in.Payload, "engine", nil)
	if st != "accepted" {
		code := http.StatusBadRequest
		switch st {
		case "conflict":
			code = http.StatusConflict
		case "unknown_token":
		case "vault_error":
			// The names-only event was recorded but the encrypted vault write
			// failed (M12): a server-side problem, not a malformed request.
			code = http.StatusInternalServerError
		}
		httpx.Problem(w, r, code, "invalid request", detail)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// evTypeFromProxyKind maps the proxy's event kinds to orchestrator event
// types. Unknown kinds return "" and are reported per-item, never batch-wide.
func evTypeFromProxyKind(kind string) events.Type {
	switch kind {
	case "creds":
		return events.TypeCreds
	case "session":
		return events.TypeSessionHijacked
	default:
		return ""
	}
}

func orNow(t *time.Time) time.Time {
	if t != nil {
		return *t
	}
	return time.Time{} // zero => events.Append applies now()
}

// ingestCapture processes one capture event end-to-end and returns a per-item
// status. It never writes HTTP responses; batch and legacy callers translate
// statuses differently. source attributes the event ("engine" for the external
// engine reporter, "proxy" for the in-process AiTM proxy); it is recorded in the
// event metadata but never widens the names-only boundary (sanitizeEnginePayload
// is applied regardless of source). provenance carries proxy-authored, non-victim
// metadata (e.g. clone_snapshot_hash) merged AFTER sanitization — never derived
// from the request body, so it cannot leak captured values. ctx carries
// cancellation/deadline only.
func (s *Server) ingestCapture(ctx context.Context, evType events.Type, token string, occurredAt time.Time, payload json.RawMessage, source string, provenance map[string]any) (status, detail string) {
	if evType == "" || (evType != events.TypeCreds && evType != events.TypeSessionHijacked) {
		return "invalid", "kind must be creds or session (capture-only)"
	}
	if token == "" {
		return "invalid", "recipient_token is required"
	}

	rec, err := s.recipients.GetByToken(ctx, s.pool, token)
	if errors.Is(err, recipient.ErrNotFound) {
		// Per-item soft-fail: the caller cannot fix a stale token and must not
		// be made to retry the batch forever.
		return "unknown_token", "unknown recipient token"
	}
	if err != nil {
		return "error", "resolve recipient"
	}

	// Integrity check: the recipient's contact must still exist in the
	// recipient's tenant (defense against stale snapshots).
	if rec.ContactID != uuid.Nil {
		if _, err := s.contacts.GetByID(ctx, s.pool, rec.TenantID, rec.ContactID); err != nil {
			if errors.Is(err, contact.ErrNotFound) {
				return "unknown_token", "recipient contact no longer exists"
			}
			return "error", "resolve contact"
		}
	}

	raw := payload
	meta, err := sanitizeEnginePayload(evType, raw)
	if err != nil {
		return "invalid", err.Error()
	}
	if source == "" {
		source = "engine"
	}
	meta["source"] = source
	// Merge proxy-authored provenance (e.g. clone_snapshot_hash). These are
	// constants set by the proxy, not victim data; they never overwrite the
	// reserved source/profile_* keys.
	for k, v := range provenance {
		if k == "source" {
			continue
		}
		meta[k] = v
	}

	// M12 vault gate (ADR-0003): the tenant's capture policy decides whether
	// this capture is ALSO stored AES-256-GCM-encrypted in the capture vault.
	// Resolved per capture, so a policy change takes effect on the next
	// capture without restarting any proxy or engine. Fail closed: if the
	// policy cannot be determined, the vaulting requirement is unknown and the
	// capture is not recorded at all (no names-only fallback).
	pol, perr := s.tenants.GetPolicy(ctx, s.pool, rec.TenantID)
	if perr != nil {
		return "error", "resolve tenant policy"
	}
	fullCapture := pol.Capture == tenant.FullCapture

	// Forensic stamp (M10b ruling 3): copy the campaign's launch-time profile
	// checksum + version onto every creds / session_hijacked event. Frozen at
	// launch, so a later profile import never changes an in-flight campaign's
	// stamp. Best-effort: a campaign launched without a bound profile has no
	// stamp and the keys are simply absent.
	if cs, ver, perr := s.campaigns.ProfileStampByCampaignID(ctx, s.pool, rec.CampaignID); perr == nil {
		if cs != nil {
			meta["profile_checksum"] = *cs
		}
		if ver != nil {
			meta["profile_version"] = *ver
		}
	}

	// The vault shadow is prepared BEFORE the event insert: the events table
	// is append-only (migration 0001), so metadata.vaulted=true must be part
	// of the event's INSERT — it can never be added by a post-hoc UPDATE.
	// When a shadow exists it commits in the SAME transaction as the event
	// (AppendWithSidecar), so vaulted=true lands only together with a durable
	// vault row.
	var (
		shadow       *capturevault.Row
		vaultFailure error
	)
	if fullCapture {
		shadow, vaultFailure = s.prepareVaultShadow(rec, evType, raw)
		if shadow != nil {
			meta["vaulted"] = true
		}
	}
	ev := events.NewEvent{
		TenantID:   rec.TenantID,
		CampaignID: rec.CampaignID,
		ContactID:  rec.ContactID,
		Type:       evType,
		Metadata:   meta,
	}
	if !occurredAt.IsZero() {
		ev.OccurredAt = occurredAt
	}

	if shadow != nil {
		_, err := s.events.AppendWithSidecar(ctx, ev, func(ctx context.Context, tx pgx.Tx, sev events.Event) error {
			row := *shadow
			row.EventID = sev.ID
			row.CapturedAt = sev.OccurredAt
			return s.vaults.Insert(ctx, tx, row)
		})
		switch {
		case err == nil:
			return "accepted", ""
		case errors.Is(err, events.ErrInvalidTransition):
			return "conflict", "event not allowed from the target's current state"
		default:
			// The whole transaction (event + vault row) rolled back. The
			// names-only event must still stand per the 0.21.0 contract:
			// re-append it WITHOUT the vault flag and report the failed
			// vault write per item, so nothing pretends the full capture
			// was secured. (Engine re-ingest is at-least-once; a retried
			// batch dedupes vault rows via UNIQUE(event_id, kind) but may
			// append a second names-only event — the same trade-off the
			// plain retry path already has.)
			slog.Warn("capture-vault write failed", "tenant_id", rec.TenantID, "err", err)
			fb := ev
			fb.Metadata = maps.Clone(meta)
			delete(fb.Metadata, "vaulted")
			if _, aerr := s.events.Append(ctx, fb); aerr != nil {
				if errors.Is(aerr, events.ErrInvalidTransition) {
					return "conflict", "event not allowed from the target's current state"
				}
				return "error", "append event"
			}
			return "vault_error", "capture-vault write failed"
		}
	}
	if vaultFailure != nil {
		slog.Warn("capture-vault write failed", "tenant_id", rec.TenantID, "err", vaultFailure)
	}

	_, err = s.events.Append(ctx, ev)
	if err != nil {
		if errors.Is(err, events.ErrInvalidTransition) {
			return "conflict", "event not allowed from the target's current state"
		}
		return "error", "append event"
	}
	if vaultFailure != nil {
		return "vault_error", "capture-vault write failed"
	}
	return "accepted", ""
}

// prepareVaultShadow builds the encrypted capture-vault shadow row for a
// full_capture tenant (M12, ADR-0003). The payload sealed is the RAW
// (pre-sanitization) ingest payload — the exact bytes the source sent. It
// returns (nil, nil) when there is nothing to vault (empty payload): the
// event is then a plain names-only append without a vaulted flag. A nil
// cipher or an encryption failure returns (nil, err) — fail closed: without
// the master key the platform must not pretend a capture was secured, and
// nothing is stored in the vault.
func (s *Server) prepareVaultShadow(rec recipient.Recipient, evType events.Type, raw json.RawMessage) (*capturevault.Row, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if s.cipher == nil {
		return nil, errors.New("capture-vault: cipher not configured")
	}
	kind := capturevault.KindCreds
	if evType == events.TypeSessionHijacked {
		kind = capturevault.KindSession
	}
	enc, err := s.cipher.Encrypt(rec.TenantID, trimmed)
	if err != nil {
		return nil, fmt.Errorf("capture-vault: encrypt: %w", err)
	}
	return &capturevault.Row{
		TenantID:    rec.TenantID,
		CampaignID:  rec.CampaignID,
		RecipientID: rec.ID,
		Kind:        kind,
		PayloadEnc:  enc,
	}, nil
}

// readBodyCapped reads the request body up to limit bytes.
func readBodyCapped(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
}

// sanitizeEnginePayload enforces the capture-only boundary. Captured values
// never reach the events table; only NAMES (form fields, cookie names, token
// names) and a non-secret host survive. Unknown keys are dropped.
func sanitizeEnginePayload(evType events.Type, raw json.RawMessage) (map[string]any, error) {
	out := map[string]any{}
	if len(raw) == 0 {
		return out, nil
	}
	var in map[string]json.RawMessage
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errors.New("payload must be a JSON object")
	}

	switch evType {
	case events.TypeCreds:
		var fields map[string]string
		if f, ok := in["fields"]; ok && len(f) > 0 {
			if err := json.Unmarshal(f, &fields); err != nil {
				return nil, errors.New("payload.fields must be an object of name=value")
			}
			names := make([]string, 0, len(fields))
			for name := range fields {
				names = append(names, name)
			}
			sort.Strings(names)
			out["fields"] = names
		}
	case events.TypeSessionHijacked:
		var cookies map[string]string
		if c, ok := in["cookies"]; ok && len(c) > 0 {
			if err := json.Unmarshal(c, &cookies); err != nil {
				return nil, errors.New("payload.cookies must be an object of name=value")
			}
			names := make([]string, 0, len(cookies))
			for name := range cookies {
				names = append(names, name)
			}
			sort.Strings(names)
			out["cookies"] = names
		}
		// token_capture values (schema v2) follow the same names-only rule:
		// only the captured token NAMES survive here; the values stay in
		// process memory and the encrypted capture vault (full_capture).
		var tokens map[string]string
		if t, ok := in["tokens"]; ok && len(t) > 0 {
			if err := json.Unmarshal(t, &tokens); err != nil {
				return nil, errors.New("payload.tokens must be an object of name=value")
			}
			names := make([]string, 0, len(tokens))
			for name := range tokens {
				names = append(names, name)
			}
			sort.Strings(names)
			out["tokens"] = names
		}
		var host string
		if h, ok := in["host"]; ok {
			_ = json.Unmarshal(h, &host)
			if host != "" && len(host) <= 253 {
				out["host"] = host
			}
		}
	}
	return out, nil
}
