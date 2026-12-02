// capture_vault_test.go — M12 Phase B: the full-capture vault (ADR-0003).
//
// Covers the three ingest behaviors pinned by OpenAPI 0.21.0 / ADR-0003:
//   - capture_only (the platform default): names-only events, ZERO vault rows;
//   - full_capture: every creds / session capture gets an AES-256-GCM-encrypted
//     capture_vault row (RAW pre-sanitization payload — field values, cookie
//     values, raw Set-Cookie headers) linked to its names-only event, and the
//     event gains metadata.vaulted=true only after the vault row is durable;
//   - fail closed: a nil cipher on a full_capture tenant yields per-item
//     vault_error statuses (legacy single event → HTTP 500), keeps the
//     names-only event, and stores nothing in the vault.
//
// Both capture sources are exercised: the in-process AiTM proxy (HTTP E2E) and
// the external engine reporter (batched ingest with the per-run bearer token).
package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"phishforge/internal/api"
	"phishforge/internal/crypto"
)

// setCaptureFull flips the tenant policy to full_capture through the admin
// PATCH (the same operator path Phase A tests), proving the ingest resolves
// the policy per capture without any proxy/engine restart.
func setCaptureFull(t *testing.T, base, adminTok string, tenantID uuid.UUID) {
	t.Helper()
	code, body := do(t, base, http.MethodPatch,
		"/api/v1/tenants/"+tenantID.String()+"/policy", adminTok,
		map[string]any{"capture": "full_capture"})
	if code != http.StatusOK {
		t.Fatalf("patch policy to full_capture: want 200, got %d (%s)", code, body)
	}
}

// eventRow reads the latest event of a fixed type for a campaign: its id and
// full metadata text. The type is interpolated as a literal (same style as
// credsRow/sessionRow) because event_type is a PG enum.
func eventRow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, campaignID uuid.UUID, typeLiteral string) (uuid.UUID, string) {
	t.Helper()
	var id uuid.UUID
	var meta string
	err := pool.QueryRow(ctx,
		`SELECT id, metadata::text FROM events WHERE campaign_id=$1 AND type='`+typeLiteral+`'
		 ORDER BY occurred_at DESC LIMIT 1`, campaignID).Scan(&id, &meta)
	if err != nil {
		t.Fatalf("read %s event: %v", typeLiteral, err)
	}
	return id, meta
}

// assertNamesOnly fails when raw captured values leaked into the names-only
// event metadata.
func assertNamesOnly(t *testing.T, meta string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(meta, s) {
			t.Fatalf("captured value %q leaked into names-only event metadata: %s", s, meta)
		}
	}
}

// metaVaulted parses an event's metadata text and reports whether the vaulted
// flag is true. Parsed, not substring-matched: the events.metadata column is
// jsonb and its text rendering puts a space after the colon.
func metaVaulted(t *testing.T, meta string) bool {
	t.Helper()
	var mm map[string]any
	if err := json.Unmarshal([]byte(meta), &mm); err != nil {
		t.Fatalf("event metadata is not JSON: %v (%s)", err, meta)
	}
	b, _ := mm["vaulted"].(bool)
	return b
}

// vaultRow reads the single capture_vault row of one kind for a campaign and
// returns its event id plus the DECRYPTED raw payload (harness master key is
// the same one newAPI installs, so the per-tenant HKDF key matches).
func vaultRow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID, campaignID uuid.UUID, kind string) (uuid.UUID, map[string]any) {
	t.Helper()
	var eventID uuid.UUID
	var payloadEnc string
	if err := pool.QueryRow(ctx,
		`SELECT event_id, payload_enc FROM capture_vault WHERE campaign_id=$1 AND kind=$2`,
		campaignID, kind).Scan(&eventID, &payloadEnc); err != nil {
		t.Fatalf("read capture_vault row kind=%s: %v", kind, err)
	}
	cip, err := crypto.New(strings.Repeat("ab", 32)) // 64 hex chars, same as newAPI
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	pt, err := cip.Decrypt(tenantID, payloadEnc)
	if err != nil {
		t.Fatalf("decrypt vault payload kind=%s: %v", kind, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(pt, &payload); err != nil {
		t.Fatalf("vault payload is not JSON: %v (%q)", err, string(pt))
	}
	return eventID, payload
}

// postEngineBody posts an arbitrary body to the engine ingest endpoint with
// the per-run bearer token (postEngineEvents covers only the fixed creds item).
func postEngineBody(t *testing.T, base string, engineID uuid.UUID, bearer string, body any) (int, string) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal ingest body: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost,
		base+"/api/v1/engines/"+engineID.String()+"/events", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("new ingest request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post ingest: %v", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(rb)
}

// parseBatchResults parses {"accepted":N,"results":[{index,status,detail}]}.
func parseBatchResults(t *testing.T, body string) (int, []struct {
	Index  int    `json:"index"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}) {
	t.Helper()
	var out struct {
		Accepted int `json:"accepted"`
		Results  []struct {
			Index  int    `json:"index"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"results"`
	}
	mustJSON(t, body, &out)
	return out.Accepted, out.Results
}

// postCredsThroughProxy submits the login form through a running proxy.
func postCredsThroughProxy(t *testing.T, addr, token, username, password string) {
	t.Helper()
	resp, err := http.Post("http://"+addr+"/owa/auth/logon.aspx?_pft="+url.QueryEscape(token),
		"application/x-www-form-urlencoded",
		strings.NewReader("username="+username+"&password="+password+"&flags=4"))
	if err != nil {
		t.Fatalf("post through proxy: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
}

func TestCaptureVault_ProxySource(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	up := &fakeUpstream{}
	upstream := httptest.NewServer(up.handler())
	defer upstream.Close()
	upHost, _, _ := netSplit(upstream.URL)

	tn := mkTenant(t, ctx, pool, "VaultCo")
	opID := createUser(t, ctx, pool, tn.ID, "op@vault.test", "operator")
	opTok := mkKey(t, ctx, pool, tn.ID, opID, "op")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@vault.test", "admin")
	adminTok := mkKey(t, ctx, pool, tn.ID, adminID, "adm")

	srv, _ := newAPI(t, pool)
	defer srv.Close()

	profID := mustImport(t, srv.URL, opTok, aitmProfileYAML("owa-vault", upstream.URL))
	engID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, opID)

	// --- capture_only (platform default): capture works, vault stays empty ---
	campA := mustCampaign(t, srv.URL, opTok, "vault-before-flip", engID)
	contactA := createContact(t, ctx, pool, tn.ID, "victimA@target.test")
	if code, body := launch(t, srv.URL, opTok, campA, contactA, &profID); code != http.StatusOK {
		t.Fatalf("launch A: want 200, got %d (%s)", code, body)
	}
	tokA := firstRecipientToken(t, srv.URL, opTok, campA)
	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+campA.String()+"/proxy/start", opTok, nil); code != http.StatusOK {
		t.Fatalf("proxy start A: want 200, got %d (%s)", code, body)
	}
	var stA proxyState
	// reuse the start response body from the do() above
	// (do returns the body; re-request status is wasteful — re-parse instead)
	code, body := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+campA.String()+"/proxy/status", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("proxy status A: want 200, got %d (%s)", code, body)
	}
	mustJSON(t, body, &stA)
	if !stA.Running {
		t.Fatalf("proxy A not running: %+v", stA)
	}

	postCredsThroughProxy(t, stA.Addr, tokA, "VAULTUSER1", "VAULTPASS1")

	if fields, source, _, _ := credsRow(t, ctx, pool, campA); fields != "password,username" || source != "proxy" {
		t.Fatalf("capture_only creds event: fields=%q source=%q", fields, source)
	}
	if cookies, shost, _, _, _ := sessionRow(t, ctx, pool, campA); cookies != "cadata" || shost != upHost {
		t.Fatalf("capture_only session event: cookies=%q host=%q", cookies, shost)
	}
	_, metaCredsA := eventRow(t, ctx, pool, campA, "creds")
	assertNamesOnly(t, metaCredsA, "VAULTUSER1", "VAULTPASS1")
	if strings.Contains(metaCredsA, "vaulted") {
		t.Fatalf("capture_only event must not carry a vaulted flag: %s", metaCredsA)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM capture_vault WHERE tenant_id=$1`, tn.ID); n != 0 {
		t.Fatalf("capture_only must store zero vault rows, got %d", n)
	}
	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+campA.String()+"/proxy/stop", opTok, nil); code != http.StatusOK {
		t.Fatalf("proxy stop A: want 200, got %d (%s)", code, body)
	}

	// --- full_capture: policy flips through the API, next capture vaults ---
	setCaptureFull(t, srv.URL, adminTok, tn.ID)

	campB := mustCampaign(t, srv.URL, opTok, "vault-after-flip", engID)
	contactB := createContact(t, ctx, pool, tn.ID, "victimB@target.test")
	if code, body := launch(t, srv.URL, opTok, campB, contactB, &profID); code != http.StatusOK {
		t.Fatalf("launch B: want 200, got %d (%s)", code, body)
	}
	tokB := firstRecipientToken(t, srv.URL, opTok, campB)
	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+campB.String()+"/proxy/start", opTok, nil); code != http.StatusOK {
		t.Fatalf("proxy start B: want 200, got %d (%s)", code, body)
	}
	var stB proxyState
	if code, body := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+campB.String()+"/proxy/status", opTok, nil); code != http.StatusOK {
		t.Fatalf("proxy status B: want 200, got %d (%s)", code, body)
	} else {
		mustJSON(t, body, &stB)
	}
	if !stB.Running {
		t.Fatalf("proxy B not running: %+v", stB)
	}

	postCredsThroughProxy(t, stB.Addr, tokB, "VAULTUSER2", "VAULTPASS2")

	// The names-only boundary still holds under full_capture.
	if fields, source, _, _ := credsRow(t, ctx, pool, campB); fields != "password,username" || source != "proxy" {
		t.Fatalf("full_capture creds event: fields=%q source=%q", fields, source)
	}
	evCredsID, metaCredsB := eventRow(t, ctx, pool, campB, "creds")
	assertNamesOnly(t, metaCredsB, "VAULTUSER2", "VAULTPASS2")
	if !metaVaulted(t, metaCredsB) {
		t.Fatalf("full_capture creds event must be flagged vaulted: %s", metaCredsB)
	}

	// Exactly one creds + one session vault row for this campaign.
	if n := count(t, ctx, pool, `SELECT count(*) FROM capture_vault WHERE campaign_id=$1`, campB); n != 2 {
		t.Fatalf("vault rows for campaign: want 2 (creds+session), got %d", n)
	}

	// The vault row is the encrypted shadow of the RAW payload: values intact,
	// linked to the names-only event.
	vaultCredsID, payloadC := vaultRow(t, ctx, pool, tn.ID, campB, "creds")
	if vaultCredsID != evCredsID {
		t.Fatalf("creds vault row linked to event %s, want %s", vaultCredsID, evCredsID)
	}
	fieldsC, ok := payloadC["fields"].(map[string]any)
	if !ok {
		t.Fatalf("creds vault payload missing fields object: %v", payloadC)
	}
	if fieldsC["username"] != "VAULTUSER2" || fieldsC["password"] != "VAULTPASS2" {
		t.Fatalf("creds vault payload values wrong: %v", fieldsC)
	}

	vaultSessID, payloadS := vaultRow(t, ctx, pool, tn.ID, campB, "session")
	evSessID, metaSess := eventRow(t, ctx, pool, campB, "session_hijacked")
	if vaultSessID != evSessID {
		t.Fatalf("session vault row linked to event %s, want %s", vaultSessID, evSessID)
	}
	assertNamesOnly(t, metaSess, "UPSTREAM-SECRET-COOKIE")
	if !metaVaulted(t, metaSess) {
		t.Fatalf("full_capture session event must be flagged vaulted: %s", metaSess)
	}
	cookiesS, ok := payloadS["cookies"].(map[string]any)
	if !ok {
		t.Fatalf("session vault payload missing cookies object: %v", payloadS)
	}
	if cookiesS["cadata"] != "UPSTREAM-SECRET-COOKIE" {
		t.Fatalf("session vault cookie value wrong: %v", cookiesS)
	}
	raws, ok := payloadS["set_cookie"].([]any)
	if !ok || len(raws) == 0 || raws[0].(string) != "cadata=UPSTREAM-SECRET-COOKIE; Path=/" {
		t.Fatalf("session vault missing raw Set-Cookie header: %v", payloadS["set_cookie"])
	}

	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+campB.String()+"/proxy/stop", opTok, nil); code != http.StatusOK {
		t.Fatalf("proxy stop B: want 200, got %d (%s)", code, body)
	}
}

func TestCaptureVault_EngineSource(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tn := mkTenant(t, ctx, pool, "EngVaultCo")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@engvault.test", "admin")
	adminTok := mkKey(t, ctx, pool, tn.ID, adminID, "adm")

	srv, _ := newAPI(t, pool)
	defer srv.Close()
	setCaptureFull(t, srv.URL, adminTok, tn.ID)

	engID, bearer := seedEngineWithToken(t, ctx, pool, tn.ID)
	engagementID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, adminID)
	contactID := createContact(t, ctx, pool, tn.ID, "victim@engvault.test")
	camp := mustCampaign(t, srv.URL, adminTok, "vault-eng-camp", engagementID)
	if code, body := launch(t, srv.URL, adminTok, camp, contactID, nil); code != http.StatusOK {
		t.Fatalf("launch: want 200, got %d (%s)", code, body)
	}
	tok := firstRecipientToken(t, srv.URL, adminTok, camp)

	now := time.Now().UTC().Format(time.RFC3339)
	batch := map[string]any{"events": []map[string]any{
		{
			"engine_id": engID.String(), "recipient_token": tok, "kind": "creds",
			"payload": map[string]any{"fields": map[string]string{"username": "ENGVICTIM1", "password": "ENGPASS1"}},
			"ts":      now,
		},
		{
			"engine_id": engID.String(), "recipient_token": tok, "kind": "session",
			"payload": map[string]any{
				"cookies":    map[string]string{"SESSIONID": "ENGSESS1"},
				"set_cookie": []string{"SESSIONID=ENGSESS1; Path=/; HttpOnly"},
			},
			"ts": now,
		},
	}}
	code, body := postEngineBody(t, srv.URL, engID, bearer, batch)
	if code != http.StatusOK {
		t.Fatalf("engine batch: want 200, got %d (%s)", code, body)
	}
	accepted, results := parseBatchResults(t, body)
	if accepted != 2 || len(results) != 2 {
		t.Fatalf("engine batch: accepted=%d results=%v (%s)", accepted, results, body)
	}
	for _, r := range results {
		if r.Status != "accepted" {
			t.Fatalf("engine batch item %d status=%q detail=%q", r.Index, r.Status, r.Detail)
		}
	}

	// Names-only events record source=engine and no values.
	if fields, source, _, _ := credsRow(t, ctx, pool, camp); fields != "password,username" || source != "engine" {
		t.Fatalf("engine creds event: fields=%q source=%q", fields, source)
	}
	if cookies, _, ssource, _, _ := sessionRow(t, ctx, pool, camp); cookies != "SESSIONID" || ssource != "engine" {
		t.Fatalf("engine session event: cookies=%q source=%q", cookies, ssource)
	}
	_, metaCreds := eventRow(t, ctx, pool, camp, "creds")
	assertNamesOnly(t, metaCreds, "ENGVICTIM1", "ENGPASS1")
	if !metaVaulted(t, metaCreds) {
		t.Fatalf("engine creds event must be flagged vaulted: %s", metaCreds)
	}
	_, metaSess := eventRow(t, ctx, pool, camp, "session_hijacked")
	assertNamesOnly(t, metaSess, "ENGSESS1")
	if !metaVaulted(t, metaSess) {
		t.Fatalf("engine session event must be flagged vaulted: %s", metaSess)
	}

	if n := count(t, ctx, pool, `SELECT count(*) FROM capture_vault WHERE campaign_id=$1`, camp); n != 2 {
		t.Fatalf("vault rows for engine campaign: want 2, got %d", n)
	}
	_, payloadC := vaultRow(t, ctx, pool, tn.ID, camp, "creds")
	fieldsC, ok := payloadC["fields"].(map[string]any)
	if !ok || fieldsC["username"] != "ENGVICTIM1" || fieldsC["password"] != "ENGPASS1" {
		t.Fatalf("engine creds vault payload wrong: %v", payloadC)
	}
	_, payloadS := vaultRow(t, ctx, pool, tn.ID, camp, "session")
	cookiesS, ok := payloadS["cookies"].(map[string]any)
	if !ok || cookiesS["SESSIONID"] != "ENGSESS1" {
		t.Fatalf("engine session vault payload wrong: %v", payloadS)
	}
}

func TestCaptureVault_FailClosedWithoutCipher(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tn := mkTenant(t, ctx, pool, "NoKeyCo")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@nokey.test", "admin")
	adminTok := mkKey(t, ctx, pool, tn.ID, adminID, "adm")

	// Server WITHOUT a cipher — the ARTIFACT_ENC_KEY-unset configuration.
	enq := &fakeEnqueuer{}
	srv := httptest.NewServer(api.NewServer(api.Deps{
		Pool: pool, BaseURL: "http://base.local", Enqueuer: enq,
	}).Router())
	defer srv.Close()

	setCaptureFull(t, srv.URL, adminTok, tn.ID)

	engID, bearer := seedEngineWithToken(t, ctx, pool, tn.ID)
	engagementID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, adminID)

	// --- batch path: per-item vault_error, names-only event stands ---
	contactID := createContact(t, ctx, pool, tn.ID, "victim@nokey.test")
	camp := mustCampaign(t, srv.URL, adminTok, "nokey-camp", engagementID)
	if code, body := launch(t, srv.URL, adminTok, camp, contactID, nil); code != http.StatusOK {
		t.Fatalf("launch: want 200, got %d (%s)", code, body)
	}
	tok := firstRecipientToken(t, srv.URL, adminTok, camp)

	now := time.Now().UTC().Format(time.RFC3339)
	batch := map[string]any{"events": []map[string]any{
		{
			"engine_id": engID.String(), "recipient_token": tok, "kind": "creds",
			"payload": map[string]any{"fields": map[string]string{"username": "NOKEYUSER1", "password": "NOKEYPASS1"}},
			"ts":      now,
		},
		{
			"engine_id": engID.String(), "recipient_token": tok, "kind": "session",
			"payload": map[string]any{"cookies": map[string]string{"SESSIONID": "NOKEYSESS1"}},
			"ts":      now,
		},
	}}
	code, body := postEngineBody(t, srv.URL, engID, bearer, batch)
	if code != http.StatusOK {
		t.Fatalf("batch with nil cipher: want 200, got %d (%s)", code, body)
	}
	accepted, results := parseBatchResults(t, body)
	if accepted != 0 {
		t.Fatalf("nil cipher must accept nothing: accepted=%d (%s)", accepted, body)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d (%s)", len(results), body)
	}
	for _, r := range results {
		if r.Status != "vault_error" {
			t.Fatalf("nil cipher item %d: status=%q detail=%q, want vault_error", r.Index, r.Status, r.Detail)
		}
	}

	// The names-only event stands (the pre-existing capture behavior); the
	// failed vault write must not pretend full capture was secured.
	if fields, _, _, _ := credsRow(t, ctx, pool, camp); fields != "password,username" {
		t.Fatalf("fail-closed creds event: fields=%q", fields)
	}
	_, metaCreds := eventRow(t, ctx, pool, camp, "creds")
	assertNamesOnly(t, metaCreds, "NOKEYUSER1", "NOKEYPASS1")
	if strings.Contains(metaCreds, "vaulted") {
		t.Fatalf("failed vault write must not flag the event vaulted: %s", metaCreds)
	}

	// --- legacy single-event path: vault_error maps to HTTP 500 ---
	contact2 := createContact(t, ctx, pool, tn.ID, "victim2@nokey.test")
	camp2 := mustCampaign(t, srv.URL, adminTok, "nokey-camp-legacy", engagementID)
	if code, body := launch(t, srv.URL, adminTok, camp2, contact2, nil); code != http.StatusOK {
		t.Fatalf("launch legacy: want 200, got %d (%s)", code, body)
	}
	tok2 := firstRecipientToken(t, srv.URL, adminTok, camp2)
	legacy := map[string]any{
		"type": "creds", "token": tok2,
		"payload": map[string]any{"fields": map[string]string{"username": "NOKEYUSER2", "password": "NOKEYPASS2"}},
	}
	if code, body := postEngineBody(t, srv.URL, engID, bearer, legacy); code != http.StatusInternalServerError {
		t.Fatalf("legacy single event with nil cipher: want 500, got %d (%s)", code, body)
	}
	if fields, _, _, _ := credsRow(t, ctx, pool, camp2); fields != "password,username" {
		t.Fatalf("legacy fail-closed creds event: fields=%q", fields)
	}

	// Nothing was ever stored in the vault.
	if n := count(t, ctx, pool, `SELECT count(*) FROM capture_vault WHERE tenant_id=$1`, tn.ID); n != 0 {
		t.Fatalf("nil cipher must store zero vault rows, got %d", n)
	}
}
