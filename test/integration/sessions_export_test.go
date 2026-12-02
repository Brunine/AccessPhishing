// sessions_export_test.go — M12 Phase C: the full-capture session surface.
//
// Covers the read side of the capture vault (ADR-0003 rule 6):
//   - GET /campaigns/{id}/sessions is metadata-only (cookie NAMES, upstream
//     host, capture time) and never contains a value; a capture_only tenant
//     has no vault rows and gets an empty 200 list;
//   - GET /campaigns/{id}/sessions/export?format=netscape releases decrypted
//     cookie values ONLY through the audited path (campaign.sessions.export),
//     rendered as a Netscape cookie jar driven by the captured Set-Cookie
//     attributes with the payload's upstream host as the host-only fallback;
//   - fail closed: a nil-cipher server with vault rows present (the lost-key
//     restart) and an unreadable (tampered) vault row both yield 500 and
//     release nothing;
//   - tenant scoping (cross-tenant → 404) and RBAC (the operator campaigns
//     group: viewer → 403).
//
// The engine path is synchronous; the proxy path polls for its vault row
// because the proxy reporter batches its ingest posts on a flush timer.
package integration

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"phishforge/internal/api"
)

// waitForVaultRows polls until the campaign's capture_vault row count for one
// kind reaches n or the deadline expires. Needed for the proxy path: the
// proxy reporter batches its ingest posts on a flush timer, so capture
// effects land asynchronously after the form POST returns.
func waitForVaultRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, campaignID uuid.UUID, kind string, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var got int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM capture_vault WHERE campaign_id=$1 AND kind=$2`,
			campaignID, kind).Scan(&got); err != nil {
			t.Fatalf("poll capture_vault: %v", err)
		}
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("capture_vault kind=%s rows: want %d, still %d after 10s", kind, n, got)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// exportJar performs the export request and returns status, response headers
// and body (do() hides headers, and Content-Disposition matters here).
func exportJar(t *testing.T, base, token, campID string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet,
		base+"/api/v1/campaigns/"+campID+"/sessions/export", nil)
	if err != nil {
		t.Fatalf("new export request: %v", err)
	}
	req.Header.Set("X-API-Key", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do export request: %v", err)
	}
	defer resp.Body.Close()
	h := resp.Header
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, h, string(b)
}

// jarRecord is one parsed Netscape jar data line.
type jarRecord struct{ domain, subdomains, path, secure, expiry, name, value string }

// jarRecords parses a Netscape jar body into its data records, skipping the
// header comment lines. Strict: any non-comment line without exactly 7
// tab-separated fields fails the test.
func jarRecords(t *testing.T, body string) []jarRecord {
	t.Helper()
	var out []jarRecord
	for _, line := range strings.Split(body, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 7 {
			t.Fatalf("jar record with %d fields (want 7): %q", len(f), line)
		}
		out = append(out, jarRecord{f[0], f[1], f[2], f[3], f[4], f[5], f[6]})
	}
	return out
}

// sessionList is the GET /campaigns/{id}/sessions response shape.
type sessionList struct {
	CampaignID uuid.UUID `json:"campaign_id"`
	Sessions   []struct {
		ID          uuid.UUID  `json:"id"`
		RecipientID uuid.UUID  `json:"recipient_id"`
		ContactID   *uuid.UUID `json:"contact_id"`
		Host        string     `json:"host"`
		CookieNames []string   `json:"cookie_names"`
		CapturedAt  string     `json:"captured_at"`
	} `json:"sessions"`
}

func TestSessions_ListExport_EngineSource(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tn := mkTenant(t, ctx, pool, "SessCo")
	opID := createUser(t, ctx, pool, tn.ID, "op@sess.test", "operator")
	opTok := mkKey(t, ctx, pool, tn.ID, opID, "op")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@sess.test", "admin")
	adminTok := mkKey(t, ctx, pool, tn.ID, adminID, "adm")
	viewerID := createUser(t, ctx, pool, tn.ID, "view@sess.test", "viewer")
	viewerTok := mkKey(t, ctx, pool, tn.ID, viewerID, "view")

	srv, _ := newAPI(t, pool)
	defer srv.Close()

	engineID, bearer := seedEngineWithToken(t, ctx, pool, tn.ID)
	engageID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, adminID)
	contactID := createContact(t, ctx, pool, tn.ID, "victim@sess.test")

	// --- capture_only (platform default): events exist, vault stays empty ---
	camp0 := mustCampaign(t, srv.URL, adminTok, "sess-before-flip", engageID)
	if code, body := launch(t, srv.URL, adminTok, camp0, contactID, nil); code != http.StatusOK {
		t.Fatalf("launch camp0: want 200, got %d (%s)", code, body)
	}
	tok0 := firstRecipientToken(t, srv.URL, adminTok, camp0)
	batch0 := map[string]any{"events": []map[string]any{{
		"engine_id": engineID.String(), "recipient_token": tok0, "kind": "session",
		"payload": map[string]any{"cookies": map[string]string{"SESSIONID": "PREVAULT1"}},
		"ts":      time.Now().UTC().Format(time.RFC3339),
	}}}
	code, body := postEngineBody(t, srv.URL, engineID, bearer, batch0)
	if code != http.StatusOK {
		t.Fatalf("capture_only session batch: want 200, got %d (%s)", code, body)
	}
	if accepted, results := parseBatchResults(t, body); accepted != 1 || len(results) != 1 || results[0].Status != "accepted" {
		t.Fatalf("capture_only session batch result: accepted=%d results=%v (%s)", accepted, results, body)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM capture_vault WHERE campaign_id=$1`, camp0); n != 0 {
		t.Fatalf("capture_only must store zero vault rows, got %d", n)
	}

	// The list is vault-backed: no vault row → empty 200 (not an error), and
	// the empty export is still an audited, well-formed (header-only) jar.
	if code, body = do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp0.String()+"/sessions", adminTok, nil); code != http.StatusOK {
		t.Fatalf("capture_only sessions list: want 200, got %d (%s)", code, body)
	}
	var l0 sessionList
	mustJSON(t, body, &l0)
	if len(l0.Sessions) != 0 {
		t.Fatalf("capture_only sessions list must be empty, got %d: %s", len(l0.Sessions), body)
	}
	if code, _, body = exportJar(t, srv.URL, adminTok, camp0.String()); code != http.StatusOK {
		t.Fatalf("capture_only export: want 200, got %d (%s)", code, body)
	}
	if recs := jarRecords(t, body); len(recs) != 0 {
		t.Fatalf("capture_only export must be an empty jar, got %d records: %q", len(recs), body)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='campaign.sessions.export'`, tn.ID); n != 1 {
		t.Fatalf("empty export must still be audited, want 1, got %d", n)
	}

	// --- full_capture: policy flips, next capture vaults ---
	setCaptureFull(t, srv.URL, adminTok, tn.ID)

	camp := mustCampaign(t, srv.URL, adminTok, "sess-eng-camp", engageID)
	if code, body = launch(t, srv.URL, adminTok, camp, contactID, nil); code != http.StatusOK {
		t.Fatalf("launch camp: want 200, got %d (%s)", code, body)
	}
	tok := firstRecipientToken(t, srv.URL, adminTok, camp)

	// Two cookies whose Set-Cookie attributes exercise both jar branches:
	// SESSIONID has none (host-only fallback, empty domain for engine rows,
	// session expiry 0) and cadata carries Domain/Secure/Expires.
	batch := map[string]any{"events": []map[string]any{{
		"engine_id": engineID.String(), "recipient_token": tok, "kind": "session",
		"payload": map[string]any{
			"cookies": map[string]string{"SESSIONID": "ENGSESS1", "cadata": "ENGCADESS9"},
			"set_cookie": []string{
				"SESSIONID=ENGSESS1; Path=/; HttpOnly",
				"cadata=ENGCADESS9; Domain=mail.example.test; Secure; Expires=Thu, 21 Oct 2027 07:28:00 GMT",
			},
		},
		"ts": time.Now().UTC().Format(time.RFC3339),
	}}}
	if code, body = postEngineBody(t, srv.URL, engineID, bearer, batch); code != http.StatusOK {
		t.Fatalf("engine session batch: want 200, got %d (%s)", code, body)
	}
	if accepted, results := parseBatchResults(t, body); accepted != 1 || len(results) != 1 || results[0].Status != "accepted" {
		t.Fatalf("engine session batch result: accepted=%d results=%v (%s)", accepted, results, body)
	}

	// List: metadata only — names arrive in fixed byte (C-collation) order,
	// pinned in SQL so the order is locale-independent (glibc vs musl differ
	// under the same declared en_US.utf8). Values never.
	code, body = do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/sessions", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("sessions list: want 200, got %d (%s)", code, body)
	}
	if strings.Contains(body, "ENGSESS1") || strings.Contains(body, "ENGCADESS9") {
		t.Fatalf("sessions list leaked cookie values: %s", body)
	}
	var l sessionList
	mustJSON(t, body, &l)
	if l.CampaignID != camp || len(l.Sessions) != 1 {
		t.Fatalf("sessions list shape: campaign=%s sessions=%d (%s)", l.CampaignID, len(l.Sessions), body)
	}
	s := l.Sessions[0]
	if got := strings.Join(s.CookieNames, ","); got != "SESSIONID,cadata" {
		t.Fatalf("cookie names: want SESSIONID,cadata, got %q", got)
	}
	if s.Host != "" {
		t.Fatalf("engine-source rows carry no upstream host, got %q", s.Host)
	}
	if s.ContactID == nil || *s.ContactID != contactID {
		t.Fatalf("session contact_id: want %s, got %v", contactID, s.ContactID)
	}
	if s.ID == uuid.Nil || s.RecipientID == uuid.Nil || s.CapturedAt == "" {
		t.Fatalf("session summary incomplete: %+v", s)
	}

	// RBAC: the routes live in the operator campaigns group.
	if code, _ := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/sessions", viewerTok, nil); code != http.StatusForbidden {
		t.Fatalf("viewer sessions list: want 403, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/sessions/export", viewerTok, nil); code != http.StatusForbidden {
		t.Fatalf("viewer sessions export: want 403, got %d", code)
	}

	// Export: the audited release of the decrypted values.
	code, hdr, body := exportJar(t, srv.URL, opTok, camp.String())
	if code != http.StatusOK {
		t.Fatalf("export: want 200, got %d (%s)", code, body)
	}
	if ct := hdr.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("export content type: want text/plain; charset=utf-8, got %q", ct)
	}
	if cd := hdr.Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, camp.String()) {
		t.Fatalf("export content disposition: %q", cd)
	}
	if !strings.HasPrefix(body, "# Netscape HTTP Cookie File") {
		t.Fatalf("export is not a Netscape jar: %q", body)
	}
	recs := jarRecords(t, body)
	if len(recs) != 2 {
		t.Fatalf("export records: want 2, got %d (%q)", len(recs), body)
	}
	byName := map[string]jarRecord{}
	for _, rec := range recs {
		byName[rec.name] = rec
	}
	sid, ok := byName["SESSIONID"]
	if !ok {
		t.Fatalf("export missing SESSIONID record: %q", body)
	}
	if sid.domain != "" || sid.subdomains != "FALSE" || sid.path != "/" || sid.secure != "FALSE" || sid.expiry != "0" || sid.value != "ENGSESS1" {
		t.Fatalf("SESSIONID jar record wrong (host-only fallback, session cookie): %+v", sid)
	}
	cad, ok := byName["cadata"]
	if !ok {
		t.Fatalf("export missing cadata record: %q", body)
	}
	wantExp, err := time.Parse(time.RFC1123, "Thu, 21 Oct 2027 07:28:00 GMT")
	if err != nil {
		t.Fatalf("parse expected expiry: %v", err)
	}
	if cad.domain != ".mail.example.test" || cad.subdomains != "TRUE" || cad.path != "/" || cad.secure != "TRUE" || cad.value != "ENGCADESS9" {
		t.Fatalf("cadata jar record wrong: %+v", cad)
	}
	if cad.expiry != strconv.FormatInt(wantExp.Unix(), 10) {
		t.Fatalf("cadata expiry: want %d, got %q", wantExp.Unix(), cad.expiry)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='campaign.sessions.export'`, tn.ID); n != 2 {
		t.Fatalf("export audit rows (empty + first release): want 2, got %d", n)
	}

	// A second release is audited too — every export call.
	if code, _, _ = exportJar(t, srv.URL, opTok, camp.String()); code != http.StatusOK {
		t.Fatalf("second export: want 200, got %d", code)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='campaign.sessions.export'`, tn.ID); n != 3 {
		t.Fatalf("export audit rows after second release: want 3, got %d", n)
	}

	// Unsupported format is rejected before any vault read.
	if code, _ = do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/sessions/export?format=csv", opTok, nil); code != http.StatusBadRequest {
		t.Fatalf("unsupported export format: want 400, got %d", code)
	}

	// Cross-tenant: another tenant's operator gets 404 on both routes.
	tn2 := mkTenant(t, ctx, pool, "OtherSessCo")
	op2ID := createUser(t, ctx, pool, tn2.ID, "op2@sess.test", "operator")
	op2Tok := mkKey(t, ctx, pool, tn2.ID, op2ID, "op2")
	if code, _ := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/sessions", op2Tok, nil); code != http.StatusNotFound {
		t.Fatalf("cross-tenant sessions list: want 404, got %d", code)
	}
	if code, _, _ = exportJar(t, srv.URL, op2Tok, camp.String()); code != http.StatusNotFound {
		t.Fatalf("cross-tenant export: want 404, got %d", code)
	}

	// Fail closed on an unreadable vault row: the tampered row must yield 500,
	// release nothing, and not be audited as a release.
	if _, err := pool.Exec(ctx,
		`UPDATE capture_vault SET payload_enc='not-a-valid-envelope' WHERE campaign_id=$1 AND kind='session'`, camp); err != nil {
		t.Fatalf("tamper vault row: %v", err)
	}
	if code, _, _ = exportJar(t, srv.URL, opTok, camp.String()); code != http.StatusInternalServerError {
		t.Fatalf("export with tampered vault row: want 500, got %d (%s)", code, body)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='campaign.sessions.export'`, tn.ID); n != 3 {
		t.Fatalf("failed export must not be audited as a release: want 3, got %d", n)
	}
}

func TestSessions_ExportFailClosedNoCipher(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tn := mkTenant(t, ctx, pool, "KeyLostCo")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@keylost.test", "admin")
	adminTok := mkKey(t, ctx, pool, tn.ID, adminID, "adm")

	// Server A: the normal ciphered server — vault rows accumulate here.
	srvA, _ := newAPI(t, pool)
	defer srvA.Close()
	setCaptureFull(t, srvA.URL, adminTok, tn.ID)

	engineID, bearer := seedEngineWithToken(t, ctx, pool, tn.ID)
	engageID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, adminID)
	contactID := createContact(t, ctx, pool, tn.ID, "victim@keylost.test")
	camp := mustCampaign(t, srvA.URL, adminTok, "keylost-camp", engageID)
	if code, body := launch(t, srvA.URL, adminTok, camp, contactID, nil); code != http.StatusOK {
		t.Fatalf("launch: want 200, got %d (%s)", code, body)
	}
	tok := firstRecipientToken(t, srvA.URL, adminTok, camp)
	batch := map[string]any{"events": []map[string]any{{
		"engine_id": engineID.String(), "recipient_token": tok, "kind": "session",
		"payload": map[string]any{"cookies": map[string]string{"SESSIONID": "KEYLOSSESS1"}},
		"ts":      time.Now().UTC().Format(time.RFC3339),
	}}}
	code, body := postEngineBody(t, srvA.URL, engineID, bearer, batch)
	if code != http.StatusOK {
		t.Fatalf("session batch: want 200, got %d (%s)", code, body)
	}
	if accepted, results := parseBatchResults(t, body); accepted != 1 || len(results) != 1 || results[0].Status != "accepted" {
		t.Fatalf("session batch result: accepted=%d results=%v (%s)", accepted, results, body)
	}

	// Sanity on the ciphered server: the export releases the value, audited.
	if code, _, body = exportJar(t, srvA.URL, adminTok, camp.String()); code != http.StatusOK || !strings.Contains(body, "KEYLOSSESS1") {
		t.Fatalf("ciphered export: want 200 with the value, got %d (%q)", code, body)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='campaign.sessions.export'`, tn.ID); n != 1 {
		t.Fatalf("ciphered export audit: want 1, got %d", n)
	}

	// Server B: the same database behind a server WITHOUT ARTIFACT_ENC_KEY —
	// the lost-key restart. The metadata-only list still works (it never
	// decrypts); the export must fail closed instead of pretending success.
	enq := &fakeEnqueuer{}
	srvB := httptest.NewServer(api.NewServer(api.Deps{
		Pool: pool, BaseURL: "http://base.local", Enqueuer: enq,
	}).Router())
	defer srvB.Close()

	if code, body = do(t, srvB.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/sessions", adminTok, nil); code != http.StatusOK {
		t.Fatalf("nil-cipher sessions list: want 200, got %d (%s)", code, body)
	}
	if strings.Contains(body, "KEYLOSSESS1") {
		t.Fatalf("nil-cipher sessions list leaked a cookie value: %s", body)
	}
	var l sessionList
	mustJSON(t, body, &l)
	if len(l.Sessions) != 1 || strings.Join(l.Sessions[0].CookieNames, ",") != "SESSIONID" {
		t.Fatalf("nil-cipher sessions list shape: %s", body)
	}

	if code, _, body = exportJar(t, srvB.URL, adminTok, camp.String()); code != http.StatusInternalServerError {
		t.Fatalf("nil-cipher export with rows present: want 500, got %d (%s)", code, body)
	}
	if strings.Contains(body, "KEYLOSSESS1") {
		t.Fatalf("failed export leaked a cookie value: %s", body)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='campaign.sessions.export'`, tn.ID); n != 1 {
		t.Fatalf("failed export must not add an audit release row: want 1, got %d", n)
	}
}

func TestSessions_ListExport_ProxySource(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	up := &fakeUpstream{}
	upstream := httptest.NewServer(up.handler())
	defer upstream.Close()
	upHost, _, _ := netSplit(upstream.URL)

	tn := mkTenant(t, ctx, pool, "SessProxyCo")
	opID := createUser(t, ctx, pool, tn.ID, "op@sessproxy.test", "operator")
	opTok := mkKey(t, ctx, pool, tn.ID, opID, "op")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@sessproxy.test", "admin")
	adminTok := mkKey(t, ctx, pool, tn.ID, adminID, "adm")

	srv, _ := newAPI(t, pool)
	defer srv.Close()
	setCaptureFull(t, srv.URL, adminTok, tn.ID)

	profID := mustImport(t, srv.URL, opTok, aitmProfileYAML("owa-sess", upstream.URL))
	engageID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, opID)
	camp := mustCampaign(t, srv.URL, opTok, "sess-proxy-camp", engageID)
	contactID := createContact(t, ctx, pool, tn.ID, "victimP@target.test")
	if code, body := launch(t, srv.URL, opTok, camp, contactID, &profID); code != http.StatusOK {
		t.Fatalf("launch: want 200, got %d (%s)", code, body)
	}
	tok := firstRecipientToken(t, srv.URL, opTok, camp)
	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/start", opTok, nil); code != http.StatusOK {
		t.Fatalf("proxy start: want 200, got %d (%s)", code, body)
	}
	var st proxyState
	if code, body := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/proxy/status", opTok, nil); code != http.StatusOK {
		t.Fatalf("proxy status: want 200, got %d (%s)", code, body)
	} else {
		mustJSON(t, body, &st)
	}
	if !st.Running {
		t.Fatalf("proxy not running: %+v", st)
	}

	postCredsThroughProxy(t, st.Addr, tok, "SESSUSER1", "SESSPASS1")
	waitForVaultRows(t, ctx, pool, camp, "session", 1)

	// List: the proxy row carries the upstream host and no values.
	code, body := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/sessions", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("sessions list: want 200, got %d (%s)", code, body)
	}
	if strings.Contains(body, "UPSTREAM-SECRET-COOKIE") {
		t.Fatalf("sessions list leaked a cookie value: %s", body)
	}
	var l sessionList
	mustJSON(t, body, &l)
	if len(l.Sessions) != 1 {
		t.Fatalf("sessions list: want 1, got %d (%s)", len(l.Sessions), body)
	}
	s := l.Sessions[0]
	if s.Host != upHost {
		t.Fatalf("proxy session host: want %q, got %q", upHost, s.Host)
	}
	if got := strings.Join(s.CookieNames, ","); got != "cadata" {
		t.Fatalf("proxy cookie names: want cadata, got %q", got)
	}
	if s.ContactID == nil || *s.ContactID != contactID {
		t.Fatalf("proxy session contact_id: want %s, got %v", contactID, s.ContactID)
	}

	// Export: the fakeUpstream Set-Cookie has no Domain/Secure/Expires, so the
	// jar record is host-only with the upstream host and session expiry 0.
	code, _, body = exportJar(t, srv.URL, opTok, camp.String())
	if code != http.StatusOK {
		t.Fatalf("export: want 200, got %d (%s)", code, body)
	}
	recs := jarRecords(t, body)
	if len(recs) != 1 {
		t.Fatalf("export records: want 1, got %d (%q)", len(recs), body)
	}
	rec := recs[0]
	if rec.domain != upHost || rec.subdomains != "FALSE" || rec.path != "/" || rec.secure != "FALSE" || rec.expiry != "0" || rec.name != "cadata" || rec.value != "UPSTREAM-SECRET-COOKIE" {
		t.Fatalf("proxy jar record wrong: %+v", rec)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='campaign.sessions.export'`, tn.ID); n != 1 {
		t.Fatalf("proxy export audit: want 1, got %d", n)
	}

	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/stop", opTok, nil); code != http.StatusOK {
		t.Fatalf("proxy stop: want 200, got %d (%s)", code, body)
	}
}
