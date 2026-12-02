package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"phishforge/internal/crypto"
)

// v2Upstream stands in for the real login origin for the schema-v2 E2E. The
// GET login page carries a stylesheet link (upstream host), a link to a
// DECLARED alternate host, and a link to an unrelated external host — the
// clone must treat the alternate as internal and leave the external absolute.
// The POST success response carries the sub_filter marker, a csrf token in the
// body, a request id header, and the session cookie the profile watches.
type v2Upstream struct {
	mu       sync.Mutex
	lastBody string
	lastPFT  string
	hits     int
}

func (u *v2Upstream) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/owa/auth/logon.aspx", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html><html><head><title>Sign in</title>`+
				`<link rel="stylesheet" href="http://`+r.Host+`/owa/theme.css"></head><body>`+
				`<form method="post" action="http://`+r.Host+`/owa/auth/logon.aspx">`+
				`<input name="username"><input name="password"></form>`+
				`<a href="http://alte.v2.test/owa/help">Help</a>`+
				`<a href="http://external.example.net/cdn.js">CDN</a></body></html>`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.lastBody = string(body)
		u.lastPFT = r.URL.Query().Get("_pft")
		u.hits++
		u.mu.Unlock()
		// Explicit content type so the text/css sub_filter scope is deterministic.
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("X-Request-Id", "REQ-ABC123")
		http.SetCookie(w, &http.Cookie{Name: "cadata", Value: "V2-SESSION-SECRET", Path: "/"})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK-BODY-MARKER csrf=TOK-9f3d"))
	})
	mux.HandleFunc("/owa/theme.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		_, _ = w.Write([]byte("body{color:#CSS-MARKER}"))
	})
	return mux
}

// v2ProfileYAML builds a schema-v2 profile pointing at the given upstream
// origin, exercising all three v2 surfaces: hosts (one alternate),
// proxy.sub_filters (two text/css rules), session.token_capture (body+header).
func v2ProfileYAML(name, upstreamURL string) string {
	return fmt.Sprintf(`
version: 2
metadata:
  name: %s
  vendor: Microsoft
auth:
  login_path: /owa/auth/logon.aspx
  method: form
  fields:
    - selector: input[name=username]
      upstream_field: username
      capture: true
    - selector: input[name=password]
      upstream_field: password
      capture: true
session:
  success_indicators:
    - type: cookie_set
      name: cadata
  token_locations:
    - in: cookie
      name: cadata
      sensitive: true
  token_capture:
    - name: csrf_token
      in: body
      match: 'csrf=([A-Za-z0-9-]+)'
      group: 1
    - name: request_id
      in: header
      header: X-Request-Id
      match: 'REQ-([A-Za-z0-9-]+)'
      group: 1
mfa:
  mode: none
phishing_facet:
  login_page_url: %s/owa/auth/logon.aspx
  clone_strategy: mirror
  asset_policy: proxy
proxy:
  token_query_key: _pft
  form_action_contains: logon.aspx
  max_body_bytes: 65536
  sub_filters:
    - match: 'OK-BODY-MARKER'
      replace: 'OK-REWRITTEN'
      content_types:
        - text/css
    - match: '#CSS-MARKER'
      replace: '#CSS-REWRITTEN'
      content_types:
        - text/css
hosts:
  - alte.v2.test
`, name, upstreamURL)
}

// TestPhishletV2_CaptureE2E drives the schema-v2 phishlet end to end through
// the in-process proxy with full_capture on: import-time version gate, clone
// alternate-host treatment, live sub_filter rewriting, token_capture values in
// the encrypted vault, and the intact names-only event boundary.
func TestPhishletV2_CaptureE2E(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	up := &v2Upstream{}
	upstream := httptest.NewServer(up.handler())
	defer upstream.Close()

	tn := mkTenant(t, ctx, pool, "V2Co")
	opID := createUser(t, ctx, pool, tn.ID, "op@v2.test", "operator")
	opTok := mkKey(t, ctx, pool, tn.ID, opID, "op")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@v2.test", "admin")
	adminTok := mkKey(t, ctx, pool, tn.ID, adminID, "adm")

	srv, _ := newAPI(t, pool)
	defer srv.Close()

	// full_capture BEFORE any capture so both vault rows accumulate.
	setCaptureFull(t, srv.URL, adminTok, tn.ID)

	// --- import-time version gate: v1 doc carrying v2-only keys fails closed ---
	v1yaml := strings.Replace(v2ProfileYAML("v2-on-v1", upstream.URL), "version: 2", "version: 1", 1)
	if code, body := doYAML(t, srv.URL, "/api/v1/profiles/import", opTok, v1yaml); code != http.StatusBadRequest || !strings.Contains(body, "SCHEMA-UNKNOWN-KEY") {
		t.Fatalf("v1 doc with v2 keys: want 400 SCHEMA-UNKNOWN-KEY, got %d (%s)", code, body)
	}

	profID := mustImport(t, srv.URL, opTok, v2ProfileYAML("owa-v2", upstream.URL))
	var profChecksum string
	if err := pool.QueryRow(ctx, `SELECT checksum FROM app_profiles WHERE id=$1`, profID).Scan(&profChecksum); err != nil {
		t.Fatalf("read profile checksum: %v", err)
	}

	engID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, opID)
	contactID := createContact(t, ctx, pool, tn.ID, "victim@v2.test")

	camp := mustCampaign(t, srv.URL, opTok, "owa-v2-camp", engID)
	if code, body := launch(t, srv.URL, opTok, camp, contactID, &profID); code != http.StatusOK {
		t.Fatalf("launch: want 200, got %d (%s)", code, body)
	}
	token := firstRecipientToken(t, srv.URL, opTok, camp)

	code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/start", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("proxy start: want 200, got %d (%s)", code, body)
	}
	var st proxyState
	mustJSON(t, body, &st)
	if !st.Running || st.Addr == "" || len(st.CloneSnapshotHash) != 64 || !st.UpstreamFetchOK {
		t.Fatalf("proxy state not running with clone: %+v", st)
	}

	// --- clone: v1 rewrite behavior preserved + v2 alternate-host treatment ---
	cloneResp, err := http.Get("http://" + st.Addr + "/?_pft=" + url.QueryEscape(token))
	if err != nil {
		t.Fatalf("GET clone root: %v", err)
	}
	cloneBody, _ := io.ReadAll(cloneResp.Body)
	_ = cloneResp.Body.Close()
	cs := string(cloneBody)
	if !strings.Contains(cs, `action="/owa/auth/logon.aspx?_pft=`+token+`"`) {
		t.Fatalf("clone form action not rewritten with token:\n%s", cs)
	}
	if strings.Contains(cs, "__PFT_TOKEN__") {
		t.Fatalf("token sentinel leaked into served clone:\n%s", cs)
	}
	// The declared alternate host is treated as internal — rewritten to a
	// proxy-relative path AND tokenized like every internal link.
	if !strings.Contains(cs, `href="/owa/help?_pft=`+token+`"`) {
		t.Fatalf("declared alternate host must be internal + tokenized in the clone:\n%s", cs)
	}
	if !strings.Contains(cs, `href="http://external.example.net/cdn.js"`) {
		t.Fatalf("undeclared external host must stay absolute in the clone:\n%s", cs)
	}

	// --- live asset: sub_filter #2 rewrites the proxied CSS response ---
	cssResp, err := http.Get("http://" + st.Addr + "/owa/theme.css")
	if err != nil {
		t.Fatalf("GET theme.css through proxy: %v", err)
	}
	cssBody, _ := io.ReadAll(cssResp.Body)
	_ = cssResp.Body.Close()
	if cssResp.StatusCode != http.StatusOK {
		t.Fatalf("theme.css: want 200, got %d", cssResp.StatusCode)
	}
	if !strings.Contains(string(cssBody), "#CSS-REWRITTEN") || strings.Contains(string(cssBody), "#CSS-MARKER") {
		t.Fatalf("sub_filter must rewrite the live CSS response, got %q", string(cssBody))
	}

	// --- alternate host is answered by the same listener (live path) ---
	altReq, err := http.NewRequest(http.MethodGet, "http://"+st.Addr+"/owa/theme.css", nil)
	if err != nil {
		t.Fatalf("alt request: %v", err)
	}
	altReq.Host = "alte.v2.test"
	altResp, err := http.DefaultClient.Do(altReq)
	if err != nil {
		t.Fatalf("GET theme.css via alternate host: %v", err)
	}
	altBody, _ := io.ReadAll(altResp.Body)
	_ = altResp.Body.Close()
	if altResp.StatusCode != http.StatusOK || !strings.Contains(string(altBody), "#CSS-REWRITTEN") {
		t.Fatalf("alternate-host request: want 200 rewritten, got %d (%q)", altResp.StatusCode, string(altBody))
	}

	// --- POST the login form THROUGH the proxy: capture + rewrite + tokens ---
	proxyURL := "http://" + st.Addr + "/owa/auth/logon.aspx?_pft=" + url.QueryEscape(token)
	form := url.Values{"username": {"victim@v2.test"}, "password": {"hunter2"}}
	resp, err := http.Post(proxyURL, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("post through proxy: %v", err)
	}
	postBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxy forward: want 200 from upstream, got %d", resp.StatusCode)
	}
	if !strings.Contains(string(postBody), "OK-REWRITTEN") || strings.Contains(string(postBody), "OK-BODY-MARKER") {
		t.Fatalf("sub_filter must rewrite the success response, got %q", string(postBody))
	}

	up.mu.Lock()
	gotBody, gotPFT, hits := up.lastBody, up.lastPFT, up.hits
	up.mu.Unlock()
	if hits != 1 {
		t.Fatalf("upstream hits: want 1, got %d", hits)
	}
	if !strings.Contains(gotBody, "username=victim") || !strings.Contains(gotBody, "password=hunter2") {
		t.Fatalf("upstream must receive full body unmodified, got %q", gotBody)
	}
	if gotPFT != "" {
		t.Fatalf("victim token must be stripped before upstream, got _pft=%q", gotPFT)
	}

	// --- vault: both rows present under full_capture; values only in ciphertext ---
	waitForVaultRows(t, ctx, pool, camp, "creds", 1)
	waitForVaultRows(t, ctx, pool, camp, "session", 1)

	cip, err := crypto.New(strings.Repeat("ab", 32)) // identical to newAPI's cipher
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	needles := map[string][]string{
		"creds":   {"victim@v2.test", "hunter2"},
		"session": {"V2-SESSION-SECRET", "TOK-9f3d", "ABC123", `"set_cookie"`},
	}
	decrypted := map[string]string{}
	for kind, want := range needles {
		var enc string
		if err := pool.QueryRow(ctx, `SELECT payload_enc FROM capture_vault WHERE campaign_id=$1 AND kind=$2`, camp, kind).Scan(&enc); err != nil {
			t.Fatalf("read vault row %s: %v", kind, err)
		}
		plain, err := cip.Decrypt(tn.ID, enc)
		if err != nil {
			t.Fatalf("decrypt %s payload: %v", kind, err)
		}
		decrypted[kind] = string(plain)
		for _, n := range want {
			if !strings.Contains(decrypted[kind], n) {
				t.Fatalf("decrypted %s payload must contain %q, got %s", kind, n, decrypted[kind])
			}
		}
	}
	// token_capture values are structured members of the session payload.
	var sessPayload map[string]any
	if err := json.Unmarshal([]byte(decrypted["session"]), &sessPayload); err != nil {
		t.Fatalf("session payload not JSON: %v (%s)", err, decrypted["session"])
	}
	toks, _ := sessPayload["tokens"].(map[string]any)
	if toks == nil || toks["csrf_token"] != "TOK-9f3d" || toks["request_id"] != "ABC123" {
		t.Fatalf("session payload tokens wrong: %v", sessPayload["tokens"])
	}

	// --- names-only boundary intact: no event row carries any captured value ---
	for _, secret := range []string{"hunter2", "V2-SESSION-SECRET", "TOK-9f3d", "ABC123"} {
		n := count(t, ctx, pool, `SELECT count(*) FROM events e WHERE e.campaign_id=$1 AND to_jsonb(e)::text LIKE $2`, camp, "%"+secret+"%")
		if n != 0 {
			t.Fatalf("names-only boundary broken: %d event rows contain %q", n, secret)
		}
	}
	// token NAMES (shape, never values) are visible in the names-only event.
	if n := count(t, ctx, pool, `SELECT count(*) FROM events e WHERE e.campaign_id=$1 AND to_jsonb(e)::text LIKE '%csrf_token%'`, camp); n < 1 {
		t.Fatalf("session event metadata must carry token names, got %d", n)
	}

	// --- stop: listener freed, audits written ---
	if c, b := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/stop", opTok, nil); c != http.StatusOK {
		t.Fatalf("proxy stop: want 200, got %d (%s)", c, b)
	}
	if c, b := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/proxy/status", opTok, nil); c != http.StatusOK || !strings.Contains(b, `"running":false`) {
		t.Fatalf("proxy status after stop: want running false, got %d (%s)", c, b)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='campaign.proxy.start'`, tn.ID); n != 1 {
		t.Fatalf("proxy.start audit: want 1, got %d", n)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='campaign.proxy.stop'`, tn.ID); n != 1 {
		t.Fatalf("proxy.stop audit: want 1, got %d", n)
	}
}
