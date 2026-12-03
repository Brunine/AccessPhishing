package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// reloadState is the subset of the proxy RunState the reload tests need.
type reloadState struct {
	Running           bool   `json:"running"`
	Addr              string `json:"addr"`
	Port              int    `json:"port"`
	CloneSnapshotHash string `json:"clone_snapshot_hash"`
	ProfileID         string `json:"profile_id"`
	ProfileVersion    int    `json:"profile_version"`
	ProfileChecksum   string `json:"profile_checksum"`
}

// reloadUpstream serves a distinct, controllable login page per variant so the
// test can observe exactly which snapshot the live proxy serves before and
// after a reload.
type reloadUpstream struct {
	page string
}

func (u *reloadUpstream) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html><html><head><title>`+u.page+`</title></head><body>`+
				`<form method="post" action="http://`+r.Host+`/owa/auth/logon.aspx">`+
				`<input name="username"><input name="password"><input name="flags" type="hidden" value="4">`+
				`</form></body></html>`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
}

// TestAiTMProxyReloadStaleFlow runs the M14c stale/reload cycle end to end:
// start -> status fresh -> profile edit -> status profile_stale=true -> reload
// -> status fresh again + audited campaign.proxy.reload, then the negative
// gates (reload without a running proxy -> 409, foreign campaign -> 404).
func TestAiTMProxyReloadStaleFlow(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	up1 := &reloadUpstream{page: "RELOAD-GEN-1"}
	upstream1 := httptest.NewServer(up1.handler())
	defer upstream1.Close()
	up2 := &reloadUpstream{page: "RELOAD-GEN-2"}
	upstream2 := httptest.NewServer(up2.handler())
	defer upstream2.Close()

	tn := mkTenant(t, ctx, pool, "ReloadCo")
	opID := createUser(t, ctx, pool, tn.ID, "op@reload.test", "operator")
	opTok := mkKey(t, ctx, pool, tn.ID, opID, "op")

	srv, _ := newAPI(t, pool)
	defer srv.Close()

	// Import v1 of the profile pointing at upstream 1.
	profID := mustImport(t, srv.URL, opTok, aitmProfileYAML("owa-reload", upstream1.URL))
	var profChecksum string
	if err := pool.QueryRow(ctx, `SELECT checksum FROM app_profiles WHERE id=$1`, profID).Scan(&profChecksum); err != nil {
		t.Fatalf("read profile checksum: %v", err)
	}

	engID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, opID)
	contactID := createContact(t, ctx, pool, tn.ID, "victim@target.test")
	camp := mustCampaign(t, srv.URL, opTok, "owa-reload-camp", engID)
	if code, body := launch(t, srv.URL, opTok, camp, contactID, &profID); code != http.StatusOK {
		t.Fatalf("launch: want 200, got %d (%s)", code, body)
	}

	// --- start: the running snapshot carries the v1 stamp ---
	code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/start", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("proxy start: want 200, got %d (%s)", code, body)
	}
	var st reloadState
	mustJSON(t, body, &st)
	if !st.Running || st.ProfileChecksum != profChecksum || st.ProfileID != profID.String() {
		t.Fatalf("running stamp mismatch: want id %s checksum %s, got %+v", profID, profChecksum, st)
	}
	startPort := st.Port

	// --- status: fresh (no profile_stale key with a true value) ---
	code, body = do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/proxy/status", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("proxy status: want 200, got %d (%s)", code, body)
	}
	if strings.Contains(body, `"profile_stale":true`) || !strings.Contains(body, `"profile_checksum":"`+profChecksum+`"`) {
		t.Fatalf("status must be fresh with the running checksum, got %s", body)
	}

	// --- edit the bound profile (PUT): checksum drifts, proxy keeps serving v1 ---
	up2ClonedYAML := aitmProfileYAML("owa-reload", upstream2.URL)
	code, body = do(t, srv.URL, http.MethodPut, "/api/v1/profiles/"+profID.String(), opTok, map[string]any{"spec_yaml": up2ClonedYAML})
	if code != http.StatusOK {
		t.Fatalf("profile update: want 200, got %d (%s)", code, body)
	}
	var upd struct {
		Checksum string `json:"checksum"`
		Version  int    `json:"version"`
	}
	mustJSON(t, body, &upd)
	if upd.Checksum == profChecksum {
		t.Fatalf("profile update must change the canonical checksum")
	}

	// --- status: now stale, still serving the frozen v1 snapshot ---
	code, body = do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/proxy/status", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("stale status: want 200, got %d (%s)", code, body)
	}
	if !strings.Contains(body, `"profile_stale":true`) || !strings.Contains(body, `"profile_checksum":"`+profChecksum+`"`) {
		t.Fatalf("status after profile edit must be stale and keep the old running checksum, got %s", body)
	}
	// The live clone is still gen-1 (reload is NEVER automatic).
	if resp, err := http.Get("http://" + st.Addr + "/"); err != nil {
		t.Fatalf("GET live clone: %v", err)
	} else {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if !strings.Contains(string(b), "RELOAD-GEN-1") || strings.Contains(string(b), "RELOAD-GEN-2") {
			t.Fatalf("proxy must keep serving the frozen v1 snapshot until an explicit reload, got %s", b)
		}
	}

	// --- reload: same port, new stamp, gen-2 snapshot served ---
	code, body = do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/reload", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("proxy reload: want 200, got %d (%s)", code, body)
	}
	var rl reloadState
	mustJSON(t, body, &rl)
	if !rl.Running || rl.Port != startPort {
		t.Fatalf("reload must keep the listener alive on the same port: before=%d after=%d", startPort, rl.Port)
	}
	if rl.ProfileChecksum != upd.Checksum || rl.ProfileID != profID.String() {
		t.Fatalf("reload must adopt the new profile stamp: want %s, got %+v", upd.Checksum, rl)
	}
	if rl.CloneSnapshotHash == st.CloneSnapshotHash {
		t.Fatalf("reload must regenerate the clone snapshot (hash must change)")
	}

	// --- post-reload status: fresh again ---
	code, body = do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/proxy/status", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("post-reload status: want 200, got %d (%s)", code, body)
	}
	if strings.Contains(body, `"profile_stale":true`) || !strings.Contains(body, `"profile_checksum":"`+upd.Checksum+`"`) {
		t.Fatalf("post-reload status must be fresh with the new checksum, got %s", body)
	}
	// The live clone now serves gen-2.
	if resp, err := http.Get("http://" + rl.Addr + "/"); err != nil {
		t.Fatalf("GET reloaded clone: %v", err)
	} else {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if !strings.Contains(string(b), "RELOAD-GEN-2") || strings.Contains(string(b), "RELOAD-GEN-1") {
			t.Fatalf("reloaded proxy must serve the new snapshot, got %s", b)
		}
	}

	// --- audit: one campaign.proxy.reload row with the old/new stamps ---
	var metaText string
	if err := pool.QueryRow(ctx,
		`SELECT metadata::text FROM audit_log WHERE tenant_id=$1 AND action='campaign.proxy.reload' AND target_id=$2`,
		tn.ID, camp).Scan(&metaText); err != nil {
		t.Fatalf("read reload audit row: %v", err)
	}
	// Postgres jsonb text rendering inserts a space after ':' — match on the
	// value tokens themselves, not exact serialization.
	var meta struct {
		Old struct {
			ProfileChecksum string `json:"profile_checksum"`
			ProfileVersion  int    `json:"profile_version"`
		} `json:"old"`
		New struct {
			ProfileChecksum string `json:"profile_checksum"`
			ProfileVersion  int    `json:"profile_version"`
		} `json:"new"`
		Port int `json:"port"`
	}
	if err := json.Unmarshal([]byte(metaText), &meta); err != nil {
		t.Fatalf("parse reload audit metadata: %v (%s)", err, metaText)
	}
	if meta.Old.ProfileChecksum != profChecksum || meta.Old.ProfileVersion != 1 {
		t.Fatalf("audit old stamp mismatch: want checksum %s version 1, got %+v", profChecksum, meta)
	}
	if meta.New.ProfileChecksum != upd.Checksum || meta.Port == 0 {
		t.Fatalf("audit new stamp mismatch: want checksum %s and a port, got %+v", upd.Checksum, meta)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='campaign.proxy.reload'`, tn.ID); n != 1 {
		t.Fatalf("reload audit rows: want 1, got %d", n)
	}

	// --- stop, then reload is a conflict (nothing running) ---
	if c, b := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/stop", opTok, nil); c != http.StatusOK {
		t.Fatalf("proxy stop: want 200, got %d (%s)", c, b)
	}
	if c, _ := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/reload", opTok, nil); c != http.StatusConflict {
		t.Fatalf("reload after stop: want 409, got %d", c)
	}

	// --- a foreign campaign id is 404, never a 409/500 (tenant scoping) ---
	if c, _ := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/00000000-0000-0000-0000-000000000001/proxy/reload", opTok, nil); c != http.StatusNotFound {
		t.Fatalf("reload unknown campaign: want 404, got %d", c)
	}
}

// TestAiTMProxyReloadFailClosed covers the reload-side gates that must fail
// before the live proxy is touched: a dead upstream -> 502 (clone fetch), the
// proxy still serving the old snapshot afterwards.
func TestAiTMProxyReloadFailClosed(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	up1 := &reloadUpstream{page: "FAILCLOSED-GEN-1"}
	upstream1 := httptest.NewServer(up1.handler())
	defer upstream1.Close()

	tn := mkTenant(t, ctx, pool, "ReloadFailCo")
	opID := createUser(t, ctx, pool, tn.ID, "op@reloadfail.test", "operator")
	opTok := mkKey(t, ctx, pool, tn.ID, opID, "op")

	srv, _ := newAPI(t, pool)
	defer srv.Close()

	profID := mustImport(t, srv.URL, opTok, aitmProfileYAML("owa-reload-fc", upstream1.URL))
	engID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, opID)
	contactID := createContact(t, ctx, pool, tn.ID, "victim@target.test")
	camp := mustCampaign(t, srv.URL, opTok, "owa-reload-fc-camp", engID)
	if code, body := launch(t, srv.URL, opTok, camp, contactID, &profID); code != http.StatusOK {
		t.Fatalf("launch: want 200, got %d (%s)", code, body)
	}

	code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/start", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("proxy start: want 200, got %d (%s)", code, body)
	}
	var st reloadState
	mustJSON(t, body, &st)

	// Point the profile at a dead upstream (retry bound 127.0.0.1:1), then
	// reload: the clone fetch must fail closed with 502 and leave the live
	// proxy serving the OLD snapshot untouched.
	deadYAML := aitmProfileYAML("owa-reload-fc", "http://127.0.0.1:1")
	if code, body := do(t, srv.URL, http.MethodPut, "/api/v1/profiles/"+profID.String(), opTok, map[string]any{"spec_yaml": deadYAML}); code != http.StatusOK {
		t.Fatalf("profile update (dead upstream): want 200, got %d (%s)", code, body)
	}
	if c, b := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/reload", opTok, nil); c != http.StatusBadGateway {
		t.Fatalf("reload with dead upstream: want 502, got %d (%s)", c, b)
	}

	// The live proxy survived: same port, still the old snapshot.
	if c, b := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp.String()+"/proxy/status", opTok, nil); c != http.StatusOK || !strings.Contains(b, `"profile_stale":true`) {
		t.Fatalf("post-failed-reload status: want 200 stale, got %d (%s)", c, b)
	}
	if resp, err := http.Get("http://" + st.Addr + "/"); err != nil {
		t.Fatalf("GET live clone after failed reload: %v", err)
	} else {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if !strings.Contains(string(b), "FAILCLOSED-GEN-1") {
			t.Fatalf("failed reload must leave the old snapshot serving, got %s", b)
		}
	}
}
