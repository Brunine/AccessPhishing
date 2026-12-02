// capture_vault_purge_test.go — M12 Phase D: the worker vault purge job
// (ADR-0003 rule 6).
//
// Covers the retention contract against a real ingested vault:
//   - per-kind retention: creds rows purge against
//     credential_retention_days, session rows against
//     session_retention_days — a row within its window survives;
//   - auto_purge=false skips the tenant entirely; flipping it back on lets
//     the next pass purge;
//   - 0 retention days purges at the next pass;
//   - every deleted row is audited (capturevault.purge, system actor) in the
//     same transaction as the delete; the names-only events rows survive.
//
// Rows are aged by rewriting captured_at on real ingested vault rows, then
// capturevault.NewPurger(pool).PurgeOnce is invoked directly (the worker's
// ticker wiring is compile-checked; the purge semantics are what is under
// test here).
package integration

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"phishforge/internal/capturevault"
)

// ageVaultRows rewrites captured_at for one campaign's vault rows of one kind,
// making them `interval` old (e.g. "3 days"). Test-controlled literals only.
func ageVaultRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, campaignID uuid.UUID, kind, interval string) {
	t.Helper()
	if _, err := pool.Exec(ctx,
		`UPDATE capture_vault SET captured_at = now() - interval '`+interval+`'
		 WHERE campaign_id=$1 AND kind='`+kind+`'`, campaignID); err != nil {
		t.Fatalf("age vault rows kind=%s: %v", kind, err)
	}
}

// vaultCount returns the campaign's capture_vault row count for one kind.
func vaultCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, campaignID uuid.UUID, kind string) int {
	t.Helper()
	return count(t, ctx, pool, `SELECT count(*) FROM capture_vault WHERE campaign_id=$1 AND kind=$2`, campaignID, kind)
}

// auditPurgeCount returns the tenant's capturevault.purge audit row count.
func auditPurgeCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID uuid.UUID) int {
	t.Helper()
	return count(t, ctx, pool,
		`SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='capturevault.purge'`, tenantID)
}

func TestVaultPurge_RetentionAndAutoPurge(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tn := mkTenant(t, ctx, pool, "PurgeCo")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@purge.test", "admin")
	adminTok := mkKey(t, ctx, pool, tn.ID, adminID, "adm")

	srv, _ := newAPI(t, pool)
	defer srv.Close()
	setCaptureFull(t, srv.URL, adminTok, tn.ID)

	engID, bearer := seedEngineWithToken(t, ctx, pool, tn.ID)
	engageID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, adminID)
	contactID := createContact(t, ctx, pool, tn.ID, "victim@purge.test")
	camp1 := mustCampaign(t, srv.URL, adminTok, "purge-camp-1", engageID)
	if code, body := launch(t, srv.URL, adminTok, camp1, contactID, nil); code != http.StatusOK {
		t.Fatalf("launch camp1: want 200, got %d (%s)", code, body)
	}
	tok := firstRecipientToken(t, srv.URL, adminTok, camp1)

	// One creds + one session capture through the real ingest path.
	now := time.Now().UTC().Format(time.RFC3339)
	batch := map[string]any{"events": []map[string]any{
		{
			"engine_id": engID.String(), "recipient_token": tok, "kind": "creds",
			"payload": map[string]any{"fields": map[string]string{"username": "PURGEUSER1", "password": "PURGEPASS1"}},
			"ts":      now,
		},
		{
			"engine_id": engID.String(), "recipient_token": tok, "kind": "session",
			"payload": map[string]any{"cookies": map[string]string{"SESSIONID": "PURGESESS1"}},
			"ts":      now,
		},
	}}
	code, body := postEngineBody(t, srv.URL, engID, bearer, batch)
	if code != http.StatusOK {
		t.Fatalf("seed batch: want 200, got %d (%s)", code, body)
	}
	if accepted, results := parseBatchResults(t, body); accepted != 2 || len(results) != 2 {
		t.Fatalf("seed batch result: accepted=%d results=%v (%s)", accepted, results, body)
	}
	if got := vaultCount(t, ctx, pool, camp1, "creds"); got != 1 {
		t.Fatalf("seeded creds vault rows: want 1, got %d", got)
	}
	if got := vaultCount(t, ctx, pool, camp1, "session"); got != 1 {
		t.Fatalf("seeded session vault rows: want 1, got %d", got)
	}

	// Retention policy through the API: creds 1 day, sessions 30 days.
	if code, body = do(t, srv.URL, http.MethodPatch,
		"/api/v1/tenants/"+tn.ID.String()+"/policy", adminTok,
		map[string]any{"credential_retention_days": 1, "session_retention_days": 30}); code != http.StatusOK {
		t.Fatalf("patch retention policy: want 200, got %d (%s)", code, body)
	}

	// Age both rows to 3 days: creds is past its 1-day window, session is
	// within its 30-day window.
	ageVaultRows(t, ctx, pool, camp1, "creds", "3 days")
	ageVaultRows(t, ctx, pool, camp1, "session", "3 days")

	purger := capturevault.NewPurger(pool)
	n, err := purger.PurgeOnce(ctx)
	if err != nil {
		t.Fatalf("purge pass 1: %v", err)
	}
	if n != 1 {
		t.Fatalf("purge pass 1: want exactly the expired creds row (1), got %d", n)
	}
	if got := vaultCount(t, ctx, pool, camp1, "creds"); got != 0 {
		t.Fatalf("expired creds row must be purged, got %d", got)
	}
	if got := vaultCount(t, ctx, pool, camp1, "session"); got != 1 {
		t.Fatalf("session row within its window must survive, got %d", got)
	}

	// The names-only events rows survive the vault purge.
	if fields, _, _, _ := credsRow(t, ctx, pool, camp1); fields != "password,username" {
		t.Fatalf("creds names-only event must survive the purge: fields=%q", fields)
	}
	if cookies, _, _, _, _ := sessionRow(t, ctx, pool, camp1); cookies != "SESSIONID" {
		t.Fatalf("session names-only event must survive the purge: cookies=%q", cookies)
	}

	// The purge is audited in-tx, with the system actor and the row's kind.
	if got := auditPurgeCount(t, ctx, pool, tn.ID); got != 1 {
		t.Fatalf("purge audit rows: want 1, got %d", got)
	}
	var meta string
	if err := pool.QueryRow(ctx,
		`SELECT metadata::text FROM audit_log WHERE tenant_id=$1 AND action='capturevault.purge'`,
		tn.ID).Scan(&meta); err != nil {
		t.Fatalf("read purge audit row: %v", err)
	}
	var am map[string]any
	mustJSON(t, meta, &am)
	if am["kind"] != "creds" || am["by"] != "system.vault_purge" {
		t.Fatalf("purge audit metadata wrong: %s", meta)
	}

	// 0 retention days purges at the next pass; an empty vault purges nothing
	// (idempotent no-op).
	if code, body = do(t, srv.URL, http.MethodPatch,
		"/api/v1/tenants/"+tn.ID.String()+"/policy", adminTok,
		map[string]any{"session_retention_days": 0}); code != http.StatusOK {
		t.Fatalf("patch zero session retention: want 200, got %d (%s)", code, body)
	}
	if n, err = purger.PurgeOnce(ctx); err != nil || n != 1 {
		t.Fatalf("purge pass 2 (0-day session retention): want 1, got %d err=%v", n, err)
	}
	if got := vaultCount(t, ctx, pool, camp1, "session"); got != 0 {
		t.Fatalf("0-day retention must purge the session row, got %d", got)
	}
	if n, err = purger.PurgeOnce(ctx); err != nil || n != 0 {
		t.Fatalf("purge on empty vault: want 0, got %d err=%v", n, err)
	}
	if got := auditPurgeCount(t, ctx, pool, tn.ID); got != 2 {
		t.Fatalf("purge audit rows after pass 2: want 2, got %d", got)
	}

	// auto_purge=false skips the tenant entirely; flipping it back on lets the
	// next pass purge the now-aged row.
	camp2 := mustCampaign(t, srv.URL, adminTok, "purge-camp-2", engageID)
	contact2 := createContact(t, ctx, pool, tn.ID, "victim2@purge.test")
	if code, body = launch(t, srv.URL, adminTok, camp2, contact2, nil); code != http.StatusOK {
		t.Fatalf("launch camp2: want 200, got %d (%s)", code, body)
	}
	tok2 := firstRecipientToken(t, srv.URL, adminTok, camp2)
	batch2 := map[string]any{"events": []map[string]any{{
		"engine_id": engID.String(), "recipient_token": tok2, "kind": "creds",
		"payload": map[string]any{"fields": map[string]string{"username": "PURGEUSER2", "password": "PURGEPASS2"}},
		"ts":      time.Now().UTC().Format(time.RFC3339),
	}}}
	if code, body = postEngineBody(t, srv.URL, engID, bearer, batch2); code != http.StatusOK {
		t.Fatalf("camp2 seed batch: want 200, got %d (%s)", code, body)
	}
	if accepted, results := parseBatchResults(t, body); accepted != 1 || len(results) != 1 || results[0].Status != "accepted" {
		t.Fatalf("camp2 seed batch result: accepted=%d results=%v (%s)", accepted, results, body)
	}
	ageVaultRows(t, ctx, pool, camp2, "creds", "3 days")

	if code, body = do(t, srv.URL, http.MethodPatch,
		"/api/v1/tenants/"+tn.ID.String()+"/policy", adminTok,
		map[string]any{"auto_purge": false}); code != http.StatusOK {
		t.Fatalf("patch auto_purge=false: want 200, got %d (%s)", code, body)
	}
	if n, err = purger.PurgeOnce(ctx); err != nil || n != 0 {
		t.Fatalf("purge with auto_purge=false: want 0, got %d err=%v", n, err)
	}
	if got := vaultCount(t, ctx, pool, camp2, "creds"); got != 1 {
		t.Fatalf("auto_purge=false must keep the expired row, got %d", got)
	}
	if got := auditPurgeCount(t, ctx, pool, tn.ID); got != 2 {
		t.Fatalf("auto_purge=false must not audit purges, want 2, got %d", got)
	}

	if code, body = do(t, srv.URL, http.MethodPatch,
		"/api/v1/tenants/"+tn.ID.String()+"/policy", adminTok,
		map[string]any{"auto_purge": true}); code != http.StatusOK {
		t.Fatalf("patch auto_purge=true: want 200, got %d (%s)", code, body)
	}
	if n, err = purger.PurgeOnce(ctx); err != nil || n != 1 {
		t.Fatalf("purge after re-enabling auto_purge: want 1, got %d err=%v", n, err)
	}
	if got := vaultCount(t, ctx, pool, camp2, "creds"); got != 0 {
		t.Fatalf("re-enabled auto_purge must purge the expired row, got %d", got)
	}
	if got := auditPurgeCount(t, ctx, pool, tn.ID); got != 3 {
		t.Fatalf("purge audit rows after final pass: want 3, got %d", got)
	}
}
