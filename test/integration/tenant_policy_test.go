package integration

import (
	"context"
	"net/http"
	"testing"

	"phishforge/internal/apikey"
	"phishforge/internal/tenant"
)

// TestTenantPolicy covers the M12 policy surface: the 0002 default row is
// readable through the API, PATCH applies partial updates, capture_only
// coerces store_passwords (and rejects an explicit true), validation rejects
// bad values, and the RBAC split is operator-read / admin-write with
// cross-tenant 404 for non-admins.
func TestTenantPolicy(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tenants := tenant.NewRepository()
	tn, err := tenants.Create(ctx, pool, "Policy Co", "pol-"+short())
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	otherTN, err := tenants.Create(ctx, pool, "Other Co", "oth-"+short())
	if err != nil {
		t.Fatalf("create other tenant: %v", err)
	}

	opID := createUser(t, ctx, pool, tn.ID, "op@pol.test", "operator")
	viewerID := createUser(t, ctx, pool, tn.ID, "view@pol.test", "viewer")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@pol.test", "admin")
	adminOtherID := createUser(t, ctx, pool, otherTN.ID, "adm@oth.test", "admin")

	keys := apikey.NewService(pool)
	opTok, _, _ := keys.Create(ctx, tn.ID, opID, "op")
	viewTok, _, _ := keys.Create(ctx, tn.ID, viewerID, "view")
	adminTok, _, _ := keys.Create(ctx, tn.ID, adminID, "adm")
	adminOtherTok, _, _ := keys.Create(ctx, otherTN.ID, adminOtherID, "adm-other")

	srv, _ := newAPI(t, pool)
	defer srv.Close()

	base := "/api/v1/tenants/" + tn.ID.String()
	other := "/api/v1/tenants/" + otherTN.ID.String()

	// --- default policy is readable and capture_only (0002 default) ---
	code, body := do(t, srv.URL, http.MethodGet, base+"/policy", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("get policy: want 200, got %d (%s)", code, body)
	}
	var pol struct {
		TenantID                string `json:"tenant_id"`
		Capture                 string `json:"capture"`
		StorePasswords          bool   `json:"store_passwords"`
		CredentialRetentionDays int    `json:"credential_retention_days"`
		SessionRetentionDays    int    `json:"session_retention_days"`
		EventRetentionDays      int    `json:"event_retention_days"`
		ArtifactRetentionDays   int    `json:"artifact_retention_days"`
		AutoPurge               bool   `json:"auto_purge"`
	}
	mustJSON(t, body, &pol)
	if pol.Capture != "capture_only" || pol.StorePasswords || !pol.AutoPurge ||
		pol.CredentialRetentionDays != 7 || pol.SessionRetentionDays != 3 {
		t.Fatalf("default policy wrong: %+v", pol)
	}

	// --- viewer cannot read (operator gate) ---
	if code, _ := do(t, srv.URL, http.MethodGet, base+"/policy", viewTok, nil); code != http.StatusForbidden {
		t.Fatalf("viewer get policy: want 403, got %d", code)
	}

	// --- operator cannot PATCH (admin gate) ---
	code, _ = do(t, srv.URL, http.MethodPatch, base+"/policy", opTok, map[string]any{
		"capture": "full_capture",
	})
	if code != http.StatusForbidden {
		t.Fatalf("operator patch policy: want 403, got %d", code)
	}

	// --- admin PATCH: switch to full_capture + retention ---
	code, body = do(t, srv.URL, http.MethodPatch, base+"/policy", adminTok, map[string]any{
		"capture":                   "full_capture",
		"credential_retention_days": 14,
		"session_retention_days":    5,
	})
	if code != http.StatusOK {
		t.Fatalf("patch policy: want 200, got %d (%s)", code, body)
	}
	mustJSON(t, body, &pol)
	if pol.Capture != "full_capture" || pol.CredentialRetentionDays != 14 || pol.SessionRetentionDays != 5 {
		t.Fatalf("patched policy wrong: %+v", pol)
	}

	// --- capture_only with explicit store_passwords=true is rejected ---
	code, body = do(t, srv.URL, http.MethodPatch, base+"/policy", adminTok, map[string]any{
		"capture":         "capture_only",
		"store_passwords": true,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("patch capture_only+passwords: want 400, got %d (%s)", code, body)
	}

	// --- bare capture_only PATCH coerces store_passwords to false ---
	code, body = do(t, srv.URL, http.MethodPatch, base+"/policy", adminTok, map[string]any{
		"capture": "capture_only",
	})
	if code != http.StatusOK {
		t.Fatalf("patch capture_only: want 200, got %d (%s)", code, body)
	}
	mustJSON(t, body, &pol)
	if pol.Capture != "capture_only" || pol.StorePasswords {
		t.Fatalf("coerced policy wrong: %+v", pol)
	}

	// --- invalid capture value 400 ---
	code, _ = do(t, srv.URL, http.MethodPatch, base+"/policy", adminTok, map[string]any{
		"capture": "full",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("patch invalid capture: want 400, got %d", code)
	}

	// --- retention out of bounds 400 ---
	code, _ = do(t, srv.URL, http.MethodPatch, base+"/policy", adminTok, map[string]any{
		"session_retention_days": -1,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("patch negative retention: want 400, got %d", code)
	}
	code, _ = do(t, srv.URL, http.MethodPatch, base+"/policy", adminTok, map[string]any{
		"session_retention_days": 3651,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("patch oversized retention: want 400, got %d", code)
	}

	// --- unknown fields rejected ---
	code, _ = do(t, srv.URL, http.MethodPatch, base+"/policy", adminTok, map[string]any{
		"bogus": 1,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("patch unknown field: want 400, got %d", code)
	}

	// --- cross-tenant: operator 404, admin-of-other-tenant reads own, admin reads any ---
	if code, _ := do(t, srv.URL, http.MethodGet, other+"/policy", opTok, nil); code != http.StatusNotFound {
		t.Fatalf("cross-tenant get: want 404, got %d", code)
	}
	code, _ = do(t, srv.URL, http.MethodGet, other+"/policy", adminOtherTok, nil)
	if code != http.StatusOK {
		t.Fatalf("admin-of-other get own: want 200, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodGet, other+"/policy", adminTok, nil); code != http.StatusOK {
		t.Fatalf("platform admin cross-tenant get: want 200, got %d", code)
	}

	// --- unknown tenant 404 ---
	if code, _ := do(t, srv.URL, http.MethodGet, "/api/v1/tenants/00000000-0000-0000-0000-000000000000/policy", adminTok, nil); code != http.StatusNotFound {
		t.Fatalf("unknown tenant: want 404, got %d", code)
	}

	// --- audited: one tenant.policy.update row per successful PATCH, in the
	// target tenant's audit trail (exactly 2 PATCHes above succeed: the
	// full_capture switch and the coerced capture_only switch; every rejected
	// PATCH must leave no audit row) ---
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='tenant.policy.update'`, tn.ID); n != 2 {
		t.Fatalf("tenant.policy.update audit: want 2, got %d", n)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='tenant.policy.update'`, otherTN.ID); n != 0 {
		t.Fatalf("no cross-tenant audit leak expected, got %d", n)
	}
}
