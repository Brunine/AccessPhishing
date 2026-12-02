package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"phishforge/internal/apikey"
	"phishforge/internal/tenant"
)

// TestTenantProvisioning covers the M13b provisioning surface: POST /tenants
// with an optional bootstrap block atomically provisions tenant + initial
// admin user + first API key (the minted token authenticates immediately),
// every step is audited, the plaintext token never reaches the audit log, the
// no-bootstrap path is unchanged, and any failure rolls back the WHOLE
// provisioning (no half-provisioned tenants).
func TestTenantProvisioning(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	// The provisioning principal: an admin of an existing tenant A.
	tenants := tenant.NewRepository()
	tnA, err := tenants.Create(ctx, pool, "Platform Co", "plat-"+short())
	if err != nil {
		t.Fatalf("create tenant A: %v", err)
	}
	adminAID := createUser(t, ctx, pool, tnA.ID, "adm@plat.test", "admin")
	opAID := createUser(t, ctx, pool, tnA.ID, "op@plat.test", "operator")
	keys := apikey.NewService(pool)
	adminATok, _, _ := keys.Create(ctx, tnA.ID, adminAID, "adm")
	opATok, _, _ := keys.Create(ctx, tnA.ID, opAID, "op")

	srv, _ := newAPI(t, pool)
	defer srv.Close()

	bootstrapEmail := "ops@prov-" + short() + "@acme.test"

	// --- happy path: bootstrap defaults (role=admin, key_name=bootstrap) ---
	code, body := do(t, srv.URL, http.MethodPost, "/api/v1/tenants", adminATok, map[string]any{
		"name": "Provisioned Co",
		"slug": "prov-" + short(),
		"bootstrap": map[string]any{
			"email": bootstrapEmail,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision: want 201, got %d (%s)", code, body)
	}
	var resp struct {
		ID        string `json:"id"`
		Slug      string `json:"slug"`
		Bootstrap *struct {
			User struct {
				ID    string `json:"id"`
				Email string `json:"email"`
				Role  string `json:"role"`
			} `json:"user"`
			APIKeyID string `json:"api_key_id"`
			Token    string `json:"token"`
		} `json:"bootstrap"`
	}
	mustJSON(t, body, &resp)
	if resp.Bootstrap == nil || resp.ID == "" {
		t.Fatalf("bootstrap block missing in response: %s", body)
	}
	if !strings.HasPrefix(resp.Bootstrap.Token, "pf_") {
		t.Fatalf("token malformed: %q", resp.Bootstrap.Token)
	}
	if resp.Bootstrap.User.Role != "admin" || resp.Bootstrap.User.Email != bootstrapEmail {
		t.Fatalf("bootstrap user wrong: %+v", resp.Bootstrap.User)
	}
	if resp.Bootstrap.APIKeyID == "" {
		t.Fatalf("api_key_id missing")
	}
	tenantBID := resp.ID

	// --- the minted token authenticates immediately (usable tenant) ---
	if code, body := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns", resp.Bootstrap.Token, nil); code != http.StatusOK {
		t.Fatalf("bootstrapped token must authenticate: want 200, got %d (%s)", code, body)
	}

	// --- DB state: user + key rows exist in the new tenant ---
	var ucount int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM users WHERE tenant_id=$1 AND lower(email)=lower($2) AND role='admin' AND status='active'`,
		tenantBID, bootstrapEmail).Scan(&ucount); err != nil || ucount != 1 {
		t.Fatalf("bootstrap admin user row: count=%d err=%v", ucount, err)
	}
	var kname string
	if err := pool.QueryRow(ctx,
		`SELECT k.name FROM api_keys k WHERE k.id=$1 AND k.tenant_id=$2 AND k.revoked_at IS NULL`,
		resp.Bootstrap.APIKeyID, tenantBID).Scan(&kname); err != nil {
		t.Fatalf("bootstrap api key row: %v", err)
	}
	if kname != "bootstrap" {
		t.Fatalf("default key name: want bootstrap, got %q", kname)
	}

	// --- audits: tenant.create under the CALLER's tenant; user.create and
	// apikey.create under the NEW tenant (resource-tenant precedent) ---
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='tenant.create'`, tnA.ID); n != 1 {
		t.Fatalf("tenant.create audit: want 1, got %d", n)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action IN ('user.create','apikey.create')`, tenantBID); n != 2 {
		t.Fatalf("bootstrap audits in new tenant: want 2, got %d", n)
	}

	// --- the plaintext token must never reach the audit log ---
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE position('pf_' in metadata::text) > 0`); n != 0 {
		t.Fatalf("token material leaked into audit_log: %d rows", n)
	}

	// --- no-bootstrap path: unchanged bare tenant, no users, no keys ---
	code, body = do(t, srv.URL, http.MethodPost, "/api/v1/tenants", adminATok, map[string]any{
		"name": "Bare Co",
		"slug": "bare-" + short(),
	})
	if code != http.StatusCreated {
		t.Fatalf("bare create: want 201, got %d (%s)", code, body)
	}
	var bare map[string]any
	mustJSON(t, body, &bare)
	if _, ok := bare["bootstrap"]; ok {
		t.Fatalf("bare response must not carry a bootstrap block: %s", body)
	}
	bareID := bare["id"].(string)
	if n := count(t, ctx, pool, `SELECT count(*) FROM users WHERE tenant_id=$1`, bareID); n != 0 {
		t.Fatalf("bare tenant must have no users, got %d", n)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM api_keys WHERE tenant_id=$1`, bareID); n != 0 {
		t.Fatalf("bare tenant must have no api keys, got %d", n)
	}

	// --- slug conflict rolls back the WHOLE provisioning (atomicity) ---
	dupSlug := "dup-" + short()
	if _, err := tenants.Create(ctx, pool, "Dup Co", dupSlug); err != nil {
		t.Fatalf("pre-create dup tenant: %v", err)
	}
	conflictEmail := "clash@dup-" + short() + ".test"
	code, _ = do(t, srv.URL, http.MethodPost, "/api/v1/tenants", adminATok, map[string]any{
		"name": "Dup Again",
		"slug": dupSlug,
		"bootstrap": map[string]any{
			"email": conflictEmail,
		},
	})
	if code != http.StatusConflict {
		t.Fatalf("slug conflict: want 409, got %d", code)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM users WHERE lower(email)=lower($1)`, conflictEmail); n != 0 {
		t.Fatalf("409 must roll back the bootstrap user, found %d", n)
	}

	// --- invalid bootstrap payloads are 400 BEFORE anything is created ---
	badSlug := "bad-" + short()
	code, _ = do(t, srv.URL, http.MethodPost, "/api/v1/tenants", adminATok, map[string]any{
		"name": "Bad Co", "slug": badSlug,
		"bootstrap": map[string]any{"email": "not-an-email"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("invalid email: want 400, got %d", code)
	}
	code, _ = do(t, srv.URL, http.MethodPost, "/api/v1/tenants", adminATok, map[string]any{
		"name": "Bad Co", "slug": badSlug,
		"bootstrap": map[string]any{"email": "x@y.test", "role": "superuser"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("invalid role: want 400, got %d", code)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM tenants WHERE slug=$1`, badSlug); n != 0 {
		t.Fatalf("rejected bootstrap must not create the tenant, found %d", n)
	}

	// --- RBAC: operator cannot provision tenants ---
	code, _ = do(t, srv.URL, http.MethodPost, "/api/v1/tenants", opATok, map[string]any{
		"name": "Nope Co", "slug": "nope-" + short(),
	})
	if code != http.StatusForbidden {
		t.Fatalf("operator provision: want 403, got %d", code)
	}
}
