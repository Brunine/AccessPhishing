package integration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"phishforge/internal/api"
	"phishforge/internal/apikey"
	"phishforge/internal/crypto"
	"phishforge/internal/tenant"
)

// quotaItem mirrors one quotas.Status row in the GET /quotas response.
type quotaItem struct {
	Resource string `json:"resource"`
	Used     int    `json:"used"`
	Limit    *int   `json:"limit"`
}

type quotaGetResp struct {
	Enforcing bool        `json:"enforcing"`
	Items     []quotaItem `json:"items"`
}

func quotaOf(t *testing.T, items []quotaItem, resource string) quotaItem {
	t.Helper()
	for _, it := range items {
		if it.Resource == resource {
			return it
		}
	}
	t.Fatalf("resource %q not present in quota items", resource)
	return quotaItem{}
}

// newEnforcingAPI builds an httptest server with PF_QUOTAS_ENFORCE on so the
// create-path quota guard actually rejects at the cap.
func newEnforcingAPI(t *testing.T, pool *pgxpool.Pool) *httptest.Server {
	t.Helper()
	cip, err := crypto.New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	srv := httptest.NewServer(api.NewServer(api.Deps{
		Pool: pool, BaseURL: "http://base.local", Cipher: cip, Enqueuer: &fakeEnqueuer{},
		QuotasEnforce: true,
	}).Router())
	return srv
}

// TestTenantQuotasReportOnly covers the GET/PUT surface with the default
// (report-only) server: the RBAC split, cross-tenant 404 masking, validation,
// the null-clears-cap roundtrip, in-tx auditing, and that an over-cap create is
// allowed while enforcement is off.
func TestTenantQuotasReportOnly(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tenants := tenant.NewRepository()
	tn, err := tenants.Create(ctx, pool, "Quota Co", "q-"+short())
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	otherTN, err := tenants.Create(ctx, pool, "Other Co", "qo-"+short())
	if err != nil {
		t.Fatalf("create other tenant: %v", err)
	}

	opID := createUser(t, ctx, pool, tn.ID, "op@q.test", "operator")
	viewerID := createUser(t, ctx, pool, tn.ID, "view@q.test", "viewer")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@q.test", "admin")
	adminOtherID := createUser(t, ctx, pool, otherTN.ID, "adm@qo.test", "admin")

	keys := apikey.NewService(pool)
	opTok, _, _ := keys.Create(ctx, tn.ID, opID, "op")
	viewTok, _, _ := keys.Create(ctx, tn.ID, viewerID, "view")
	adminTok, _, _ := keys.Create(ctx, tn.ID, adminID, "adm")
	adminOtherTok, _, _ := keys.Create(ctx, otherTN.ID, adminOtherID, "adm-other")

	srv, _ := newAPI(t, pool) // report-only (default)
	defer srv.Close()

	base := "/api/v1/tenants/" + tn.ID.String()
	other := "/api/v1/tenants/" + otherTN.ID.String()

	// --- default GET: 13 items, all uncapped, enforcing=false ---
	code, body := do(t, srv.URL, http.MethodGet, base+"/quotas", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("get quotas: want 200, got %d (%s)", code, body)
	}
	var gr quotaGetResp
	mustJSON(t, body, &gr)
	if gr.Enforcing {
		t.Fatalf("report-only server must report enforcing=false")
	}
	if len(gr.Items) != 13 {
		t.Fatalf("want 13 quota items, got %d", len(gr.Items))
	}
	if gr.Items[0].Resource != "campaigns" || gr.Items[12].Resource != "dns_credentials" {
		t.Fatalf("items not in stable enum order: first=%s last=%s", gr.Items[0].Resource, gr.Items[12].Resource)
	}
	for _, it := range gr.Items {
		if it.Limit != nil {
			t.Fatalf("resource %s should start uncapped, got limit=%d", it.Resource, *it.Limit)
		}
	}

	// --- RBAC: viewer cannot read; operator cannot write ---
	if code, _ := do(t, srv.URL, http.MethodGet, base+"/quotas", viewTok, nil); code != http.StatusForbidden {
		t.Fatalf("viewer get quotas: want 403, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodPut, base+"/quotas/campaigns", opTok, map[string]any{"limit": 5}); code != http.StatusForbidden {
		t.Fatalf("operator put quota: want 403, got %d", code)
	}

	// --- admin PUT set campaigns=5 ---
	code, body = do(t, srv.URL, http.MethodPut, base+"/quotas/campaigns", adminTok, map[string]any{"limit": 5})
	if code != http.StatusOK {
		t.Fatalf("set campaigns=5: want 200, got %d (%s)", code, body)
	}
	var put struct {
		Resource string `json:"resource"`
		Limit    *int   `json:"limit"`
	}
	mustJSON(t, body, &put)
	if put.Resource != "campaigns" || put.Limit == nil || *put.Limit != 5 {
		t.Fatalf("set campaigns=5: wrong response %+v", put)
	}
	code, body = do(t, srv.URL, http.MethodGet, base+"/quotas", opTok, nil)
	mustJSON(t, body, &gr)
	if it := quotaOf(t, gr.Items, "campaigns"); it.Limit == nil || *it.Limit != 5 {
		t.Fatalf("campaigns cap not persisted: %+v", it)
	}

	// --- null clears the cap (back to uncapped) ---
	code, body = do(t, srv.URL, http.MethodPut, base+"/quotas/campaigns", adminTok, map[string]any{"limit": nil})
	if code != http.StatusOK {
		t.Fatalf("clear campaigns: want 200, got %d (%s)", code, body)
	}
	mustJSON(t, body, &put)
	if put.Limit != nil {
		t.Fatalf("clear campaigns: want null limit, got %+v", put)
	}
	code, body = do(t, srv.URL, http.MethodGet, base+"/quotas", opTok, nil)
	mustJSON(t, body, &gr)
	if it := quotaOf(t, gr.Items, "campaigns"); it.Limit != nil {
		t.Fatalf("campaigns cap not cleared: %+v", it)
	}

	// --- validation: unknown resource, negative limit, missing limit ---
	if code, _ := do(t, srv.URL, http.MethodPut, base+"/quotas/bogus", adminTok, map[string]any{"limit": 5}); code != http.StatusBadRequest {
		t.Fatalf("unknown resource: want 400, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodPut, base+"/quotas/campaigns", adminTok, map[string]any{"limit": -1}); code != http.StatusBadRequest {
		t.Fatalf("negative limit: want 400, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodPut, base+"/quotas/campaigns", adminTok, map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("missing limit: want 400, got %d", code)
	}

	// --- cross-tenant masking ---
	if code, _ := do(t, srv.URL, http.MethodGet, other+"/quotas", opTok, nil); code != http.StatusNotFound {
		t.Fatalf("cross-tenant operator get: want 404, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodGet, other+"/quotas", adminOtherTok, nil); code != http.StatusOK {
		t.Fatalf("admin-of-other get own: want 200, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodGet, other+"/quotas", adminTok, nil); code != http.StatusOK {
		t.Fatalf("platform admin cross-tenant get: want 200, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodGet, "/api/v1/tenants/00000000-0000-0000-0000-000000000000/quotas", adminTok, nil); code != http.StatusNotFound {
		t.Fatalf("unknown tenant get: want 404, got %d", code)
	}
	// An admin PUT against an unknown tenant is a 404, not a silent create.
	if code, _ := do(t, srv.URL, http.MethodPut, "/api/v1/tenants/00000000-0000-0000-0000-000000000000/quotas/campaigns", adminTok, map[string]any{"limit": 1}); code != http.StatusNotFound {
		t.Fatalf("unknown tenant put: want 404, got %d", code)
	}

	// --- report-only: an over-cap create is allowed while enforcement is off ---
	code, _ = do(t, srv.URL, http.MethodPut, base+"/quotas/campaigns", adminTok, map[string]any{"limit": 0})
	if code != http.StatusOK {
		t.Fatalf("set campaigns=0: want 200, got %d", code)
	}
	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns", opTok, map[string]any{"name": "over-cap"}); code != http.StatusCreated {
		t.Fatalf("report-only over-cap create: want 201, got %d (%s)", code, body)
	}
	code, body = do(t, srv.URL, http.MethodGet, base+"/quotas", opTok, nil)
	mustJSON(t, body, &gr)
	if it := quotaOf(t, gr.Items, "campaigns"); it.Limit == nil || *it.Limit != 0 || it.Used < 1 {
		t.Fatalf("report-only usage/limit wrong: %+v", it)
	}

	// --- in-tx audit: one tenant.quota.update per successful PUT (set 5,
	// clear null, set 0 = 3); rejected PUTs leave no row; no cross-tenant leak ---
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='tenant.quota.update'`, tn.ID); n != 3 {
		t.Fatalf("tenant.quota.update audit: want 3, got %d", n)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='tenant.quota.update'`, otherTN.ID); n != 0 {
		t.Fatalf("no cross-tenant audit leak expected, got %d", n)
	}
}

// TestQuotaEnforcement covers the hybrid gate ON: rejection at the cap, the
// limit-0 freeze, null-clears-then-allows, and a concurrent double-create at
// limit 1 resolving to exactly one success.
func TestQuotaEnforcement(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tenants := tenant.NewRepository()
	tn, err := tenants.Create(ctx, pool, "Enforce Co", "e-"+short())
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	opID := createUser(t, ctx, pool, tn.ID, "op@e.test", "operator")
	adminID := createUser(t, ctx, pool, tn.ID, "adm@e.test", "admin")

	keys := apikey.NewService(pool)
	opTok, _, _ := keys.Create(ctx, tn.ID, opID, "op")
	adminTok, _, _ := keys.Create(ctx, tn.ID, adminID, "adm")

	srv := newEnforcingAPI(t, pool)
	defer srv.Close()

	base := "/api/v1/tenants/" + tn.ID.String()

	if code, body := do(t, srv.URL, http.MethodGet, base+"/quotas", opTok, nil); code != http.StatusOK {
		t.Fatalf("get quotas: %d (%s)", code, body)
	} else {
		var gr quotaGetResp
		mustJSON(t, body, &gr)
		if !gr.Enforcing {
			t.Fatalf("enforcing server must report enforcing=true")
		}
	}

	// --- cap campaigns at 1: first create ok, second rejected ---
	if code, _ := do(t, srv.URL, http.MethodPut, base+"/quotas/campaigns", adminTok, map[string]any{"limit": 1}); code != http.StatusOK {
		t.Fatalf("set campaigns=1: %d", code)
	}
	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns", opTok, map[string]any{"name": "c1"}); code != http.StatusCreated {
		t.Fatalf("campaign #1: want 201, got %d (%s)", code, body)
	}
	code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns", opTok, map[string]any{"name": "c2"})
	if code != http.StatusForbidden {
		t.Fatalf("campaign #2 at cap: want 403, got %d (%s)", code, body)
	}
	if !strings.Contains(body, "quota exceeded for campaigns") || !strings.Contains(body, "used 1 of 1") {
		t.Fatalf("403 detail missing resource/used/limit: %s", body)
	}

	// --- null clears the cap: the previously-rejected create now succeeds ---
	if code, _ := do(t, srv.URL, http.MethodPut, base+"/quotas/campaigns", adminTok, map[string]any{"limit": nil}); code != http.StatusOK {
		t.Fatalf("clear campaigns: %d", code)
	}
	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns", opTok, map[string]any{"name": "c2-again"}); code != http.StatusCreated {
		t.Fatalf("campaign after clear: want 201, got %d (%s)", code, body)
	}

	// --- limit 0 freeze on templates ---
	if code, _ := do(t, srv.URL, http.MethodPut, base+"/quotas/templates", adminTok, map[string]any{"limit": 0}); code != http.StatusOK {
		t.Fatalf("set templates=0: %d", code)
	}
	code, body = do(t, srv.URL, http.MethodPost, "/api/v1/templates", opTok, map[string]any{
		"kind": "email", "name": "frozen", "subject": "s", "body": "b",
	})
	if code != http.StatusForbidden {
		t.Fatalf("template at limit 0: want 403, got %d (%s)", code, body)
	}

	// --- concurrent double-create at limit 1 (clients, from 0) -> exactly one
	// success; the per-(tenant,resource) advisory lock serializes the
	// count-then-insert window ---
	if code, _ := do(t, srv.URL, http.MethodPut, base+"/quotas/clients", adminTok, map[string]any{"limit": 1}); code != http.StatusOK {
		t.Fatalf("set clients=1: %d", code)
	}
	const racers = 5
	var wg sync.WaitGroup
	codes := make([]int, racers)
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, _ := do(t, srv.URL, http.MethodPost, "/api/v1/clients", opTok, map[string]any{"name": "race-" + short()})
			codes[i] = c
		}(i)
	}
	wg.Wait()
	var created, rejected int
	for _, c := range codes {
		switch c {
		case http.StatusCreated:
			created++
		case http.StatusForbidden:
			rejected++
		default:
			t.Fatalf("unexpected status in race: %d", c)
		}
	}
	if created != 1 || rejected != racers-1 {
		t.Fatalf("concurrent create at limit 1: want 1 success / %d rejected, got %d / %d", racers-1, created, rejected)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM clients WHERE tenant_id=$1`, tn.ID); n != 1 {
		t.Fatalf("exactly one client row expected after the race, got %d", n)
	}
}
