package integration

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"phishforge/internal/apikey"
	"phishforge/internal/tenant"
)

// seedCandidate inserts one domain_candidates row in the given status and
// returns its id. source/score fall back to their column defaults.
func seedCandidate(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID, engagementID, createdBy uuid.UUID, name, status string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := pool.QueryRow(ctx,
		`INSERT INTO domain_candidates (tenant_id, engagement_id, name, status, created_by)
		 VALUES ($1, $2, $3, $4::domain_candidate_status, $5) RETURNING id`,
		tenantID, engagementID, name, status, createdBy).Scan(&id)
	if err != nil {
		t.Fatalf("seed candidate: %v", err)
	}
	return id
}

// TestDomainImportPromotion covers the happy path: importing a purchased domain
// with candidate_id promotes the candidate to 'imported' and writes both the
// domain.create (carrying candidate_id) and candidate.import (from/to +
// engagement_id) audit entries. The import endpoint is engagement-agnostic, so
// the candidate's engagement_id is recovered from the row and recorded.
func TestDomainImportPromotion(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tenants := tenant.NewRepository()
	tn, err := tenants.Create(ctx, pool, "Imp Co", "imp-"+short())
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	opID := createUser(t, ctx, pool, tn.ID, "op@imp.test", "operator")
	opTok, _, _ := apikey.NewService(pool).Create(ctx, tn.ID, opID, "op")

	engID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, opID)
	candID := seedCandidate(t, ctx, pool, tn.ID, engID, opID, "examplea.com", "selected")

	srv, _ := newAPI(t, pool)
	defer srv.Close()

	code, body := do(t, srv.URL, http.MethodPost, "/api/v1/domains", opTok, map[string]any{
		"name":         "examplea.com",
		"candidate_id": candID.String(),
	})
	if code != http.StatusCreated {
		t.Fatalf("import: want 201, got %d (%s)", code, body)
	}
	var created struct {
		ID     uuid.UUID `json:"id"`
		Name   string    `json:"name"`
		Status string    `json:"status"`
	}
	mustJSON(t, body, &created)
	if created.Name != "examplea.com" || created.Status != "pending_verification" {
		t.Fatalf("created domain: %+v", created)
	}

	if s := candidateStatus(t, ctx, pool, candID); s != "imported" {
		t.Fatalf("candidate status after import: want imported, got %q", s)
	}

	// domain.create audit carries the candidate_id link.
	if n := count(t, ctx, pool,
		`SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='domain.create'
		 AND metadata->>'candidate_id'=$2 AND target_id=$3`,
		tn.ID, candID.String(), created.ID.String()); n != 1 {
		t.Fatalf("domain.create audit with candidate_id: want 1, got %d", n)
	}
	// candidate.import audit records from/to + the engagement + domain linkage.
	if n := count(t, ctx, pool,
		`SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='candidate.import'
		 AND target_id=$2 AND metadata->>'from'='selected' AND metadata->>'to'='imported'
		 AND metadata->>'engagement_id'=$3 AND metadata->>'domain_id'=$4`,
		tn.ID, candID.String(), engID.String(), created.ID.String()); n != 1 {
		t.Fatalf("candidate.import audit: want 1 with from/to/engagement/domain, got %d", n)
	}
}

// TestDomainImportIdempotentAndGuards covers the idempotent re-import, the
// non-importable guard (rollback, no domain row), and cross-tenant isolation.
func TestDomainImportIdempotentAndGuards(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tenants := tenant.NewRepository()
	tnA, _ := tenants.Create(ctx, pool, "A", "a-"+short())
	tnB, _ := tenants.Create(ctx, pool, "B", "b-"+short())
	aOp := createUser(t, ctx, pool, tnA.ID, "op@a.test", "operator")
	bOp := createUser(t, ctx, pool, tnB.ID, "op@b.test", "operator")
	aTok, _, _ := apikey.NewService(pool).Create(ctx, tnA.ID, aOp, "a")

	aEng := seedAuthorizedEngagement(t, ctx, pool, tnA.ID, aOp)
	srv, _ := newAPI(t, pool)
	defer srv.Close()
	base := srv.URL

	// --- idempotent re-import: same name + same candidate_id twice ---
	sel := seedCandidate(t, ctx, pool, tnA.ID, aEng, aOp, "dup.com", "selected")
	if code, b := do(t, base, http.MethodPost, "/api/v1/domains", aTok, map[string]any{
		"name": "dup.com", "candidate_id": sel.String(),
	}); code != http.StatusCreated {
		t.Fatalf("first import: want 201, got %d (%s)", code, b)
	}
	// The candidate is now 'imported', so a second identical call is rejected by
	// the guard (409 'candidate already imported') — not a 500 — and the
	// candidate stays imported with exactly one candidate.import entry.
	if code, b := do(t, base, http.MethodPost, "/api/v1/domains", aTok, map[string]any{
		"name": "dup.com", "candidate_id": sel.String(),
	}); code != http.StatusConflict {
		t.Fatalf("second import: want 409, got %d (%s)", code, b)
	}
	if s := candidateStatus(t, ctx, pool, sel); s != "imported" {
		t.Fatalf("candidate after re-import: want imported, got %q", s)
	}
	if n := count(t, ctx, pool,
		`SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='candidate.import' AND target_id=$2`,
		tnA.ID, sel.String()); n != 1 {
		t.Fatalf("candidate.import audit: want exactly 1, got %d", n)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM domains WHERE tenant_id=$1 AND name='dup.com'`, tnA.ID); n != 1 {
		t.Fatalf("dup.com domain rows: want 1, got %d", n)
	}

	// --- guard: a rejected candidate is not importable (409) and the whole tx
	//     rolls back, so no domain row is created ---
	rej := seedCandidate(t, ctx, pool, tnA.ID, aEng, aOp, "rejected.com", "rejected")
	if code, b := do(t, base, http.MethodPost, "/api/v1/domains", aTok, map[string]any{
		"name": "rejected.com", "candidate_id": rej.String(),
	}); code != http.StatusConflict {
		t.Fatalf("rejected import: want 409, got %d (%s)", code, b)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM domains WHERE tenant_id=$1 AND name='rejected.com'`, tnA.ID); n != 0 {
		t.Fatalf("rejected import must not create a domain, found %d rows", n)
	}

	// --- cross-tenant: A cannot import B's candidate (404, no leak), no domain ---
	bEng := seedAuthorizedEngagement(t, ctx, pool, tnB.ID, bOp)
	bCand := seedCandidate(t, ctx, pool, tnB.ID, bEng, bOp, "foreign.com", "selected")
	if code, b := do(t, base, http.MethodPost, "/api/v1/domains", aTok, map[string]any{
		"name": "foreign.com", "candidate_id": bCand.String(),
	}); code != http.StatusNotFound {
		t.Fatalf("cross-tenant import: want 404, got %d (%s)", code, b)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM domains WHERE tenant_id=$1 AND name='foreign.com'`, tnA.ID); n != 0 {
		t.Fatalf("cross-tenant import must not create a domain, found %d rows", n)
	}
	// B's candidate is untouched.
	if s := candidateStatus(t, ctx, pool, bCand); s != "selected" {
		t.Fatalf("B candidate should be untouched, got %q", s)
	}

	// --- regression: a plain import with no candidate_id still works ---
	if code, b := do(t, base, http.MethodPost, "/api/v1/domains", aTok, map[string]any{"name": "plain.com"}); code != http.StatusCreated {
		t.Fatalf("plain import: want 201, got %d (%s)", code, b)
	}
}

// TestCandidateImportConvenience covers the wrapper endpoint:
// POST /engagements/{id}/candidates/{cid}/import.
func TestCandidateImportConvenience(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tenants := tenant.NewRepository()
	tn, _ := tenants.Create(ctx, pool, "Conv Co", "conv-"+short())
	opID := createUser(t, ctx, pool, tn.ID, "op@conv.test", "operator")
	opTok, _, _ := apikey.NewService(pool).Create(ctx, tn.ID, opID, "op")

	engID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, opID)
	srv, _ := newAPI(t, pool)
	defer srv.Close()
	base := srv.URL

	// Happy: supplying a name imports and promotes the candidate.
	good := seedCandidate(t, ctx, pool, tn.ID, engID, opID, "wrap.com", "scored")
	path := "/api/v1/engagements/" + engID.String() + "/candidates/" + good.String() + "/import"
	if code, b := do(t, base, http.MethodPost, path, opTok, map[string]any{"name": "wrap.com"}); code != http.StatusCreated {
		t.Fatalf("convenience import: want 201, got %d (%s)", code, b)
	}
	if s := candidateStatus(t, ctx, pool, good); s != "imported" {
		t.Fatalf("convenience candidate: want imported, got %q", s)
	}

	// A rejected candidate is not importable (409).
	rej := seedCandidate(t, ctx, pool, tn.ID, engID, opID, "wrap2.com", "rejected")
	path = "/api/v1/engagements/" + engID.String() + "/candidates/" + rej.String() + "/import"
	if code, b := do(t, base, http.MethodPost, path, opTok, map[string]any{"name": "wrap2.com"}); code != http.StatusConflict {
		t.Fatalf("convenience rejected import: want 409, got %d (%s)", code, b)
	}

	// Missing name is a 400.
	ok2 := seedCandidate(t, ctx, pool, tn.ID, engID, opID, "wrap3.com", "selected")
	path = "/api/v1/engagements/" + engID.String() + "/candidates/" + ok2.String() + "/import"
	if code, b := do(t, base, http.MethodPost, path, opTok, map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("convenience missing name: want 400, got %d (%s)", code, b)
	}

	// An engagement mismatch in the path returns 404 and leaves the candidate untouched.
	engB := seedAuthorizedEngagement(t, ctx, pool, tn.ID, opID)
	other := seedCandidate(t, ctx, pool, tn.ID, engB, opID, "mispath.com", "selected")

	wrongPath := "/api/v1/engagements/" + engID.String() +
		"/candidates/" + other.String() + "/import"

	if code, b := do(t, base, http.MethodPost, wrongPath, opTok, map[string]any{
		"name": "mispath.com",
	}); code != http.StatusNotFound {
		t.Fatalf("engagement mismatch: want 404, got %d (%s)", code, b)
	}

	if s := candidateStatus(t, ctx, pool, other); s != "selected" {
		t.Fatalf("mismatched candidate must remain selected, got %q", s)
	}

	if n := count(t, ctx, pool,
		`SELECT count(*) FROM domains WHERE tenant_id=$1 AND name='mispath.com'`,
		tn.ID,
	); n != 0 {
		t.Fatalf("mismatched import must not create a domain, got %d rows", n)
	}

	if n := count(t, ctx, pool,
		`SELECT count(*) FROM audit_log WHERE tenant_id=$1
		AND action='candidate.import' AND target_id=$2`,
		tn.ID, other.String(),
	); n != 0 {
		t.Fatalf("mismatched import must not write candidate.import audit, got %d entries", n)
	}
}
