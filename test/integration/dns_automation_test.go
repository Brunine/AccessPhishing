package integration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"phishforge/internal/api"
	"phishforge/internal/apikey"
	"phishforge/internal/crypto"
	"phishforge/internal/dns"
	"phishforge/internal/tenant"
)

// --- fakes ------------------------------------------------------------------

type txtCall struct{ Name, Value string }
type aCall struct{ Name, IP string }

// fakeDNSProvider records every automation call. ZoneExists is configurable
// and defaults to true so happy paths exercise the full flow; ClearTXT is a
// no-op (the auto-verification endpoint does not clear on failure by design —
// the pending row is retryable).
type fakeDNSProvider struct {
	mu        sync.Mutex
	zoneOK    bool
	txtSets   []txtCall
	aEnsures  []aCall
	setTXTErr error
	// When propagate is set, SetTXT writes through to the resolver stub —
	// simulating the record becoming resolvable after placement.
	resolver  *stubResolver
	propagate bool
}

func (f *fakeDNSProvider) SetTXT(_ context.Context, name, value string) error {
	f.mu.Lock()
	if f.setTXTErr != nil {
		err := f.setTXTErr
		f.mu.Unlock()
		return err
	}
	f.txtSets = append(f.txtSets, txtCall{name, value})
	resolver, propagate := f.resolver, f.propagate
	f.mu.Unlock()
	if propagate && resolver != nil {
		resolver.set(name, []string{value})
	}
	return nil
}

func (f *fakeDNSProvider) setPropagate(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.propagate = v
}

func (f *fakeDNSProvider) ClearTXT(_ context.Context, _ string, _ string) error { return nil }

func (f *fakeDNSProvider) ZoneExists(_ context.Context, _ string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.zoneOK, nil
}

func (f *fakeDNSProvider) EnsureA(_ context.Context, name, ip string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aEnsures = append(f.aEnsures, aCall{name, ip})
	return nil
}

func (f *fakeDNSProvider) setTXTCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.txtSets)
}

func (f *fakeDNSProvider) lastTXT() txtCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.txtSets[len(f.txtSets)-1]
}

func (f *fakeDNSProvider) ensureACount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.aEnsures)
}

func (f *fakeDNSProvider) lastEnsure() aCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.aEnsures[len(f.aEnsures)-1]
}

// newAPIWithDNS mirrors newAPIWithResolver with the M13c dependencies wired.
// An empty frontIP simulates a deployment without AITMPROXY_FRONT_IP.
func newAPIWithDNS(t *testing.T, pool *pgxpool.Pool, res *stubResolver, factory dns.Factory, frontIP string) *httptest.Server {
	t.Helper()
	cip, err := crypto.New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	creds := dns.NewCredentials()
	svc := dns.NewService(creds, cip, factory, nil)
	return httptest.NewServer(api.NewServer(api.Deps{
		Pool: pool, BaseURL: "http://base.local", Cipher: cip, Enqueuer: &fakeEnqueuer{}, Resolver: res,
		DNSService: svc, DNSCreds: creds, AITMFrontIP: frontIP,
	}).Router())
}

// TestDNSCredentialsAndAutomation drives the M13c surface end to end:
// credential storage with encryption-at-rest and metadata-only reads, the
// automated verification flow (place TXT -> check -> promote), the proxy A
// record endpoint, the fail-closed matrix, and the RBAC/audit guarantees.
func TestDNSCredentialsAndAutomation(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	tenants := tenant.NewRepository()
	tn, err := tenants.Create(ctx, pool, "DNS Co", "dns-"+short())
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	tn2, err := tenants.Create(ctx, pool, "Other Co", "oth-"+short())
	if err != nil {
		t.Fatalf("create tenant 2: %v", err)
	}
	adminID := createUser(t, ctx, pool, tn.ID, "admin@dns.test", "admin")
	opID := createUser(t, ctx, pool, tn.ID, "op@dns.test", "operator")
	viewerID := createUser(t, ctx, pool, tn.ID, "viewer@dns.test", "viewer")
	op2ID := createUser(t, ctx, pool, tn2.ID, "op2@dns.test", "operator")
	keys := apikey.NewService(pool)
	adminTok, _, _ := keys.Create(ctx, tn.ID, adminID, "admin")
	opTok, _, _ := keys.Create(ctx, tn.ID, opID, "op")
	viewerTok, _, _ := keys.Create(ctx, tn.ID, viewerID, "viewer")
	op2Tok, _, _ := keys.Create(ctx, tn2.ID, op2ID, "op2")

	token := "cf-token-" + short()
	token2 := "cf-token-" + short()

	providers := map[string]*fakeDNSProvider{}
	var provMu sync.Mutex
	res := newStubResolver()
	factory := dns.Factory(func(provider, cred string) (dns.Provider, error) {
		provMu.Lock()
		defer provMu.Unlock()
		p := providers[cred]
		if p == nil {
			p = &fakeDNSProvider{zoneOK: true, resolver: res}
			providers[cred] = p
		}
		return p, nil
	})
	srv := newAPIWithDNS(t, pool, res, factory, "203.0.113.10")
	defer srv.Close()

	// --- credential storage (d3) ---------------------------------------------

	// RBAC: viewer and operator cannot store credentials (admin-only route).
	if code, _ := do(t, srv.URL, http.MethodPut, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials", viewerTok, map[string]any{"provider": "cloudflare", "token": token}); code != http.StatusForbidden {
		t.Fatalf("viewer PUT credential: want 403, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodPut, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials", opTok, map[string]any{"provider": "cloudflare", "token": token}); code != http.StatusForbidden {
		t.Fatalf("operator PUT credential: want 403, got %d", code)
	}
	// Validation: unsupported provider and empty token.
	if code, _ := do(t, srv.URL, http.MethodPut, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials", adminTok, map[string]any{"provider": "route53", "token": "x"}); code != http.StatusBadRequest {
		t.Fatalf("unsupported provider: want 400, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodPut, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials", adminTok, map[string]any{"provider": "cloudflare", "token": "  "}); code != http.StatusBadRequest {
		t.Fatalf("empty token: want 400, got %d", code)
	}

	// Happy path: PUT stores the credential, 200, token never echoed.
	code, body := do(t, srv.URL, http.MethodPut, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials", adminTok, map[string]any{"provider": "cloudflare", "token": token, "label": "primary"})
	if code != http.StatusOK {
		t.Fatalf("PUT credential: want 200, got %d (%s)", code, body)
	}
	if strings.Contains(body, token) {
		t.Fatalf("PUT response leaks the plaintext token: %s", body)
	}
	var cred struct {
		ID       uuid.UUID `json:"id"`
		TenantID uuid.UUID `json:"tenant_id"`
		Provider string    `json:"provider"`
		Label    *string   `json:"label"`
	}
	mustJSON(t, body, &cred)
	if cred.Provider != "cloudflare" || cred.Label == nil || *cred.Label != "primary" {
		t.Fatalf("credential metadata wrong: %+v", cred)
	}

	// Encryption at rest: the stored column is not the plaintext and decrypts
	// back to it under the same per-tenant key.
	var stored string
	if err := pool.QueryRow(ctx, `SELECT ciphertext FROM dns_credentials WHERE tenant_id=$1 AND provider='cloudflare'`, tn.ID).Scan(&stored); err != nil {
		t.Fatalf("load ciphertext: %v", err)
	}
	if stored == token {
		t.Fatal("credential stored in plaintext")
	}
	cip, err := crypto.New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	plain, err := cip.Decrypt(tn.ID, stored)
	if err != nil {
		t.Fatalf("decrypt stored credential: %v", err)
	}
	if string(plain) != token {
		t.Fatalf("decrypted credential mismatch: got %q want %q", string(plain), token)
	}
	// The plaintext token appears nowhere in the audit log.
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE to_jsonb(audit_log)::text LIKE '%'||$1||'%'`, token); n != 0 {
		t.Fatalf("plaintext token found in audit_log rows: %d", n)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='dns.credential.upsert'`, tn.ID); n != 1 {
		t.Fatalf("dns.credential.upsert audit: want 1, got %d", n)
	}

	// Re-save replaces the secret; still exactly one active row per provider.
	code, _ = do(t, srv.URL, http.MethodPut, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials", adminTok, map[string]any{"provider": "cloudflare", "token": token2})
	if code != http.StatusOK {
		t.Fatalf("PUT credential 2: want 200, got %d", code)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM dns_credentials WHERE tenant_id=$1 AND provider='cloudflare'`, tn.ID); n != 1 {
		t.Fatalf("credential rows after re-save: want 1, got %d", n)
	}
	var stored2 string
	if err := pool.QueryRow(ctx, `SELECT ciphertext FROM dns_credentials WHERE tenant_id=$1 AND provider='cloudflare'`, tn.ID).Scan(&stored2); err != nil {
		t.Fatalf("reload ciphertext: %v", err)
	}
	plain2, err := cip.Decrypt(tn.ID, stored2)
	if err != nil || string(plain2) != token2 {
		t.Fatalf("re-saved credential not active (decrypt err=%v)", err)
	}
	// From here on the tenant resolves through providers[token2]. The factory
	// only runs on the first provider resolution (an automation call), so
	// tenantProv is fetched after that call below.
	var tenantProv *fakeDNSProvider

	// List is metadata-only: no token, no ciphertext field, cross-tenant 404.
	code, body = do(t, srv.URL, http.MethodGet, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("GET credentials: want 200, got %d (%s)", code, body)
	}
	if strings.Contains(body, token) || strings.Contains(body, token2) || strings.Contains(body, "ciphertext") {
		t.Fatalf("credential list leaks secret material: %s", body)
	}
	if code, _ := do(t, srv.URL, http.MethodGet, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials", op2Tok, nil); code != http.StatusNotFound {
		t.Fatalf("cross-tenant GET credentials: want 404, got %d", code)
	}

	// --- automated verification (d4) ------------------------------------------

	// Fresh tenant with no credential: 409 before ANY state changes — no
	// verification rows, no factory calls, no TXT placement.
	dom3Body := importDomain(t, srv, op2Tok, "no-cred-"+short()+".example")
	if code, _ := do(t, srv.URL, http.MethodPost, "/api/v1/domains/"+dom3Body.ID.String()+"/dns/verification", op2Tok, nil); code != http.StatusConflict {
		t.Fatalf("no-credential auto verification: want 409, got %d", code)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM domain_verifications WHERE domain_id=$1`, dom3Body.ID); n != 0 {
		t.Fatalf("no-credential 409 minted verification rows: %d", n)
	}
	provMu.Lock()
	totalTXT := 0
	for _, p := range providers {
		totalTXT += p.setTXTCount()
	}
	provMu.Unlock()
	if totalTXT != 0 {
		t.Fatalf("no-credential 409 placed TXT records: %d", totalTXT)
	}

	// dom1: first automated call — TXT is placed, the check fails against the
	// stub resolver (no record published yet) -> 200 verified:false, domain
	// stays pending_verification.
	dom1 := importDomain(t, srv, opTok, "auto-"+short()+".example")
	code, body = do(t, srv.URL, http.MethodPost, "/api/v1/domains/"+dom1.ID.String()+"/dns/verification", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("auto verification 1: want 200, got %d (%s)", code, body)
	}
	var vr struct {
		Verified    bool     `json:"verified"`
		TxtRecords  []string `json:"txt_records"`
		Hostname    string   `json:"hostname"`
		TxtRecord   string   `json:"txt_record"`
		DNSProvider string   `json:"dns_provider"`
		DNSSource   string   `json:"dns_source"`
	}
	mustJSON(t, body, &vr)
	provMu.Lock()
	tenantProv = providers[token2]
	provMu.Unlock()
	if tenantProv == nil {
		t.Fatal("tenant credential was not resolved through the factory")
	}
	if vr.Verified {
		t.Fatalf("verification 1 should fail against an empty resolver: %s", body)
	}
	if vr.Hostname != "_phishforge."+dom1.Name || !strings.HasPrefix(vr.TxtRecord, "pf-domain-verify=") {
		t.Fatalf("verification 1 shape wrong: %+v", vr)
	}
	if vr.DNSProvider != "cloudflare" || vr.DNSSource != "tenant" {
		t.Fatalf("verification 1 provider/source wrong: %+v", vr)
	}
	if tenantProv.setTXTCount() != 1 || tenantProv.lastTXT().Name != vr.Hostname || tenantProv.lastTXT().Value != vr.TxtRecord {
		t.Fatalf("provider TXT placement wrong: %+v", tenantProv.txtSets)
	}
	var domStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM domains WHERE id=$1`, dom1.ID).Scan(&domStatus); err != nil || domStatus != "pending_verification" {
		t.Fatalf("domain status after failed check: %q (err=%v)", domStatus, err)
	}

	// Re-run with propagation on: the second call mints a fresh token, the
	// provider places it, and this time the record is resolvable — the check
	// passes and the domain is promoted. (Seeding the resolver with the FIRST
	// token can never work: every automated call mints a fresh token and the
	// check compares against the new verification's value.)
	tenantProv.setPropagate(true)
	code, body = do(t, srv.URL, http.MethodPost, "/api/v1/domains/"+dom1.ID.String()+"/dns/verification", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("auto verification 2: want 200, got %d (%s)", code, body)
	}
	var vr2 struct {
		Verified bool `json:"verified"`
	}
	mustJSON(t, body, &vr2)
	if !vr2.Verified {
		t.Fatalf("verification 2 should pass with the TXT published: %s", body)
	}
	// Verification 1 completed its check against the empty resolver, so it is
	// 'failed' (not pending — nothing left for the second call to expire);
	// verification 2 is the one that verified and promoted the domain.
	if n := count(t, ctx, pool, `SELECT count(*) FROM domain_verifications WHERE domain_id=$1 AND status='failed'`, dom1.ID); n != 1 {
		t.Fatalf("first verification not failed: %d", n)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM domain_verifications WHERE domain_id=$1 AND status='verified'`, dom1.ID); n != 1 {
		t.Fatalf("second verification not verified: %d", n)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM domain_verifications WHERE domain_id=$1 AND status='expired'`, dom1.ID); n != 0 {
		t.Fatalf("unexpected expired verifications: %d", n)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM domains WHERE id=$1`, dom1.ID).Scan(&domStatus); err != nil || domStatus != "verified" {
		t.Fatalf("domain not promoted: %q (err=%v)", domStatus, err)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='domain.verification.check' AND metadata->>'promoted'='true'`, tn.ID); n != 1 {
		t.Fatalf("promoted audit metadata: want 1, got %d", n)
	}
	// Both automated checks carry the automation context (dns_source=tenant);
	// only the second promoted the domain.
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='domain.verification.check' AND metadata->>'dns_source'='tenant'`, tn.ID); n != 2 {
		t.Fatalf("dns_source audit metadata: want 2, got %d", n)
	}

	// --- proxy A record (d4) ---------------------------------------------------

	// Non-verified domain: 409. dom3's status gate fires before provider
	// resolution (its tenant has no credential at all), so dom2 — pending but
	// WITH a credential — proves the same gate with a resolvable provider:
	dom2 := importDomain(t, srv, opTok, "pending-"+short()+".example")
	ensuresBefore := tenantProv.ensureACount()
	if code, _ := do(t, srv.URL, http.MethodPost, "/api/v1/domains/"+dom2.ID.String()+"/dns/proxy-record", opTok, map[string]any{"hostname": dom2.Name}); code != http.StatusConflict {
		t.Fatalf("proxy-record on pending dom2: want 409, got %d", code)
	}
	if tenantProv.ensureACount() != ensuresBefore {
		t.Fatal("proxy-record 409 still called EnsureA")
	}
	// Hostname outside the domain: 400.
	if code, _ := do(t, srv.URL, http.MethodPost, "/api/v1/domains/"+dom1.ID.String()+"/dns/proxy-record", opTok, map[string]any{"hostname": "evil.example"}); code != http.StatusBadRequest {
		t.Fatalf("proxy-record outside domain: want 400, got %d", code)
	}
	// Happy path: subdomain of the verified domain -> 200 and EnsureA called.
	code, body = do(t, srv.URL, http.MethodPost, "/api/v1/domains/"+dom1.ID.String()+"/dns/proxy-record", opTok, map[string]any{"hostname": "login." + dom1.Name})
	if code != http.StatusOK {
		t.Fatalf("proxy-record: want 200, got %d (%s)", code, body)
	}
	var pr struct {
		Hostname string `json:"hostname"`
		IP       string `json:"ip"`
		Provider string `json:"provider"`
		Source   string `json:"source"`
	}
	mustJSON(t, body, &pr)
	if pr.Hostname != "login."+dom1.Name || pr.IP != "203.0.113.10" || pr.Provider != "cloudflare" || pr.Source != "tenant" {
		t.Fatalf("proxy-record response wrong: %+v", pr)
	}
	if tenantProv.ensureACount() != ensuresBefore+1 || tenantProv.lastEnsure().Name != pr.Hostname || tenantProv.lastEnsure().IP != pr.IP {
		t.Fatalf("EnsureA not called correctly: %+v", tenantProv.aEnsures)
	}
	if n := count(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='domain.dns.proxy_record' AND metadata->>'hostname'=$2`, tn.ID, pr.Hostname); n != 1 {
		t.Fatalf("proxy_record audit: want 1, got %d", n)
	}
	// Front IP unconfigured: 400 before any provider call (separate server).
	srvNoIP := newAPIWithDNS(t, pool, res, factory, "")
	defer srvNoIP.Close()
	ensuresBefore = tenantProv.ensureACount()
	if code, _ := do(t, srvNoIP.URL, http.MethodPost, "/api/v1/domains/"+dom1.ID.String()+"/dns/proxy-record", opTok, map[string]any{"hostname": "login." + dom1.Name}); code != http.StatusBadRequest {
		t.Fatalf("proxy-record without front IP: want 400, got %d", code)
	}
	if tenantProv.ensureACount() != ensuresBefore {
		t.Fatal("no-front-IP 400 still called EnsureA")
	}

	// --- credential deletion (d3) ----------------------------------------------

	if code, _ := do(t, srv.URL, http.MethodDelete, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials/"+cred.ID.String(), opTok, nil); code != http.StatusForbidden {
		t.Fatalf("operator DELETE credential: want 403, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodDelete, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials/"+cred.ID.String(), adminTok, nil); code != http.StatusNoContent {
		t.Fatalf("DELETE credential: want 204, got %d", code)
	}
	if code, _ := do(t, srv.URL, http.MethodDelete, "/api/v1/tenants/"+tn.ID.String()+"/dns-credentials/"+cred.ID.String(), adminTok, nil); code != http.StatusNotFound {
		t.Fatalf("double DELETE credential: want 404, got %d", code)
	}
	// With the credential gone (and no platform fallback), automated
	// verification on the still-pending dom2 fails closed with 409.
	if code, _ := do(t, srv.URL, http.MethodPost, "/api/v1/domains/"+dom2.ID.String()+"/dns/verification", opTok, nil); code != http.StatusConflict {
		t.Fatalf("auto verification after delete: want 409, got %d", code)
	}
	ensuresBefore = tenantProv.ensureACount()
	if code, _ := do(t, srv.URL, http.MethodPost, "/api/v1/domains/"+dom2.ID.String()+"/dns/proxy-record", opTok, map[string]any{"hostname": dom2.Name}); code != http.StatusConflict {
		t.Fatalf("proxy-record after delete: want 409, got %d", code)
	}
	if tenantProv.ensureACount() != ensuresBefore {
		t.Fatal("post-delete proxy-record 409 still called EnsureA")
	}
}

// importDomain imports one domain through the API and returns its parsed
// inventory row (id/name/status).
func importDomain(t *testing.T, srv *httptest.Server, tok, name string) struct {
	ID     uuid.UUID `json:"id"`
	Name   string    `json:"name"`
	Status string    `json:"status"`
} {
	t.Helper()
	code, body := do(t, srv.URL, http.MethodPost, "/api/v1/domains", tok, map[string]any{"name": name})
	if code != http.StatusCreated {
		t.Fatalf("import %s: want 201, got %d (%s)", name, code, body)
	}
	var dom struct {
		ID     uuid.UUID `json:"id"`
		Name   string    `json:"name"`
		Status string    `json:"status"`
	}
	mustJSON(t, body, &dom)
	if dom.Status != "pending_verification" {
		t.Fatalf("import status: want pending_verification, got %q", dom.Status)
	}
	return dom
}
