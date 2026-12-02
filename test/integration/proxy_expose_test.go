package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"phishforge/internal/acme"
	"phishforge/internal/aitmproxy"
	"phishforge/internal/api"
	"phishforge/internal/crypto"
	"phishforge/internal/domain"
)

// writeSelfSignedCert writes a self-signed server certificate for host into
// dir using the acme.Static layout (<host>.crt / <host>.key).
func writeSelfSignedCert(t *testing.T, dir, host string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, host+".crt"), certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, host+".key"), keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

// newFrontAPI mirrors newAPI but wires the shared public HTTPS front with a
// static certificate source bound to an ephemeral local address.
func newFrontAPI(t *testing.T, pool *pgxpool.Pool, certDir string) (*httptest.Server, *aitmproxy.Front) {
	t.Helper()
	cip, err := crypto.New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	s := api.NewServer(api.Deps{
		Pool: pool, BaseURL: "http://base.local", Cipher: cip, Enqueuer: &fakeEnqueuer{},
		AITMFront:     &acme.Static{Dir: certDir},
		AITMFrontAddr: "127.0.0.1:0",
	})
	srv := httptest.NewServer(s.Router())
	return srv, s.AITMFront()
}

// tlsGet performs one HTTPS GET against the front with the given SNI name and
// returns the raw response bytes ("", nil) or an error (handshake/refused).
func tlsGet(t *testing.T, frontAddr, sniHost string) (string, error) {
	t.Helper()
	conn, err := tls.Dial("tcp", frontAddr, &tls.Config{
		ServerName: sniHost, InsecureSkipVerify: true, // self-signed test certs
	})
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", sniHost)
	raw, err := io.ReadAll(conn)
	if err != nil {
		return string(raw), err
	}
	return string(raw), nil
}

// TestProxyExposeE2E drives the M12 public HTTPS front end to end: exposure is
// gated by the tenant's domain inventory (fail closed), a successful exposure
// serves the clone through the shared TLS front under the exposed hostname,
// unknown SNI aborts, a missing certificate rolls the whole start back, stop
// drops the route, and the audit carries the exposure.
func TestProxyExposeE2E(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	up := &fakeUpstream{}
	upstream := httptest.NewServer(up.handler())
	defer upstream.Close()

	certDir := t.TempDir()
	srv, front := newFrontAPI(t, pool, certDir)
	defer srv.Close()
	if front == nil {
		t.Fatal("front is nil despite AITMFront being wired")
	}

	tn := mkTenant(t, ctx, pool, "ExposeCo")
	opID := createUser(t, ctx, pool, tn.ID, "op@expose.test", "operator")
	opTok := mkKey(t, ctx, pool, tn.ID, opID, "op")

	// Tenant-owned verified inventory domain (subdomain parent for both hosts).
	if _, err := domain.NewRepository().Create(ctx, pool, tn.ID, opID, domain.StatusVerified, domain.Input{Name: "expose.test"}); err != nil {
		t.Fatalf("seed domain: %v", err)
	}
	writeSelfSignedCert(t, certDir, "login.expose.test")

	profID := mustImport(t, srv.URL, opTok, aitmProfileYAML("owa-expose", upstream.URL))
	engID := seedAuthorizedEngagement(t, ctx, pool, tn.ID, opID)
	contactID := createContact(t, ctx, pool, tn.ID, "victim@expose.test")
	camp := mustCampaign(t, srv.URL, opTok, "expose-camp", engID)
	if code, body := launch(t, srv.URL, opTok, camp, contactID, &profID); code != http.StatusOK {
		t.Fatalf("launch: want 200, got %d (%s)", code, body)
	}
	startPath := "/api/v1/campaigns/" + camp.String() + "/proxy/start"
	statusPath := "/api/v1/campaigns/" + camp.String() + "/proxy/status"

	// 1. Host outside the tenant's inventory -> 400, fail closed before Start.
	if code, body := do(t, srv.URL, http.MethodPost, startPath, opTok, map[string]any{"expose_host": "evil.example.com"}); code != http.StatusBadRequest || !strings.Contains(body, "inventory") {
		t.Fatalf("unowned host: want 400 inventory problem, got %d (%s)", code, body)
	}
	// 1b. Bare IP address -> 400 (SNI requires a name).
	if code, body := do(t, srv.URL, http.MethodPost, startPath, opTok, map[string]any{"expose_host": "127.0.0.1"}); code != http.StatusBadRequest || !strings.Contains(body, "expose_host") {
		t.Fatalf("ip expose_host: want 400, got %d (%s)", code, body)
	}
	// 1c. Wildcard -> 400.
	if code, body := do(t, srv.URL, http.MethodPost, startPath, opTok, map[string]any{"expose_host": "*.expose.test"}); code != http.StatusBadRequest {
		t.Fatalf("wildcard expose_host: want 400, got %d (%s)", code, body)
	}

	// 2. Valid exposure: verified parent, cert present -> 200 with exposure.
	code, body := do(t, srv.URL, http.MethodPost, startPath, opTok, map[string]any{"expose_host": "login.expose.test"})
	if code != http.StatusOK {
		t.Fatalf("exposed start: want 200, got %d (%s)", code, body)
	}
	var st aitmproxy.RunState
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode run state: %v", err)
	}
	if st.ExposedHost != "login.expose.test" || st.FrontAddr == "" {
		t.Fatalf("run state: want exposed_host=login.expose.test and a front_addr, got %q/%q", st.ExposedHost, st.FrontAddr)
	}
	frontAddr := st.FrontAddr

	// 2b. Status mirrors the exposure.
	if code, body := do(t, srv.URL, http.MethodGet, statusPath, opTok, nil); code != http.StatusOK ||
		!strings.Contains(body, `"exposed_host":"login.expose.test"`) || !strings.Contains(body, `"front_addr":"`+frontAddr+`"`) {
		t.Fatalf("status: want exposure fields, got %d (%s)", code, body)
	}

	// 3. The front serves the clone for the exposed SNI name.
	raw, err := tlsGet(t, frontAddr, "login.expose.test")
	if err != nil {
		t.Fatalf("tls get through front: %v", err)
	}
	if !strings.HasPrefix(raw, "HTTP/1.1 200") || !strings.Contains(raw, "Sign in") {
		t.Fatalf("front response: want 200 with the clone page, got %.200s", raw)
	}
	// The clone tokenization must survive the front (upstream help link stays
	// relative/tokenized; no leaked sentinel).
	if strings.Contains(raw, "__PFT_TOKEN__") {
		t.Fatalf("front response leaks the raw sentinel: %.200s", raw)
	}

	// 4. Unknown SNI aborts the handshake (no route -> fail closed).
	if _, err := tlsGet(t, frontAddr, "unknown.example.com"); err == nil {
		t.Fatal("unknown SNI: want handshake failure, got success")
	}

	// 5. Certificate failure rolls the whole start back: inventory-valid host,
	// no PEM pair -> 502 and nothing running.
	camp2 := mustCampaign(t, srv.URL, opTok, "expose-camp-2", engID)
	if code, body := launch(t, srv.URL, opTok, camp2, contactID, &profID); code != http.StatusOK {
		t.Fatalf("launch camp2: want 200, got %d (%s)", code, body)
	}
	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp2.String()+"/proxy/start", opTok, map[string]any{"expose_host": "nocert.expose.test"}); code != http.StatusBadGateway {
		t.Fatalf("cert failure: want 502, got %d (%s)", code, body)
	}
	if code, body := do(t, srv.URL, http.MethodGet, "/api/v1/campaigns/"+camp2.String()+"/proxy/status", opTok, nil); code != http.StatusOK || !strings.Contains(body, `"running":false`) {
		t.Fatalf("after failed expose start: want running=false, got %d (%s)", code, body)
	}

	// 6. Stop drops the front route: the exposed name unrouts immediately.
	if code, body := do(t, srv.URL, http.MethodPost, "/api/v1/campaigns/"+camp.String()+"/proxy/stop", opTok, nil); code != http.StatusOK {
		t.Fatalf("stop: want 200, got %d (%s)", code, body)
	}
	if _, err := tlsGet(t, frontAddr, "login.expose.test"); err == nil {
		t.Fatal("after stop: want handshake failure, got success")
	}

	// 7. The audited start carries the exposure metadata.
	var metaRaw []byte
	if err := pool.QueryRow(ctx,
		`SELECT metadata FROM audit_log WHERE tenant_id = $1 AND action = 'campaign.proxy.start' AND target_id = $2 ORDER BY created_at DESC LIMIT 1`,
		tn.ID, camp.String()).Scan(&metaRaw); err != nil {
		t.Fatalf("read audit row: %v", err)
	}
	var meta map[string]any
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatalf("decode audit metadata: %v", err)
	}
	if meta["exposed_host"] != "login.expose.test" {
		t.Fatalf("audit metadata: want exposed_host, got %v", meta["exposed_host"])
	}
	if _, ok := meta["front_addr"]; !ok {
		t.Fatalf("audit metadata: want front_addr, got %v", meta)
	}
}
