package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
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
	"sync"
	"testing"
	"time"

	cryptacme "golang.org/x/crypto/acme"
)

// --- fake RFC 8555 ACME server ---------------------------------------------

// fakeACME implements just enough of RFC 8555 for the Issuer's DNS-01 flow:
// directory, nonce, new-account (register + lookup), new-order, one
// authorization with one dns-01 challenge, challenge accept, finalize, and
// certificate fetch. JWS signatures are not verified (payload decoding only);
// every response carries a fresh Replay-Nonce.
type fakeACME struct {
	t    *testing.T
	base string

	mu        sync.Mutex
	nonce     int
	token     string
	host      string
	caKey     *ecdsa.PrivateKey
	caCert    *x509.Certificate
	authz     string // "pending" -> flipped after accept
	failAuthz bool   // when true, Accept marks the authorization invalid
	newOrders int
	registers int
	chainPEM  []byte
	srv       *httptest.Server
}

type jwsEnvelope struct {
	Payload   string `json:"payload"`
	Protected string `json:"protected"`
	Signature string `json:"signature"`
}

func newFakeACME(t *testing.T, host string) *fakeACME {
	t.Helper()
	f := &fakeACME{
		t:     t,
		token: "fake-challenge-token",
		host:  host,
		authz: "pending",
	}
	caKey, caCert, err := newFakeCA()
	if err != nil {
		t.Fatalf("fake ca: %v", err)
	}
	f.caKey, f.caCert = caKey, caCert

	mux := http.NewServeMux()
	mux.HandleFunc("/directory", f.directory)
	mux.HandleFunc("/new-nonce", f.newNonce)
	mux.HandleFunc("/new-account", f.newAccount)
	mux.HandleFunc("/new-order", f.newOrder)
	mux.HandleFunc("/authz/1", f.authzHandler)
	mux.HandleFunc("/chal/1", f.challengeHandler)
	mux.HandleFunc("/finalize/1", f.finalizeHandler)
	mux.HandleFunc("/cert/1", f.certHandler)
	f.srv = httptest.NewServer(mux)
	f.base = f.srv.URL
	t.Cleanup(f.srv.Close)
	return f
}

// respond writes a JSON response with a fresh replay nonce.
func (f *fakeACME) respond(w http.ResponseWriter, status int, header http.Header, body string) {
	f.mu.Lock()
	f.nonce++
	n := fmt.Sprintf("nonce-%d", f.nonce)
	f.mu.Unlock()
	for k, vs := range header {
		for _, v := range vs {
			w.Header().Set(k, v)
		}
	}
	w.Header().Set("Replay-Nonce", n)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// jwsPayload decodes the JWS envelope; POST-as-GET yields an empty payload.
func (f *fakeACME) jwsPayload(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	var env jwsEnvelope
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		http.Error(w, "bad jws envelope", http.StatusBadRequest)
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		http.Error(w, "bad jws payload encoding", http.StatusBadRequest)
		return nil, false
	}
	return raw, true
}

func (f *fakeACME) directory(w http.ResponseWriter, r *http.Request) {
	f.respond(w, http.StatusOK, nil, fmt.Sprintf(
		`{"newNonce":%q,"newAccount":%q,"newOrder":%q}`,
		f.base+"/new-nonce", f.base+"/new-account", f.base+"/new-order"))
}

func (f *fakeACME) newNonce(w http.ResponseWriter, r *http.Request) {
	f.respond(w, http.StatusNoContent, nil, "")
}

func (f *fakeACME) newAccount(w http.ResponseWriter, r *http.Request) {
	payload, ok := f.jwsPayload(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	f.registers++
	f.mu.Unlock()
	status := http.StatusCreated
	if len(payload) == 0 {
		status = http.StatusOK // account lookup (onlyReturnExisting / POST-as-GET)
	}
	f.respond(w, status, http.Header{"Location": []string{f.base + "/acct/1"}},
		`{"status":"valid"}`)
}

func (f *fakeACME) newOrder(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.jwsPayload(w, r); !ok {
		return
	}
	f.mu.Lock()
	f.newOrders++
	f.mu.Unlock()
	f.respond(w, http.StatusCreated, http.Header{"Location": []string{f.base + "/order/1"}},
		fmt.Sprintf(`{"status":"pending","identifiers":[{"type":"dns","value":%q}],"authorizations":[%q],"finalize":%q}`,
			f.host, f.base+"/authz/1", f.base+"/finalize/1"))
}

func (f *fakeACME) authzHandler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	status := f.authz
	f.mu.Unlock()
	f.respond(w, http.StatusOK, nil, fmt.Sprintf(
		`{"status":%q,"identifier":{"type":"dns","value":%q},"challenges":[{"type":"dns-01","token":%q,"url":%q}]}`,
		status, f.host, f.token, f.base+"/chal/1"))
}

func (f *fakeACME) challengeHandler(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.jwsPayload(w, r); !ok {
		return
	}
	f.mu.Lock()
	fail := f.failAuthz
	if fail {
		f.authz = "invalid"
	} else {
		f.authz = "valid"
	}
	f.mu.Unlock()
	st := "valid"
	if fail {
		st = "invalid"
	}
	f.respond(w, http.StatusOK, nil, fmt.Sprintf(
		`{"type":"dns-01","url":%q,"token":%q,"status":%q}`, f.base+"/chal/1", f.token, st))
}

func (f *fakeACME) finalizeHandler(w http.ResponseWriter, r *http.Request) {
	payload, ok := f.jwsPayload(w, r)
	if !ok {
		return
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		http.Error(w, "bad finalize payload", http.StatusBadRequest)
		return
	}
	der, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		http.Error(w, "bad csr encoding", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	// Real CAs mint the leaf over the CSR's public key; the Issuer's cached
	// pair only reloads if the persisted key matches this leaf.
	chain, err := mintChain(f.caKey, f.caCert, csr.PublicKey, f.host)
	if err != nil {
		http.Error(w, "mint chain", http.StatusInternalServerError)
		return
	}
	f.mu.Lock()
	f.chainPEM = chain
	f.mu.Unlock()
	f.respond(w, http.StatusOK, nil, fmt.Sprintf(
		`{"status":"valid","certificate":%q}`, f.base+"/cert/1"))
}

func (f *fakeACME) certHandler(w http.ResponseWriter, r *http.Request) {
	f.respond(w, http.StatusOK, http.Header{
		"Content-Type": []string{"application/pem-certificate-chain"},
	}, string(f.chainPEM))
}

// newFakeCA creates the fake issuer CA key + certificate.
func newFakeCA() (*ecdsa.PrivateKey, *x509.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake-acme-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, err
	}
	return caKey, caCert, nil
}

// mintChain builds a two-cert PEM chain (leaf for pub + CA) valid for host.
func mintChain(caKey *ecdsa.PrivateKey, caCert *x509.Certificate, pub crypto.PublicKey, host string) ([]byte, error) {
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, pub, caKey)
	if err != nil {
		return nil, err
	}
	var buf strings.Builder
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
	return []byte(buf.String()), nil
}

// recordingDNS captures SetTXT/ClearTXT calls.
type recordingDNS struct {
	mu     sync.Mutex
	sets   []record
	clears []record
	setErr error
}

type record struct{ name, value string }

func (d *recordingDNS) SetTXT(_ context.Context, name, value string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sets = append(d.sets, record{name, value})
	return d.setErr
}

func (d *recordingDNS) ClearTXT(_ context.Context, name, value string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.clears = append(d.clears, record{name, value})
	return nil
}

// --- tests ------------------------------------------------------------------

func TestIssuerIssuesCachesAndPersistsAccount(t *testing.T) {
	ctx := context.Background()
	fake := newFakeACME(t, "example.com")
	dir := t.TempDir()
	dns := &recordingDNS{}

	iss := NewIssuer(fake.base+"/directory", dir,
		[]string{"mailto:test@example.com"}, dns, nil)

	cert, err := iss.Certificate(ctx, "example.com")
	if err != nil {
		t.Fatalf("first issuance: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse issued leaf: %v", err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "example.com" {
		t.Fatalf("leaf DNSNames = %v, want [example.com]", leaf.DNSNames)
	}
	if cert.PrivateKey == nil {
		t.Fatalf("issued certificate has no private key")
	}

	// The challenge TXT record must be the RFC 8555 digest of
	// token.thumbprint(accountKey) for _acme-challenge.example.com.
	dns.mu.Lock()
	if len(dns.sets) != 1 {
		t.Fatalf("SetTXT calls = %d, want 1", len(dns.sets))
	}
	gotName, gotValue := dns.sets[0].name, dns.sets[0].value
	dns.mu.Unlock()
	keyPEM, err := os.ReadFile(filepath.Join(dir, "account.key"))
	if err != nil {
		t.Fatalf("account key not persisted: %v", err)
	}
	block, _ := pem.Decode(keyPEM)
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse persisted account key: %v", err)
	}
	thumb, err := cryptacme.JWKThumbprint(k.(*ecdsa.PrivateKey).Public())
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	wantValue := Digest(fake.token + "." + thumb)
	if gotName != "_acme-challenge.example.com" {
		t.Fatalf("TXT name = %q, want _acme-challenge.example.com", gotName)
	}
	if gotValue != wantValue {
		t.Fatalf("TXT value = %q, want %q", gotValue, wantValue)
	}
	// The record is transient: cleared after the challenge.
	dns.mu.Lock()
	if len(dns.clears) != 1 || dns.clears[0].name != gotName {
		t.Fatalf("ClearTXT calls = %+v, want one clear of %s", dns.clears, gotName)
	}
	dns.mu.Unlock()

	if _, err := os.Stat(filepath.Join(dir, "account.kid")); err != nil {
		t.Fatalf("account KID not persisted: %v", err)
	}
	fake.mu.Lock()
	if fake.newOrders != 1 || fake.registers != 1 {
		fake.mu.Unlock()
		t.Fatalf("after first issuance: orders=%d registers=%d, want 1/1", fake.newOrders, fake.registers)
	}
	fake.mu.Unlock()

	// Second call: served from the disk cache — no new ACME order.
	cert2, err := iss.Certificate(ctx, "example.com")
	if err != nil {
		t.Fatalf("cached issuance: %v", err)
	}
	if string(cert2.Certificate[0]) != string(cert.Certificate[0]) {
		t.Fatalf("cached certificate differs from the issued one")
	}
	fake.mu.Lock()
	orders, registers := fake.newOrders, fake.registers
	fake.mu.Unlock()
	if orders != 1 || registers != 1 {
		t.Fatalf("after cached call: orders=%d registers=%d, want 1/1", orders, registers)
	}

	// Restart simulation: a fresh Issuer over the same directory loads the
	// persisted key + KID and serves the cached chain without any ACME traffic.
	iss2 := NewIssuer(fake.base+"/directory", dir,
		[]string{"mailto:test@example.com"}, dns, nil)
	cert3, err := iss2.Certificate(ctx, "example.com")
	if err != nil {
		t.Fatalf("restarted issuance: %v", err)
	}
	if string(cert3.Certificate[0]) != string(cert.Certificate[0]) {
		t.Fatalf("restarted certificate differs from the issued one")
	}
	fake.mu.Lock()
	orders, registers = fake.newOrders, fake.registers
	fake.mu.Unlock()
	if orders != 1 || registers != 1 {
		t.Fatalf("after restart: orders=%d registers=%d, want 1/1 (KID must be reused, no re-register)", orders, registers)
	}
}

func TestIssuerChallengeFailureFailsClosed(t *testing.T) {
	ctx := context.Background()
	fake := newFakeACME(t, "bad.example.com")
	fake.mu.Lock()
	fake.failAuthz = true
	fake.mu.Unlock()
	dir := t.TempDir()
	dns := &recordingDNS{}

	iss := NewIssuer(fake.base+"/directory", dir,
		[]string{"mailto:test@example.com"}, dns, nil)
	if _, err := iss.Certificate(ctx, "bad.example.com"); err == nil {
		t.Fatalf("issuance succeeded despite a failed challenge")
	}
	if _, err := os.Stat(filepath.Join(dir, "bad.example.com.crt")); err == nil {
		t.Fatalf("failed issuance must not write a cached certificate")
	}
	// The transient TXT record is still cleared on the failure path.
	dns.mu.Lock()
	clears := len(dns.clears)
	dns.mu.Unlock()
	if clears != 1 {
		t.Fatalf("ClearTXT calls after failure = %d, want 1", clears)
	}
}

func TestStaticLoadsAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	host := "static.example.com"
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	caKey, caCert, err := newFakeCA()
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	chain, err := mintChain(caKey, caCert, leafKey.Public(), host)
	if err != nil {
		t.Fatalf("chain: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, host+".crt"), chain, 0o600); err != nil {
		t.Fatalf("write crt: %v", err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, host+".key"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	s := &Static{Dir: dir}
	cert, err := s.Certificate(context.Background(), host)
	if err != nil {
		t.Fatalf("static load: %v", err)
	}
	if cert.PrivateKey == nil {
		t.Fatalf("static certificate has no private key")
	}
	if _, err := s.Certificate(context.Background(), "absent.example.com"); err == nil {
		t.Fatalf("static load of a missing host must fail")
	}
}

func TestCloudflareSetAndClearTXT(t *testing.T) {
	var mu sync.Mutex
	var authHeader, createBody, deletedID string
	created := false
	mux := http.NewServeMux()
	mux.HandleFunc("/zones", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeader = r.Header.Get("Authorization")
		mu.Unlock()
		if r.URL.Query().Get("name") != "example.com" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone1","name":"example.com"}]}`))
	})
	mux.HandleFunc("/zones/zone1/dns_records", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			c := created
			mu.Unlock()
			if !c {
				_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			} else {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"rec1","type":"TXT","name":"_acme-challenge.login.example.com","content":"challenge-value"}]}`))
			}
		case http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			createBody = string(b)
			created = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec1"}}`))
		}
	})
	mux.HandleFunc("/zones/zone1/dns_records/rec1", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		deletedID = r.URL.Path
		mu.Unlock()
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec1"}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cf := &Cloudflare{Token: "test-token", BaseURL: srv.URL}
	ctx := context.Background()
	name := "_acme-challenge.login.example.com"
	if err := cf.SetTXT(ctx, name, "challenge-value"); err != nil {
		t.Fatalf("SetTXT: %v", err)
	}
	mu.Lock()
	auth, body := authHeader, createBody
	mu.Unlock()
	if auth != "Bearer test-token" {
		t.Fatalf("Authorization = %q, want bearer token", auth)
	}
	if !strings.Contains(body, `"type":"TXT"`) ||
		!strings.Contains(body, `"content":"challenge-value"`) {
		t.Fatalf("create body = %s, want TXT record with the challenge content", body)
	}
	if err := cf.ClearTXT(ctx, name, "challenge-value"); err != nil {
		t.Fatalf("ClearTXT: %v", err)
	}
	mu.Lock()
	deleted := deletedID
	mu.Unlock()
	if !strings.HasSuffix(deleted, "/dns_records/rec1") {
		t.Fatalf("delete path = %q, want the record id", deleted)
	}
}
