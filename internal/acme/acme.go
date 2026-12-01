package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	cryptacme "golang.org/x/crypto/acme"
)

// Issuer obtains a TLS certificate per hostname via ACME DNS-01 and caches it
// on disk: <dir>/<host>.crt (PEM chain, leaf first) plus <dir>/<host>.key.
// The ACME account key is persisted at <dir>/account.key and the account KID
// (the CA-issued account URL) at <dir>/account.kid, so restarts reuse the same
// ACME account; a missing KID file is self-healed by one account-lookup
// roundtrip on the next issuance.
//
// Reissuance threshold: a cached chain is served as-is while the leaf has more
// than minValidity left; below that (but still valid) a new chain is issued,
// and issuance failure falls back to the still-valid cached chain rather than
// aborting handshakes. An EXPIRED chain is never served (fail closed).
type Issuer struct {
	dirURL  string
	dir     string
	contact []string
	dns     DNSProvider
	logger  *slog.Logger

	mu       sync.Mutex
	cl       *cryptacme.Client
	inflight map[string]*flight
}

// minValidity is how much leaf lifetime must remain for a cached chain to be
// served without reissuance.
const minValidity = 30 * 24 * time.Hour

// NewIssuer builds an ACME DNS-01 certificate source. dirURL is the ACME
// directory endpoint (e.g. Let's Encrypt production or staging); dir is the
// disk cache/account directory (created on first use); contact is the ACME
// account contact list (e.g. "mailto:ops@example.com"); dns is the DNS-01
// challenge provider.
func NewIssuer(dirURL, dir string, contact []string, dns DNSProvider, logger *slog.Logger) *Issuer {
	if logger == nil {
		logger = slog.Default()
	}
	return &Issuer{
		dirURL:   dirURL,
		dir:      dir,
		contact:  contact,
		dns:      dns,
		logger:   logger,
		inflight: make(map[string]*flight),
	}
}

type flight struct {
	done chan struct{}
	cert *tls.Certificate
	err  error
}

// Certificate implements aitmproxy.CertSource: it returns a valid certificate
// for host, issuing one via DNS-01 when the disk cache is missing or close to
// expiry. Concurrent callers for the same host share one issuance.
func (i *Issuer) Certificate(ctx context.Context, host string) (*tls.Certificate, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return nil, errors.New("acme: empty hostname")
	}

	i.mu.Lock()
	if f, ok := i.inflight[host]; ok {
		i.mu.Unlock()
		select {
		case <-f.done:
			return f.cert, f.err
		case <-ctx.Done():
			return nil, fmt.Errorf("acme: issuance for %s in progress: %w", host, ctx.Err())
		}
	}
	f := &flight{done: make(chan struct{})}
	i.inflight[host] = f
	i.mu.Unlock()

	f.cert, f.err = i.loadOrIssue(ctx, host)
	close(f.done)

	i.mu.Lock()
	delete(i.inflight, host)
	i.mu.Unlock()
	return f.cert, f.err
}

func (i *Issuer) loadOrIssue(ctx context.Context, host string) (*tls.Certificate, error) {
	if cert := i.loadCached(host, minValidity); cert != nil {
		return cert, nil
	}
	cert, err := i.issue(ctx, host)
	if err != nil {
		// Availability fallback: a still-valid cached chain is better than a
		// failed handshake; an expired chain is never served.
		if cert := i.loadCached(host, 0); cert != nil {
			i.logger.Warn("acme: issuance failed; serving still-valid cached chain",
				"host", host, "err", err)
			return cert, nil
		}
		return nil, fmt.Errorf("acme: issue certificate for %s: %w", host, err)
	}
	return cert, nil
}

// loadCached returns the cached chain for host when the leaf is still valid
// with at least min left (min=0 means "any remaining validity").
func (i *Issuer) loadCached(host string, min time.Duration) *tls.Certificate {
	crtPEM, err := os.ReadFile(filepath.Join(i.dir, host+".crt"))
	if err != nil {
		return nil
	}
	keyPEM, err := os.ReadFile(filepath.Join(i.dir, host+".key"))
	if err != nil {
		return nil
	}
	pair, err := tls.X509KeyPair(crtPEM, keyPEM)
	if err != nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Until(leaf.NotAfter) <= min {
		return nil
	}
	return &pair
}

// client returns the process-wide ACME client, registering the account on
// first use and loading the persisted account key/KID on restart.
func (i *Issuer) client(ctx context.Context) (*cryptacme.Client, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cl != nil {
		return i.cl, nil
	}
	key, err := i.loadOrCreateAccountKey()
	if err != nil {
		return nil, err
	}
	c := &cryptacme.Client{
		Key:          key,
		DirectoryURL: i.dirURL,
		UserAgent:    "phishforge-aitm-proxy",
	}
	if kid := i.loadKID(); kid != "" {
		c.KID = cryptacme.KeyID(kid)
	} else {
		acct, err := c.Register(ctx, &cryptacme.Account{Contact: i.contact}, cryptacme.AcceptTOS)
		if err != nil {
			return nil, fmt.Errorf("acme: register account: %w", err)
		}
		if acct.URI != "" {
			if err := i.saveKID(acct.URI); err != nil {
				i.logger.Warn("acme: could not persist account KID", "err", err)
			}
			c.KID = cryptacme.KeyID(acct.URI)
		}
	}
	i.cl = c
	return c, nil
}

func (i *Issuer) loadOrCreateAccountKey() (crypto.Signer, error) {
	if err := os.MkdirAll(i.dir, 0o700); err != nil {
		return nil, fmt.Errorf("acme: create cert dir: %w", err)
	}
	path := filepath.Join(i.dir, "account.key")
	pemBytes, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(pemBytes)
		if block == nil {
			return nil, errors.New("acme: account.key is not PEM")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("acme: parse account key: %w", err)
		}
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("acme: account key is not a signer")
		}
		return signer, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("acme: read account key: %w", err)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("acme: generate account key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("acme: encode account key: %w", err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, fmt.Errorf("acme: persist account key: %w", err)
	}
	return k, nil
}

func (i *Issuer) loadKID() string {
	b, err := os.ReadFile(filepath.Join(i.dir, "account.kid"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (i *Issuer) saveKID(kid string) error {
	return os.WriteFile(filepath.Join(i.dir, "account.kid"), []byte(kid+"\n"), 0o600)
}

// issue runs one full ACME order for host: new-order -> DNS-01 challenges ->
// finalize -> fetch, then persists the chain + cert key on disk.
func (i *Issuer) issue(ctx context.Context, host string) (*tls.Certificate, error) {
	client, err := i.client(ctx)
	if err != nil {
		return nil, err
	}
	order, err := client.AuthorizeOrder(ctx, []cryptacme.AuthzID{{Type: "dns", Value: host}})
	if err != nil {
		return nil, fmt.Errorf("acme: new order: %w", err)
	}
	for _, zurl := range order.AuthzURLs {
		if err := i.solveDNS01(ctx, client, host, zurl); err != nil {
			return nil, err
		}
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("acme: generate cert key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{DNSNames: []string{host}}, certKey)
	if err != nil {
		return nil, fmt.Errorf("acme: create CSR: %w", err)
	}
	der, _, err := client.CreateCertFromOrder(ctx, order, csrDER, true)
	if err != nil {
		return nil, fmt.Errorf("acme: finalize order: %w", err)
	}
	if len(der) == 0 {
		return nil, errors.New("acme: CA returned an empty certificate chain")
	}

	cert := &tls.Certificate{Certificate: der, PrivateKey: certKey}
	if err := i.persistCert(host, der, certKey); err != nil {
		i.logger.Warn("acme: could not persist issued certificate", "host", host, "err", err)
	}
	return cert, nil
}

func (i *Issuer) persistCert(host string, der [][]byte, key *ecdsa.PrivateKey) error {
	if err := os.MkdirAll(i.dir, 0o700); err != nil {
		return err
	}
	var buf strings.Builder
	for _, d := range der {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: d}); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(i.dir, host+".crt"), []byte(buf.String()), 0o600); err != nil {
		return err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(i.dir, host+".key"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600)
}

// solveDNS01 completes the DNS-01 challenge of one authorization: publish the
// TXT record, trigger the challenge, and wait for the CA's verdict. The TXT
// record is always cleared afterwards (defer; best-effort).
func (i *Issuer) solveDNS01(ctx context.Context, client *cryptacme.Client, host, zurl string) error {
	az, err := client.GetAuthorization(ctx, zurl)
	if err != nil {
		return fmt.Errorf("acme: get authorization: %w", err)
	}
	if az.Status == cryptacme.StatusValid {
		return nil
	}
	var ch *cryptacme.Challenge
	for _, c := range az.Challenges {
		if c.Type == "dns-01" {
			ch = c
			break
		}
	}
	if ch == nil {
		return fmt.Errorf("acme: no dns-01 challenge offered for %s", host)
	}
	val, err := client.DNS01ChallengeRecord(ch.Token)
	if err != nil {
		return fmt.Errorf("acme: compute dns-01 record: %w", err)
	}
	name := "_acme-challenge." + host
	if err := i.dns.SetTXT(ctx, name, val); err != nil {
		return fmt.Errorf("acme: set TXT %s: %w", name, err)
	}
	// The challenge record is transient; clear it on all paths. WithoutCancel:
	// the record must not outlive the challenge if the operator cancels the
	// request mid-issuance.
	defer func() { _ = i.dns.ClearTXT(context.WithoutCancel(ctx), name, val) }()

	if _, err := client.Accept(ctx, ch); err != nil {
		return fmt.Errorf("acme: accept challenge: %w", err)
	}
	if _, err := client.WaitAuthorization(ctx, zurl); err != nil {
		return fmt.Errorf("acme: authorization for %s failed: %w", host, err)
	}
	return nil
}

// Digest is exported for tests and operators verifying challenge records: it
// returns the DNS-01 TXT value for a key authorization string.
func Digest(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
