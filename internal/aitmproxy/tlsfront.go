package aitmproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Lifecycle errors for the public HTTPS front.
var (
	// ErrFrontBind is returned when the shared TLS front listener cannot bind
	// its configured address (port taken, no permission, ...).
	ErrFrontBind = errors.New("aitmproxy: public HTTPS front failed to bind")
	// ErrExposeCert is returned when no TLS certificate could be obtained for
	// the requested hostname. The proxy start fails closed: nothing runs.
	ErrExposeCert = errors.New("aitmproxy: could not obtain a TLS certificate for the exposed hostname")
	// ErrFrontClosed is returned when the front is shutting down.
	ErrFrontClosed = errors.New("aitmproxy: public HTTPS front is shutting down")
)

// CertSource yields the TLS certificate for one hostname. Implemented by
// acme.Static (operator-provided PEM files) and acme.Issuer (ACME DNS-01);
// tests inject fakes.
type CertSource interface {
	Certificate(ctx context.Context, host string) (*tls.Certificate, error)
}

// Exposer is the public-exposure half of the proxy lifecycle, implemented by
// Front. The Manager calls Add during an exposed start (a certificate failure
// fails the whole start) and RemoveCampaign on stop/shutdown.
type Exposer interface {
	Add(ctx context.Context, campaignID, host string, port int) error
	RemoveCampaign(campaignID string) int
	Addr() string
}

// Front is the shared public TLS front for AiTM proxies (M12 Phase F): ONE
// listener, SNI-routed. Each campaign's proxy keeps its private localhost
// HTTP listener; the front terminates TLS per SNI hostname and relays the
// decrypted stream to that campaign's internal port. Hostnames not registered
// by a live campaign abort the TLS handshake (no route — fail closed).
//
// The front is deliberately NOT an HTTP handler surface: there is no API,
// no auth surface, and no tracking here — only TLS termination + TCP relay.
// Certificates come from a CertSource (pre-issued at Add so an issuance
// failure fails the proxy start; re-fetched per handshake from cache).
type Front struct {
	mu      sync.Mutex
	ln      net.Listener
	cfgAddr string // requested listen address
	bound   string
	closed  bool
	routes  map[string]*frontRoute
	certs   CertSource
	logger  *slog.Logger
}

type frontRoute struct {
	campaignID string
	port       int
}

// NewFront builds a front for the given listen address (e.g. ":443" or
// "127.0.0.1:0" in tests). The listener binds lazily on the first Add.
func NewFront(addr string, certs CertSource, logger *slog.Logger) *Front {
	if logger == nil {
		logger = slog.Default()
	}
	return &Front{
		cfgAddr: addr,
		routes:  make(map[string]*frontRoute),
		certs:   certs,
		logger:  logger,
	}
}

// Start binds the listener and starts the accept loop. Idempotent: a running
// front returns its bound address.
func (f *Front) Start() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.startLocked()
}

func (f *Front) startLocked() (string, error) {
	if f.ln != nil {
		return f.bound, nil
	}
	if f.closed {
		return "", ErrFrontClosed
	}
	ln, err := net.Listen("tcp", f.listenAddr())
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrFrontBind, err)
	}
	f.ln = ln
	f.bound = ln.Addr().String()
	go f.acceptLoop()
	f.logger.Info("aitmproxy front listening", "addr", f.bound)
	return f.bound, nil
}

// listenAddr returns the configured address; the zero value means the OS
// default :443.
func (f *Front) listenAddr() string {
	return f.cfgAddr
}

// Add registers (or replaces) the route host -> campaign's internal port,
// pre-issuing/validating the certificate first so a certificate failure fails
// the whole proxy start. Binds the front listener on first use.
func (f *Front) Add(ctx context.Context, campaignID, host string, port int) error {
	host, err := NormalizeHostname(host)
	if err != nil {
		return fmt.Errorf("aitmproxy: expose: %w", err)
	}
	if _, err := f.certs.Certificate(ctx, host); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrExposeCert, host, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return ErrFrontClosed
	}
	if f.ln == nil {
		if _, err := f.startLocked(); err != nil {
			return err
		}
	}
	f.routes[host] = &frontRoute{campaignID: campaignID, port: port}
	f.logger.Info("aitmproxy front route added", "campaign", campaignID, "host", host, "port", port)
	return nil
}

// Remove drops one hostname route (404-equivalent; absent host is a no-op).
func (f *Front) Remove(host string) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	f.mu.Lock()
	delete(f.routes, host)
	f.mu.Unlock()
}

// RemoveCampaign drops every route for the campaign; called by the Manager on
// stop and shutdown. Returns the number of routes removed.
func (f *Front) RemoveCampaign(campaignID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	removed := 0
	for host, r := range f.routes {
		if r.campaignID == campaignID {
			delete(f.routes, host)
			removed++
		}
	}
	return removed
}

// Addr reports the bound address; empty when the front never started.
func (f *Front) Addr() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bound
}

// Close stops the front listener. Registered routes become unroutable
// (handshakes abort); in-flight relays are not force-closed — they end when
// the underlying campaign proxies stop.
func (f *Front) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	if f.ln == nil {
		return nil
	}
	err := f.ln.Close()
	f.logger.Info("aitmproxy front stopped", "addr", f.bound)
	return err
}

func (f *Front) acceptLoop() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			f.mu.Lock()
			closed := f.closed
			f.mu.Unlock()
			if !closed {
				f.logger.Error("aitmproxy front accept ended", "err", err)
			}
			return
		}
		go f.handle(conn)
	}
}

// handle terminates TLS for one connection and relays the plaintext stream to
// the campaign's internal listener. SNI decides the route BEFORE the
// handshake completes (GetConfigForClient); an unknown SNI aborts the
// handshake without ever touching a campaign handler.
func (f *Front) handle(raw net.Conn) {
	defer raw.Close()

	var port int
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// No NextProtos: the internal servers speak HTTP/1.1; advertising h2
		// here would desynchronize framing after termination.
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			host, err := NormalizeHostname(hi.ServerName)
			if err != nil {
				return nil, fmt.Errorf("aitmproxy front: bad SNI: %w", err)
			}
			f.mu.Lock()
			r, ok := f.routes[host]
			f.mu.Unlock()
			if !ok {
				return nil, fmt.Errorf("aitmproxy front: no route for SNI %q", host)
			}
			port = r.port
			return &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: f.getCert,
			}, nil
		},
	}
	tc := tls.Server(raw, cfg)
	if err := tc.Handshake(); err != nil {
		f.logger.Debug("aitmproxy front handshake failed", "err", err)
		return
	}
	up, err := net.DialTimeout("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		f.logger.Warn("aitmproxy front relay failed", "port", port, "err", err)
		return
	}
	defer up.Close()
	// Plain byte relay in both directions; either side closing ends both.
	go func() {
		_, _ = io.Copy(up, tc)
		_ = up.Close()
	}()
	_, _ = io.Copy(tc, up)
}

// getCert serves the per-SNI certificate from the CertSource (cache hit in
// the common case; issuance happens at Add, refresh inline on expiry).
func (f *Front) getCert(ch *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host, err := NormalizeHostname(ch.ServerName)
	if err != nil {
		return nil, fmt.Errorf("aitmproxy front: bad SNI: %w", err)
	}
	return f.certs.Certificate(ch.Context(), host)
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeHostname canonicalizes an exposure hostname: trim, lowercase, one
// trailing dot stripped. It rejects empty names, bare IP addresses (SNI
// requires a name), wildcards, and malformed labels — fail closed.
func NormalizeHostname(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" {
		return "", errors.New("empty hostname")
	}
	if len(s) > 253 {
		return "", errors.New("hostname too long")
	}
	if net.ParseIP(s) != nil {
		return "", errors.New("IP addresses are not supported; exposure requires a hostname")
	}
	if strings.Contains(s, "*") {
		return "", errors.New("wildcard hostnames are not supported")
	}
	for _, label := range strings.Split(s, ".") {
		if !hostLabel.MatchString(label) {
			return "", fmt.Errorf("invalid hostname label %q", label)
		}
	}
	return s, nil
}
