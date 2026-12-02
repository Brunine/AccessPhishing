// Package acme provides the TLS certificate sources behind the AiTM proxy's
// public HTTPS front (M12 Phase F): Static (operator-provided PEM files) and
// Issuer (RFC 8555 ACME client that obtains per-hostname certificates via
// DNS-01 and caches them on disk). Both satisfy aitmproxy.CertSource.
//
// Security posture: certificates are only ever issued for hostnames the
// caller already verified against the tenant's domain inventory (the proxy
// start handler enforces that); this package performs no authorization.
package acme

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Static serves certificates from operator-provided PEM files:
// <Dir>/<host>.crt (full chain, leaf first) and <Dir>/<host>.key. It is the
// manual certificate path for hosts the operator already obtained (e.g. a
// delegated wildcard or a CA that is not ACME). Parsed pairs are memoized per
// host; on-disk changes require a process restart (documented behavior).
type Static struct {
	// Dir is the certificate directory. It must exist; missing files for a
	// requested host are an error (fail closed — no fallback).
	Dir string

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

// Certificate implements aitmproxy.CertSource.
func (s *Static) Certificate(_ context.Context, host string) (*tls.Certificate, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return nil, fmt.Errorf("acme: static source: empty hostname")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.cache[host]; ok {
		return c, nil
	}
	crtPEM, err := os.ReadFile(filepath.Join(s.Dir, host+".crt"))
	if err != nil {
		return nil, fmt.Errorf("acme: static source: read certificate for %s: %w", host, err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(s.Dir, host+".key"))
	if err != nil {
		return nil, fmt.Errorf("acme: static source: read key for %s: %w", host, err)
	}
	pair, err := tls.X509KeyPair(crtPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("acme: static source: parse certificate pair for %s: %w", host, err)
	}
	c := &pair
	if s.cache == nil {
		s.cache = make(map[string]*tls.Certificate)
	}
	s.cache[host] = c
	return c, nil
}
