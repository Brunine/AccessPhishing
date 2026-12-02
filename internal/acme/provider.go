package acme

import "context"

// DNSProvider manages the DNS-01 challenge TXT records for a hostname. It is
// the issuer's consumer-side interface: it is satisfied structurally by
// dns.Cloudflare (M13c moved the implementations to internal/dns, which also
// serves the broader DNS automation) and by test fakes.
type DNSProvider interface {
	// SetTXT creates or updates the TXT record name with value.
	SetTXT(ctx context.Context, name, value string) error
	// ClearTXT removes the TXT record name with value (best-effort in
	// callers).
	ClearTXT(ctx context.Context, name, value string) error
}
