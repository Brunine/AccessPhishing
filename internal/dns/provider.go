// Package dns automates DNS record management against provider APIs (M13c).
// A tenant brings its own provider credential (stored AES-GCM encrypted at
// rest); the platform keeps an operator-level fallback credential from the
// environment. Automation covers the domain-onboarding records the platform
// otherwise forces an operator to place by hand: the _phishforge.<domain>
// ownership-verification TXT, the A record that points a verified hostname at
// the public proxy front, and (through internal/acme) the _acme-challenge
// TXT records for DNS-01 certificate issuance.
//
// Provider is deliberately a structural superset of acme.DNSProvider: any
// Provider also satisfies the ACME issuer's needs, so one resolved provider
// object serves both automation and certificate issuance.
package dns

import "context"

// Provider automates DNS records on one provider account.
type Provider interface {
	// SetTXT creates or leaves the TXT record name with value (idempotent;
	// multiple TXT records at one name are legal and untouched).
	SetTXT(ctx context.Context, name, value string) error
	// ClearTXT removes TXT records at name whose content equals value
	// (records with other content are never touched).
	ClearTXT(ctx context.Context, name, value string) error
	// ZoneExists reports whether the account manages the DNS zone that
	// covers name (e.g. "login.example.com" is covered by "example.com").
	ZoneExists(ctx context.Context, name string) (bool, error)
	// EnsureA creates or leaves an A record at name pointing at ip
	// (idempotent). Existing A records at name with a DIFFERENT address are
	// an error: overwriting live DNS on a possibly-production hostname is a
	// destructive act the platform refuses without an explicit operator
	// decision outside this API.
	EnsureA(ctx context.Context, name, ip string) error
}
