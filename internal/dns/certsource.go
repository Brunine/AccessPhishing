package dns

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"

	"github.com/google/uuid"

	"phishforge/internal/acme"
	"phishforge/internal/db"
	"phishforge/internal/domain"
)

// ErrAmbiguousDomain is returned when a hostname exists in MORE THAN ONE
// tenant's inventory. The shared front only sees SNI — it cannot know which
// tenant's credential to use, so resolution fails closed.
var ErrAmbiguousDomain = errors.New("dns: hostname exists in multiple tenants")

// CertResolver implements aitmproxy.CertSource with tenant-aware ACME
// issuance (M13c): a hostname owned by exactly one inventory domain resolves
// that tenant's DNS credential (tenant first, platform fallback) and issues
// through a per-tenant ACME account — one account key per tenant, cached under
// CertDir/<tenantID>. Hostnames with no inventory row fall through to the
// platform issuer (the operator's own zones). A nil Platform issuer makes
// unknown hosts fail closed.
type CertResolver struct {
	pool     db.Querier
	Domains  *domain.Repository
	Service  *Service
	Platform *acme.Issuer // nil → non-inventory hosts fail closed
	DirURL   string
	Contact  []string
	CertDir  string
	Logger   *slog.Logger

	mu      sync.Mutex
	issuers map[uuid.UUID]*acme.Issuer
}

// NewCertResolver builds the resolver. pool is the query source for hostname
// lookup (the API server's pool; hostname resolution is read-only).
func NewCertResolver(pool db.Querier, domains *domain.Repository, service *Service, platform *acme.Issuer, dirURL string, contact []string, certDir string, logger *slog.Logger) *CertResolver {
	return &CertResolver{
		pool:     pool,
		Domains:  domains,
		Service:  service,
		Platform: platform,
		DirURL:   dirURL,
		Contact:  contact,
		CertDir:  certDir,
		Logger:   logger,
		issuers:  map[uuid.UUID]*acme.Issuer{},
	}
}

// Certificate implements aitmproxy.CertSource.
func (r *CertResolver) Certificate(ctx context.Context, host string) (*tls.Certificate, error) {
	doms, err := r.Domains.FindByNameGlobal(ctx, r.pool, host)
	if err != nil {
		return nil, fmt.Errorf("dns: resolve certificate owner for %s: %w", host, err)
	}
	switch len(doms) {
	case 0:
		if r.Platform == nil {
			return nil, fmt.Errorf("dns: no certificate source for %s (not an inventory domain and no platform issuer configured)", host)
		}
		return r.Platform.Certificate(ctx, host)
	case 1:
		d := doms[0]
		provider := ProviderCloudflare
		if d.DNSProvider != nil && SupportedProvider(*d.DNSProvider) {
			provider = *d.DNSProvider
		}
		p, _, err := r.Service.ForTenant(ctx, r.pool, d.TenantID, provider)
		if err != nil {
			return nil, fmt.Errorf("dns: resolve provider for %s: %w", host, err)
		}
		iss, err := r.issuerFor(d.TenantID, p)
		if err != nil {
			return nil, err
		}
		return iss.Certificate(ctx, host)
	default:
		return nil, fmt.Errorf("%w: %s", ErrAmbiguousDomain, host)
	}
}

// issuerFor lazily builds (and caches) the per-tenant ACME issuer. The cache
// key is the tenant id: one ACME account per tenant, isolated rate limits and
// account keys. A credential rotation takes effect on process restart — the
// cached issuer keeps the provider it was built with.
func (r *CertResolver) issuerFor(tenantID uuid.UUID, p Provider) (*acme.Issuer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if iss, ok := r.issuers[tenantID]; ok {
		return iss, nil
	}
	iss := acme.NewIssuer(r.DirURL, filepath.Join(r.CertDir, tenantID.String()),
		r.Contact, p, r.Logger)
	r.issuers[tenantID] = iss
	return iss, nil
}
