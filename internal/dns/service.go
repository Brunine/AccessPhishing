package dns

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"phishforge/internal/crypto"
	"phishforge/internal/db"
)

// ErrNoDNSProvider is returned when neither the tenant nor the platform has a
// usable credential for the requested provider. Callers surface it fail-closed.
var ErrNoDNSProvider = errors.New("dns: no provider credentials available")

// ProviderCloudflare is the only supported provider in M13c.
const ProviderCloudflare = "cloudflare"

// SupportedProvider reports whether provider name is implemented.
func SupportedProvider(provider string) bool {
	return provider == ProviderCloudflare
}

// Factory builds a Provider from a credential. The default factory constructs
// a Cloudflare client; tests and future providers inject their own.
type Factory func(provider, token string) (Provider, error)

// DefaultFactory builds the built-in provider implementations.
func DefaultFactory(provider, token string) (Provider, error) {
	if !SupportedProvider(provider) {
		return nil, fmt.Errorf("dns: unsupported provider %q", provider)
	}
	return &Cloudflare{Token: token}, nil
}

// Service resolves usable Provider objects for a tenant: the tenant's own
// stored credential first (decrypted with the tenant's AES-GCM key), then the
// operator-level platform credential. With neither, resolution fails closed.
type Service struct {
	creds    *Credentials
	cipher   *crypto.Cipher
	factory  Factory
	platform func(provider string) (Provider, bool)
}

// NewService wires the resolver. factory nil → DefaultFactory; platform nil →
// no platform fallback (tenants must bring their own credentials).
func NewService(creds *Credentials, cipher *crypto.Cipher, factory Factory, platform func(provider string) (Provider, bool)) *Service {
	if factory == nil {
		factory = DefaultFactory
	}
	return &Service{creds: creds, cipher: cipher, factory: factory, platform: platform}
}

// Source names where a resolved provider's credential came from.
const (
	SourceTenant   = "tenant"
	SourcePlatform = "platform"
)

// ForTenant resolves a Provider for tenantID and reports where its credential
// came from ("tenant" or "platform"). q may be a pool or an open transaction.
func (s *Service) ForTenant(ctx context.Context, q db.Querier, tenantID uuid.UUID, provider string) (Provider, string, error) {
	if !SupportedProvider(provider) {
		return nil, "", fmt.Errorf("dns: unsupported provider %q", provider)
	}
	ct, err := s.creds.Active(ctx, q, tenantID, provider)
	switch {
	case err == nil:
		plain, err := s.cipher.Decrypt(tenantID, ct)
		if err != nil {
			return nil, "", fmt.Errorf("dns: decrypt tenant credential: %w", err)
		}
		p, err := s.factory(provider, string(plain))
		if err != nil {
			return nil, "", fmt.Errorf("dns: build tenant provider: %w", err)
		}
		return p, SourceTenant, nil
	case errors.Is(err, ErrNotFound):
		// fall through to the platform provider
	default:
		return nil, "", err
	}
	if s.platform != nil {
		if p, ok := s.platform(provider); ok {
			return p, SourcePlatform, nil
		}
	}
	return nil, "", ErrNoDNSProvider
}

// Encrypt prepares a credential for storage (AES-GCM envelope for tenantID).
func (s *Service) Encrypt(tenantID uuid.UUID, token string) (string, error) {
	return s.cipher.Encrypt(tenantID, []byte(token))
}
