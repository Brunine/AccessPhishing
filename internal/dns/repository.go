package dns

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"phishforge/internal/db"
)

// ErrNotFound is returned when a credential row does not exist (or is not
// visible inside the requesting tenant).
var ErrNotFound = errors.New("dns: not found")

// Credential is a stored DNS provider credential. Ciphertext never leaves the
// persistence layer in API responses — Credential carries no token material.
type Credential struct {
	ID        uuid.UUID `json:"id"`
	TenantID  uuid.UUID `json:"tenant_id"`
	Provider  string    `json:"provider"`
	Label     *string   `json:"label,omitempty"`
	CreatedBy uuid.UUID `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const credCols = `id, tenant_id, provider, label, created_by, created_at, updated_at`

func scanCredential(row pgx.Row) (Credential, error) {
	var c Credential
	err := row.Scan(&c.ID, &c.TenantID, &c.Provider, &c.Label, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	return c, err
}

// Credentials persists per-tenant DNS provider credentials. One active
// credential per (tenant, provider): re-saving replaces the secret.
type Credentials struct{}

// NewCredentials builds the credential repository.
func NewCredentials() *Credentials { return &Credentials{} }

// Upsert stores (or replaces) the tenant's active credential for provider as
// an AES-GCM ciphertext produced by the caller.
func (r *Credentials) Upsert(ctx context.Context, q db.Querier, tenantID, createdBy uuid.UUID, provider, ciphertext string, label *string) (Credential, error) {
	const sql = `INSERT INTO dns_credentials
	    (tenant_id, provider, ciphertext, label, created_by)
	    VALUES ($1, $2, $3, $4, $5)
	    ON CONFLICT (tenant_id, provider) DO UPDATE
	        SET ciphertext = EXCLUDED.ciphertext,
	            label      = COALESCE(EXCLUDED.label, dns_credentials.label),
	            updated_at = now()
	    RETURNING ` + credCols
	c, err := scanCredential(q.QueryRow(ctx, sql, tenantID, provider, ciphertext, label, createdBy))
	if err != nil {
		return Credential{}, fmt.Errorf("dns: upsert credential: %w", err)
	}
	return c, nil
}

// Active returns the tenant's stored ciphertext for provider, or ErrNotFound.
func (r *Credentials) Active(ctx context.Context, q db.Querier, tenantID uuid.UUID, provider string) (string, error) {
	const sql = `SELECT ciphertext FROM dns_credentials WHERE tenant_id = $1 AND provider = $2`
	var ct string
	err := q.QueryRow(ctx, sql, tenantID, provider).Scan(&ct)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("dns: active credential: %w", err)
	}
	return ct, nil
}

// List returns the tenant's credentials (metadata only — never ciphertext).
func (r *Credentials) List(ctx context.Context, q db.Querier, tenantID uuid.UUID) ([]Credential, error) {
	const sql = `SELECT ` + credCols + ` FROM dns_credentials WHERE tenant_id = $1 ORDER BY created_at, id`
	rows, err := q.Query(ctx, sql, tenantID)
	if err != nil {
		return nil, fmt.Errorf("dns: list credentials: %w", err)
	}
	defer rows.Close()
	var out []Credential
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, fmt.Errorf("dns: list credentials: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("dns: list credentials: %w", err)
	}
	return out, nil
}

// Delete removes the tenant's credential id, or ErrNotFound.
func (r *Credentials) Delete(ctx context.Context, q db.Querier, tenantID, id uuid.UUID) error {
	tag, err := q.Exec(ctx, `DELETE FROM dns_credentials WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return fmt.Errorf("dns: delete credential: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
