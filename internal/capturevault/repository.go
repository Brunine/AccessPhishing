// Package capturevault stores the AES-256-GCM-encrypted full-capture shadow
// of creds / session_hijacked events (M12, ADR-0003).
//
// The events table remains the names-only record of every capture; a
// capture_vault row is the encrypted full payload (field values, cookie
// values, raw Set-Cookie headers) linked to its event row. Rows exist only
// for tenants whose policy is capture=full_capture; the plaintext never
// touches disk and never re-enters the names-only event path. Retention is
// enforced by the worker's vault purge job using the tenant's
// credential_retention_days / session_retention_days (auto_purge=false skips
// the tenant entirely).
package capturevault

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"phishforge/internal/db"
)

// Kind values stored in capture_vault.kind (migration 0023 CHECK constraint).
const (
	KindCreds   = "creds"
	KindSession = "session"
)

// Row is one capture_vault insert. PayloadEnc is the internal/crypto envelope
// (version || nonce || ciphertext+tag, base64) of the RAW ingest payload —
// the exact bytes the source sent, before sanitizeEnginePayload reduced the
// names-only event metadata.
type Row struct {
	TenantID    uuid.UUID
	CampaignID  uuid.UUID
	RecipientID uuid.UUID
	EventID     uuid.UUID
	Kind        string // KindCreds | KindSession
	PayloadEnc  string
	CapturedAt  time.Time
}

// Repository inserts capture_vault rows. Exports and the purge job arrive in
// later M12 phases; this phase is write-only.
type Repository struct{}

// NewRepository returns a capture-vault repository.
func NewRepository() *Repository { return &Repository{} }

// Insert stores one encrypted capture shadow. The statement is fully
// parameterized; tenant/campaign/recipient scoping travels with the row
// (resolved from the authenticated recipient token at ingest). The
// UNIQUE (event_id, kind) constraint makes a re-ingest of the same event
// idempotent instead of duplicating vault rows.
func (r *Repository) Insert(ctx context.Context, q db.Querier, in Row) error {
	const sql = `
INSERT INTO capture_vault (tenant_id, campaign_id, recipient_id, event_id, kind, payload_enc, captured_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)`
	if _, err := q.Exec(ctx, sql,
		in.TenantID, in.CampaignID, in.RecipientID, in.EventID,
		in.Kind, in.PayloadEnc, in.CapturedAt); err != nil {
		return fmt.Errorf("capturevault: insert: %w", err)
	}
	return nil
}
