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

// Repository inserts and reads capture_vault rows. The session read methods
// back the M12 sessions list/export endpoints; the purge job remains a
// later M12 phase.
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

// SessionSummary is one captured session for the metadata-only list. It is
// read from capture_vault JOIN events WITHOUT decryption: cookie NAMES come
// from the names-only event metadata, values are never touched here
// (ADR-0003 rule 6 — the list stays metadata-only).
type SessionSummary struct {
	ID          uuid.UUID
	RecipientID uuid.UUID
	ContactID   *uuid.UUID // nil when the recipient has no contact
	Host        string     // upstream login host; empty for engine-source rows
	CookieNames []string
	CapturedAt  time.Time
}

// SessionCipher is one encrypted session row prepared for export. TenantID
// travels with the row: the per-tenant HKDF key selects the cipher.
type SessionCipher struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	PayloadEnc string
	CapturedAt time.Time
}

// ListSessions returns the campaign's full-capture session rows, oldest
// first, tenant- and campaign-scoped. Cookie names are read from the
// names-only event metadata (zero decryption) and sorted in fixed byte
// (C-collation) order — pinned explicitly so the list is identical on every
// deployment regardless of the database's default collation/libc (a UTF-8
// locale under glibc sorts case-insensitively, under musl it does not).
// An empty campaign returns an empty slice.
func (r *Repository) ListSessions(ctx context.Context, q db.Querier, tenantID, campaignID uuid.UUID) ([]SessionSummary, error) {
	const sql = `
SELECT v.id, v.recipient_id, e.contact_id,
       COALESCE(e.metadata->>'host',''),
       array(SELECT k FROM jsonb_array_elements_text(e.metadata->'cookies') AS t(k) ORDER BY k COLLATE "C"),
       v.captured_at
FROM capture_vault v
JOIN events e ON e.id = v.event_id
WHERE v.tenant_id = $1 AND v.campaign_id = $2 AND v.kind = 'session'
ORDER BY v.captured_at, v.id`
	rows, err := q.Query(ctx, sql, tenantID, campaignID)
	if err != nil {
		return nil, fmt.Errorf("capturevault: list sessions: %w", err)
	}
	defer rows.Close()
	out := []SessionSummary{}
	for rows.Next() {
		var (
			sum     SessionSummary
			contact uuid.NullUUID
			names   []string
		)
		if err := rows.Scan(&sum.ID, &sum.RecipientID, &contact, &sum.Host, &names, &sum.CapturedAt); err != nil {
			return nil, fmt.Errorf("capturevault: scan session: %w", err)
		}
		if contact.Valid {
			id := contact.UUID
			sum.ContactID = &id
		}
		if names == nil {
			names = []string{}
		}
		sum.CookieNames = names
		out = append(out, sum)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("capturevault: iterate sessions: %w", err)
	}
	return out, nil
}

// SessionCiphertexts returns the campaign's encrypted session rows, oldest
// first, tenant- and campaign-scoped. It carries ciphertext only; decryption
// happens exclusively in the audited export handler.
func (r *Repository) SessionCiphertexts(ctx context.Context, q db.Querier, tenantID, campaignID uuid.UUID) ([]SessionCipher, error) {
	const sql = `
SELECT id, tenant_id, payload_enc, captured_at
FROM capture_vault
WHERE tenant_id = $1 AND campaign_id = $2 AND kind = 'session'
ORDER BY captured_at, id`
	rows, err := q.Query(ctx, sql, tenantID, campaignID)
	if err != nil {
		return nil, fmt.Errorf("capturevault: session ciphertexts: %w", err)
	}
	defer rows.Close()
	out := []SessionCipher{}
	for rows.Next() {
		var row SessionCipher
		if err := rows.Scan(&row.ID, &row.TenantID, &row.PayloadEnc, &row.CapturedAt); err != nil {
			return nil, fmt.Errorf("capturevault: scan ciphertext: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("capturevault: iterate ciphertexts: %w", err)
	}
	return out, nil
}
