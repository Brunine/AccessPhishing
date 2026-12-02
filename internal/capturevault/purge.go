package capturevault

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"phishforge/internal/audit"
)

// PurgeBatchSize bounds how many vault rows one purge statement deletes, so a
// large backlog is drained in bounded passes rather than one unbounded DELETE.
const PurgeBatchSize = 500

// Purger hard-deletes capture_vault rows whose age exceeds the owning
// tenant's retention policy (M12, ADR-0003 rule 6). It runs in the worker
// process on a fixed cadence and is intentionally tenant-agnostic: one pass
// sweeps every tenant whose policy has auto_purge on. Deletion is a HARD
// delete — there are no tombstones for captured material.
//
// Every deleted row gets an append-only audit entry (system actor,
// capturevault.purge) in the same transaction as the delete, mirroring the
// domain expiry roller. The names-only events rows are NOT touched: the
// encrypted shadow disappears, the names-only capture record survives.
type Purger struct {
	pool *pgxpool.Pool
}

// NewPurger builds a vault purger over a connection pool.
func NewPurger(pool *pgxpool.Pool) *Purger { return &Purger{pool: pool} }

// purgeSQL atomically selects up to $1 expired vault rows (locking them,
// skipping any a concurrent pass already holds) and deletes them, returning
// each row's id, tenant, kind, and captured_at for the audit trail.
//
// Expiry is per kind, against the tenant's own policy row: creds rows age
// against credential_retention_days, session rows against
// session_retention_days. auto_purge=false excludes the tenant entirely. A
// row is expired strictly past its window: captured_at < now() - days, so a
// retention of 0 days purges everything older than the sweep instant.
const purgeSQL = `
DELETE FROM capture_vault v
USING (
    SELECT v2.id, v2.tenant_id, v2.kind, v2.captured_at
    FROM capture_vault v2
    JOIN tenant_policies p ON p.tenant_id = v2.tenant_id
    WHERE p.auto_purge
      AND (
           (v2.kind = 'creds'   AND v2.captured_at < now() - p.credential_retention_days * interval '1 day')
        OR (v2.kind = 'session' AND v2.captured_at < now() - p.session_retention_days    * interval '1 day')
      )
    ORDER BY v2.id
    LIMIT $1
    FOR UPDATE OF v2 SKIP LOCKED
) old
WHERE v.id = old.id
RETURNING v.id, v.tenant_id, v.kind, v.captured_at`

// PurgeOnce drains every expired vault row in bounded batches and returns the
// total number deleted. It is idempotent and safe to run on an empty vault
// (returns 0, nil): only rows past their kind's retention window under a
// tenant whose policy has auto_purge on are affected.
func (p *Purger) PurgeOnce(ctx context.Context) (int, error) {
	total := 0
	for {
		n, err := p.purgeBatch(ctx)
		if err != nil {
			return total, err
		}
		total += n
		if n < PurgeBatchSize {
			break
		}
	}
	return total, nil
}

// purgeBatch deletes one batch (<= PurgeBatchSize) and writes its audit
// entries in the same transaction, so the deletion and its audit trail commit
// together.
func (p *Purger) purgeBatch(ctx context.Context) (int, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("capturevault: purge begin: %w", err)
	}
	defer tx.Rollback(ctx)

	type hit struct {
		id         uuid.UUID
		tenantID   uuid.UUID
		kind       string
		capturedAt time.Time
	}
	rows, err := tx.Query(ctx, purgeSQL, PurgeBatchSize)
	if err != nil {
		return 0, fmt.Errorf("capturevault: purge query: %w", err)
	}
	var hits []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.id, &h.tenantID, &h.kind, &h.capturedAt); err != nil {
			rows.Close()
			return 0, fmt.Errorf("capturevault: purge scan: %w", err)
		}
		hits = append(hits, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("capturevault: purge iterate: %w", err)
	}

	for _, h := range hits {
		if err := audit.Write(ctx, tx, audit.Entry{
			TenantID:   h.tenantID,
			Action:     "capturevault.purge",
			TargetType: "capture_vault",
			TargetID:   h.id.String(),
			Metadata: map[string]any{
				"kind":        h.kind,
				"captured_at": h.capturedAt.UTC().Format(time.RFC3339),
				"by":          "system.vault_purge",
			},
		}); err != nil {
			return 0, fmt.Errorf("capturevault: purge audit: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("capturevault: purge commit: %w", err)
	}
	return len(hits), nil
}
