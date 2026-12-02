package quotas

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"phishforge/internal/db"
)

// Guard enforces per-tenant resource caps at create time. Enforce mirrors the
// process-level PF_QUOTAS_ENFORCE flag: when false the guard is a no-op with
// zero DB I/O (report-only mode — usage is still observable through the API,
// nothing is ever rejected).
type Guard struct {
	Enforce bool
}

// Check returns *ErrQuotaExceeded when creating one more of resource would put
// the tenant at or over its cap. It must be called with the SAME handle as the
// insert it guards (a tx) so the advisory lock and the count-then-insert window
// share one transaction; called on a pool it still enforces sequentially but
// the lock cannot span statements.
//
// Fast paths take no lock: enforcement off, or no cap row for (tenant,
// resource). Only a capped resource serializes on a per-(tenant, resource)
// advisory lock, re-reads the cap under the lock, then compares the live row
// count.
func (g Guard) Check(ctx context.Context, q db.Querier, tenantID uuid.UUID, resource Resource) error {
	if !g.Enforce {
		return nil // report-only: zero DB I/O
	}
	if !resource.Valid() {
		return fmt.Errorf("quotas: unknown resource %q", resource)
	}

	var limit int
	err := q.QueryRow(ctx,
		`SELECT limit_value FROM tenant_quotas WHERE tenant_id = $1 AND resource = $2`,
		tenantID, string(resource)).Scan(&limit)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // uncapped: no lock taken
	}
	if err != nil {
		return fmt.Errorf("quotas: load cap: %w", err)
	}

	// Serialize concurrent creates of the same (tenant, resource) so the
	// count-then-create window cannot race past the cap. Held for the rest of
	// the caller's transaction.
	if _, err := q.Exec(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended($1::text || ':' || $2, 0))`,
		tenantID, string(resource)); err != nil {
		return fmt.Errorf("quotas: advisory lock: %w", err)
	}

	// Re-read the cap under the lock: it may have changed or been cleared
	// between the first read and acquiring the lock.
	err = q.QueryRow(ctx,
		`SELECT limit_value FROM tenant_quotas WHERE tenant_id = $1 AND resource = $2`,
		tenantID, string(resource)).Scan(&limit)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // cap cleared under the lock: now uncapped
	}
	if err != nil {
		return fmt.Errorf("quotas: reload cap: %w", err)
	}

	var used int
	if err := q.QueryRow(ctx,
		`SELECT count(*) FROM `+resource.table()+` WHERE tenant_id = $1`,
		tenantID).Scan(&used); err != nil {
		return fmt.Errorf("quotas: count usage: %w", err)
	}
	if used >= limit {
		return &ErrQuotaExceeded{Resource: resource, Used: used, Limit: limit}
	}
	return nil
}
