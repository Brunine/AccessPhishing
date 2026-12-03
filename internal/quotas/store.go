package quotas

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"phishforge/internal/db"
)

// ListCaps returns the configured caps for a tenant as resource -> limit. A
// resource absent from the map is uncapped. Only known resources are returned;
// a row with an unexpected resource (impossible under the 0025 CHECK) is
// skipped defensively.
func ListCaps(ctx context.Context, q db.Querier, tenantID uuid.UUID) (map[Resource]int, error) {
	const sql = `SELECT resource, limit_value FROM tenant_quotas WHERE tenant_id = $1`
	rows, err := q.Query(ctx, sql, tenantID)
	if err != nil {
		return nil, fmt.Errorf("quotas: list caps: %w", err)
	}
	defer rows.Close()

	caps := make(map[Resource]int)
	for rows.Next() {
		var (
			res   string
			limit int
		)
		if err := rows.Scan(&res, &limit); err != nil {
			return nil, fmt.Errorf("quotas: scan cap: %w", err)
		}
		r := Resource(res)
		if !r.Valid() {
			continue
		}
		caps[r] = limit
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("quotas: iterate caps: %w", err)
	}
	return caps, nil
}

// Upsert sets a resource's cap for a tenant (INSERT .. ON CONFLICT DO UPDATE).
// The caller validates resource and limit (limit >= 0); the DB CHECKs are the
// backstop. The caller is responsible for auditing the change in the same
// transaction.
func Upsert(ctx context.Context, q db.Querier, tenantID uuid.UUID, resource Resource, limit int) error {
	const sql = `
INSERT INTO tenant_quotas (tenant_id, resource, limit_value)
VALUES ($1, $2, $3)
ON CONFLICT (tenant_id, resource) DO UPDATE SET limit_value = EXCLUDED.limit_value`
	if _, err := q.Exec(ctx, sql, tenantID, string(resource), limit); err != nil {
		return fmt.Errorf("quotas: upsert cap: %w", err)
	}
	return nil
}

// DeleteCap removes a resource's cap for a tenant (returning it to uncapped).
// It reports whether a row was actually removed, so the caller can record an
// accurate from->to in the audit trail. The caller audits in the same tx.
func DeleteCap(ctx context.Context, q db.Querier, tenantID uuid.UUID, resource Resource) (bool, error) {
	const sql = `DELETE FROM tenant_quotas WHERE tenant_id = $1 AND resource = $2`
	tag, err := q.Exec(ctx, sql, tenantID, string(resource))
	if err != nil {
		return false, fmt.Errorf("quotas: delete cap: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// Usage returns the current per-resource row counts for a tenant as ONE query
// of 13 scalar subselects, in the stable All order. The table names come only
// from the validated enum (Resource.table()), never from user input.
func Usage(ctx context.Context, q db.Querier, tenantID uuid.UUID) (map[Resource]int, error) {
	parts := make([]string, len(All))
	for i, r := range All {
		parts[i] = fmt.Sprintf("(SELECT count(*) FROM %s WHERE tenant_id = $1)", r.table())
	}
	sql := "SELECT " + strings.Join(parts, ", ")

	counts := make([]int, len(All))
	dst := make([]any, len(All))
	for i := range counts {
		dst[i] = &counts[i]
	}
	if err := q.QueryRow(ctx, sql, tenantID).Scan(dst...); err != nil {
		return nil, fmt.Errorf("quotas: usage: %w", err)
	}

	used := make(map[Resource]int, len(All))
	for i, r := range All {
		used[r] = counts[i]
	}
	return used, nil
}
