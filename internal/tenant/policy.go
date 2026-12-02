package tenant

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"phishforge/internal/db"
)

// Capture-mode values stored in tenant_policies.capture (column and default
// policy row since migration 0002; the 'full' label was renamed to
// 'full_capture' by migration 0023 so the stored vocabulary matches the
// documented M12 policy surface).
//
//   - CaptureOnly is the platform default: captured values are stripped at
//     ingest (sanitizeEnginePayload) and only field/cookie NAMES survive in
//     the events table.
//   - FullCapture additionally stores every creds / session_hijacked capture
//     AES-256-GCM-encrypted in capture_vault, linked to its events row
//     (M12, ADR-0003). The names-only event boundary itself is unchanged in
//     both modes; the vault is an additive, encrypted shadow.
const (
	CaptureOnly = "capture_only"
	FullCapture = "full_capture"
)

// RetentionDaysMax bounds every *_retention_days field accepted through the
// API (10 years). The DB CHECK only enforces >= 0; the API is stricter so a
// fat-fingered 999999 cannot disable purging forever.
const RetentionDaysMax = 3650

// Policy is one tenant_policies row: the per-tenant capture and data-retention
// policy. One row per tenant, auto-provisioned at tenant creation (0002).
type Policy struct {
	TenantID                uuid.UUID `json:"tenant_id"`
	Capture                 string    `json:"capture"`
	StorePasswords          bool      `json:"store_passwords"`
	CredentialRetentionDays int       `json:"credential_retention_days"`
	SessionRetentionDays    int       `json:"session_retention_days"`
	EventRetentionDays      int       `json:"event_retention_days"`
	ArtifactRetentionDays   int       `json:"artifact_retention_days"`
	AutoPurge               bool      `json:"auto_purge"`
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

// ErrPolicyNotFound is returned when a tenant has no policy row. Tenants get
// one auto-provisioned at creation, so this effectively means the tenant does
// not exist.
var ErrPolicyNotFound = errors.New("tenant: policy not found")

// PolicyUpdate is a partial PATCH of a tenant policy: nil fields are left
// unchanged.
type PolicyUpdate struct {
	Capture                 *string
	StorePasswords          *bool
	CredentialRetentionDays *int
	SessionRetentionDays    *int
	EventRetentionDays      *int
	ArtifactRetentionDays   *int
	AutoPurge               *bool
}

// Validate enforces the API-level policy rules (the DB CHECK constraints are
// the backstop):
//   - capture, when set, must be capture_only or full_capture;
//   - every retention field, when set, must be within [0, RetentionDaysMax];
//   - capture_only combined with an explicit store_passwords=true is rejected:
//     capture-only tenants must not retain passwords (mirrors
//     chk_capture_only_no_passwords; switching to capture_only with
//     store_passwords unset is silently coerced to false by UpdatePolicy).
func (u PolicyUpdate) Validate() error {
	if u.Capture != nil && *u.Capture != CaptureOnly && *u.Capture != FullCapture {
		return fmt.Errorf("capture must be %q or %q", CaptureOnly, FullCapture)
	}
	days := []struct {
		name string
		val  *int
	}{
		{"credential_retention_days", u.CredentialRetentionDays},
		{"session_retention_days", u.SessionRetentionDays},
		{"event_retention_days", u.EventRetentionDays},
		{"artifact_retention_days", u.ArtifactRetentionDays},
	}
	for _, d := range days {
		if d.val != nil && (*d.val < 0 || *d.val > RetentionDaysMax) {
			return fmt.Errorf("%s must be between 0 and %d", d.name, RetentionDaysMax)
		}
	}
	if u.Capture != nil && *u.Capture == CaptureOnly && u.StorePasswords != nil && *u.StorePasswords {
		return fmt.Errorf("store_passwords cannot be true while capture is %q", CaptureOnly)
	}
	return nil
}

const policyColumns = `tenant_id, capture::text, store_passwords, credential_retention_days,
    session_retention_days, event_retention_days, artifact_retention_days,
    auto_purge, created_at, updated_at`

func scanPolicy(row pgx.Row) (Policy, error) {
	var p Policy
	if err := row.Scan(&p.TenantID, &p.Capture, &p.StorePasswords,
		&p.CredentialRetentionDays, &p.SessionRetentionDays,
		&p.EventRetentionDays, &p.ArtifactRetentionDays,
		&p.AutoPurge, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// GetPolicy loads a tenant's policy row, or ErrPolicyNotFound.
func (r *Repository) GetPolicy(ctx context.Context, q db.Querier, tenantID uuid.UUID) (Policy, error) {
	const sql = `SELECT ` + policyColumns + ` FROM tenant_policies WHERE tenant_id = $1`
	p, err := scanPolicy(q.QueryRow(ctx, sql, tenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Policy{}, ErrPolicyNotFound
	}
	if err != nil {
		return Policy{}, fmt.Errorf("tenant: get policy: %w", err)
	}
	return p, nil
}

// UpdatePolicy applies a partial update and returns the stored row. Setting
// capture to CaptureOnly always stores store_passwords=false (the DB CHECK
// forbids the combination; the coercion keeps a bare capture-only PATCH
// valid). The caller is responsible for auditing the change in the same
// transaction.
func (r *Repository) UpdatePolicy(ctx context.Context, q db.Querier, tenantID uuid.UUID, u PolicyUpdate) (Policy, error) {
	if u.Capture != nil && *u.Capture == CaptureOnly && (u.StorePasswords == nil || !*u.StorePasswords) {
		f := false
		u.StorePasswords = &f
	}

	sets := []string{}
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if u.Capture != nil {
		sets = append(sets, "capture = "+arg(*u.Capture)+"::capture_mode")
	}
	if u.StorePasswords != nil {
		sets = append(sets, "store_passwords = "+arg(*u.StorePasswords))
	}
	if u.CredentialRetentionDays != nil {
		sets = append(sets, "credential_retention_days = "+arg(*u.CredentialRetentionDays))
	}
	if u.SessionRetentionDays != nil {
		sets = append(sets, "session_retention_days = "+arg(*u.SessionRetentionDays))
	}
	if u.EventRetentionDays != nil {
		sets = append(sets, "event_retention_days = "+arg(*u.EventRetentionDays))
	}
	if u.ArtifactRetentionDays != nil {
		sets = append(sets, "artifact_retention_days = "+arg(*u.ArtifactRetentionDays))
	}
	if u.AutoPurge != nil {
		sets = append(sets, "auto_purge = "+arg(*u.AutoPurge))
	}
	if len(sets) == 0 {
		return r.GetPolicy(ctx, q, tenantID)
	}

	sql := `UPDATE tenant_policies SET ` + strings.Join(sets, ", ") +
		` WHERE tenant_id = ` + arg(tenantID) + ` RETURNING ` + policyColumns
	p, err := scanPolicy(q.QueryRow(ctx, sql, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return Policy{}, ErrPolicyNotFound
	}
	if err != nil {
		return Policy{}, fmt.Errorf("tenant: update policy: %w", err)
	}
	return p, nil
}
