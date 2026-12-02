package api

import (
	"errors"
	"net/http"

	"phishforge/internal/audit"
	"phishforge/internal/auth"
	"phishforge/internal/httpx"
	"phishforge/internal/tenant"
)

// getTenantPolicy serves GET /tenants/{id}/policy (operator; own tenant only
// unless platform admin). The policy contains no secrets, but its existence is
// tenant-scoped: a non-admin asking for another tenant's policy gets the same
// 404 as an unknown tenant — never a 403 that would confirm the tenant exists.
func (s *Server) getTenantPolicy(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if !p.Role.AtLeast(auth.RoleAdmin) && p.TenantID != id {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "tenant not found")
		return
	}
	pol, err := s.tenants.GetPolicy(r.Context(), s.pool, id)
	if errors.Is(err, tenant.ErrPolicyNotFound) {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "tenant not found")
		return
	}
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load policy")
		return
	}
	httpx.JSON(w, http.StatusOK, pol)
}

// tenantPolicyPatchIn is the PATCH /tenants/{id}/policy body. Every field is
// optional; nil means unchanged.
type tenantPolicyPatchIn struct {
	Capture                 *string `json:"capture"`
	StorePasswords          *bool   `json:"store_passwords"`
	CredentialRetentionDays *int    `json:"credential_retention_days"`
	SessionRetentionDays    *int    `json:"session_retention_days"`
	EventRetentionDays      *int    `json:"event_retention_days"`
	ArtifactRetentionDays   *int    `json:"artifact_retention_days"`
	AutoPurge               *bool   `json:"auto_purge"`
}

// patchTenantPolicy serves PATCH /tenants/{id}/policy (admin only; any tenant
// — platform admins operate the cross-tenant console). Audited in-transaction
// as tenant.policy.update with the changed field list and the capture from→to.
func (s *Server) patchTenantPolicy(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var in tenantPolicyPatchIn
	if !decode(w, r, &in) {
		return
	}
	up := tenant.PolicyUpdate{
		Capture:                 in.Capture,
		StorePasswords:          in.StorePasswords,
		CredentialRetentionDays: in.CredentialRetentionDays,
		SessionRetentionDays:    in.SessionRetentionDays,
		EventRetentionDays:      in.EventRetentionDays,
		ArtifactRetentionDays:   in.ArtifactRetentionDays,
		AutoPurge:               in.AutoPurge,
	}
	if err := up.Validate(); err != nil {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request", err.Error())
		return
	}

	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "begin transaction")
		return
	}
	defer tx.Rollback(r.Context())

	// Load BEFORE for the from→to audit trail; also 404s unknown tenants.
	before, err := s.tenants.GetPolicy(r.Context(), tx, id)
	if errors.Is(err, tenant.ErrPolicyNotFound) {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "tenant not found")
		return
	}
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load policy")
		return
	}

	pol, err := s.tenants.UpdatePolicy(r.Context(), tx, id, up)
	if errors.Is(err, tenant.ErrPolicyNotFound) {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "tenant not found")
		return
	}
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "update policy")
		return
	}

	changed := make([]string, 0, 7)
	if in.Capture != nil {
		changed = append(changed, "capture")
	}
	if in.StorePasswords != nil {
		changed = append(changed, "store_passwords")
	}
	if in.CredentialRetentionDays != nil {
		changed = append(changed, "credential_retention_days")
	}
	if in.SessionRetentionDays != nil {
		changed = append(changed, "session_retention_days")
	}
	if in.EventRetentionDays != nil {
		changed = append(changed, "event_retention_days")
	}
	if in.ArtifactRetentionDays != nil {
		changed = append(changed, "artifact_retention_days")
	}
	if in.AutoPurge != nil {
		changed = append(changed, "auto_purge")
	}
	meta := map[string]any{"changed": changed}
	if in.Capture != nil {
		meta["capture"] = map[string]any{"from": before.Capture, "to": pol.Capture}
	}
	// Record the capture_only coercion explicitly so the audit trail never
	// silently disagrees with the stored row.
	if in.Capture != nil && *in.Capture == tenant.CaptureOnly && in.StorePasswords == nil {
		meta["store_passwords_coerced"] = false
	}

	if err := audit.Write(r.Context(), tx, audit.Entry{
		TenantID:   id,
		ActorID:    p.UserID,
		ActorEmail: p.Email,
		Action:     "tenant.policy.update",
		TargetType: "tenant",
		TargetID:   id.String(),
		Metadata:   meta,
	}); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "audit write")
		return
	}

	if err := tx.Commit(r.Context()); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "commit policy update")
		return
	}
	httpx.JSON(w, http.StatusOK, pol)
}
