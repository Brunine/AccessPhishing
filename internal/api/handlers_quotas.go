package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"phishforge/internal/audit"
	"phishforge/internal/auth"
	"phishforge/internal/db"
	"phishforge/internal/httpx"
	"phishforge/internal/quotas"
	"phishforge/internal/tenant"
)

// enforceQuota runs the M13d create-time quota guard with the given handle —
// callers MUST pass the SAME handle as the insert it guards (the tx where one
// exists). It returns true to proceed. On the cap it writes a 403 problem+json
// whose detail carries resource/used/limit and returns false; on any other
// guard error it writes a 500 and returns false. When enforcement is off the
// guard is a no-op and this always returns true with zero DB I/O.
func (s *Server) enforceQuota(w http.ResponseWriter, r *http.Request, q db.Querier, tenantID uuid.UUID, resource quotas.Resource) bool {
	err := s.quotas.Check(r.Context(), q, tenantID, resource)
	if err == nil {
		return true
	}
	var qe *quotas.ErrQuotaExceeded
	if errors.As(err, &qe) {
		httpx.Problem(w, r, http.StatusForbidden, "quota exceeded",
			fmt.Sprintf("quota exceeded for %s: used %d of %d", qe.Resource, qe.Used, qe.Limit))
		return false
	}
	httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "quota check")
	return false
}

// M13d per-tenant resource quotas. GET always exposes usage and the configured
// caps (and whether enforcement is on); PUT sets or clears one resource's cap.
// Rejections at create time only happen when PF_QUOTAS_ENFORCE is on — the GET
// is unaffected by the gate, so an operator can always see where a tenant
// stands relative to its limits.

// getTenantQuotas serves GET /tenants/{id}/quotas (operator; own tenant only
// unless platform admin). Like the policy GET, a non-admin asking for another
// tenant's quotas gets the same 404 as an unknown tenant — never a 403 that
// would confirm the tenant exists.
func (s *Server) getTenantQuotas(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if !p.Role.AtLeast(auth.RoleAdmin) && p.TenantID != id {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "tenant not found")
		return
	}
	// Quotas are never auto-provisioned, so there may be no rows at all; confirm
	// the tenant exists explicitly to 404 an unknown id (same masking for an
	// admin hitting a typo'd id).
	if _, err := s.tenants.GetByID(r.Context(), s.pool, id); err != nil {
		if errors.Is(err, tenant.ErrNotFound) {
			httpx.Problem(w, r, http.StatusNotFound, "not found", "tenant not found")
			return
		}
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load tenant")
		return
	}

	caps, err := quotas.ListCaps(r.Context(), s.pool, id)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load quotas")
		return
	}
	used, err := quotas.Usage(r.Context(), s.pool, id)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load usage")
		return
	}

	items := make([]quotas.Status, 0, len(quotas.All))
	for _, res := range quotas.All {
		st := quotas.Status{Resource: res, Used: used[res]}
		if lim, ok := caps[res]; ok {
			l := lim
			st.Limit = &l
		}
		items = append(items, st)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{
		"enforcing": s.quotas.Enforce,
		"items":     items,
	})
}

// quotaPutIn is the PUT /tenants/{id}/quotas/{resource} body. limit is required
// and is either a non-negative integer (set the cap) or null (clear the cap,
// back to uncapped). json.RawMessage lets us tell an explicit null apart from a
// missing field.
type quotaPutIn struct {
	Limit json.RawMessage `json:"limit"`
}

// putTenantQuota serves PUT /tenants/{id}/quotas/{resource} (admin, any
// tenant). A null limit deletes the row (uncapped); a non-negative integer
// upserts it. Audited in-transaction as tenant.quota.update with the resource
// and the from->to limit.
func (s *Server) putTenantQuota(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	resource := quotas.Resource(chi.URLParam(r, "resource"))
	if !resource.Valid() {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request", "unknown quota resource")
		return
	}

	var in quotaPutIn
	if !decode(w, r, &in) {
		return
	}
	if in.Limit == nil {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request", "limit is required (a non-negative integer or null)")
		return
	}
	clearing := string(in.Limit) == "null"
	var limit int
	if !clearing {
		if err := json.Unmarshal(in.Limit, &limit); err != nil {
			httpx.Problem(w, r, http.StatusBadRequest, "invalid request", "limit must be a non-negative integer or null")
			return
		}
		if limit < 0 {
			httpx.Problem(w, r, http.StatusBadRequest, "invalid request", "limit must be >= 0")
			return
		}
	}

	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "begin transaction")
		return
	}
	defer tx.Rollback(r.Context())

	// 404 before any mutation when the tenant does not exist.
	if _, err := s.tenants.GetByID(r.Context(), tx, id); err != nil {
		if errors.Is(err, tenant.ErrNotFound) {
			httpx.Problem(w, r, http.StatusNotFound, "not found", "tenant not found")
			return
		}
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load tenant")
		return
	}

	// Load the prior cap for the from->to audit trail.
	caps, err := quotas.ListCaps(r.Context(), tx, id)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load quotas")
		return
	}
	var from any
	if prev, ok := caps[resource]; ok {
		from = prev
	}

	var to any
	var respLimit *int
	if clearing {
		if _, err := quotas.DeleteCap(r.Context(), tx, id, resource); err != nil {
			httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "clear quota")
			return
		}
		to = nil
	} else {
		if err := quotas.Upsert(r.Context(), tx, id, resource, limit); err != nil {
			httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "set quota")
			return
		}
		l := limit
		respLimit = &l
		to = limit
	}

	if err := audit.Write(r.Context(), tx, audit.Entry{
		TenantID:   id,
		ActorID:    p.UserID,
		ActorEmail: p.Email,
		Action:     "tenant.quota.update",
		TargetType: "tenant",
		TargetID:   id.String(),
		Metadata:   map[string]any{"resource": string(resource), "from": from, "to": to},
	}); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "audit write")
		return
	}

	if err := tx.Commit(r.Context()); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "commit quota update")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"resource": string(resource), "limit": respLimit})
}
