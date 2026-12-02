package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"phishforge/internal/aitmproxy"
	"phishforge/internal/audit"
	"phishforge/internal/auth"
	"phishforge/internal/dns"
	"phishforge/internal/domain"
	"phishforge/internal/httpx"
	"phishforge/internal/quotas"
)

// M13c DNS automation handlers: per-tenant provider credentials (d3) and the
// two record-automation endpoints on the domain inventory (d4). Every handler
// fails closed: no credential → 409 before any state changes, provider API
// errors → 502, and no handler ever returns or logs plaintext token material.

// dnsAutomationReady reports whether the DNS automation dependencies are
// wired (they are nil in harnesses that do not exercise M13c).
func (s *Server) dnsAutomationReady() bool { return s.dnsSvc != nil && s.dnsCreds != nil }

// --- d3: tenant DNS credentials -------------------------------------------

// listDNSCredentials serves GET /tenants/{id}/dns-credentials (operator, own
// tenant only unless platform admin — the same scoping as the policy GET).
// Rows are metadata only: the ciphertext column never leaves the persistence
// layer, so there is nothing to leak in the first place.
func (s *Server) listDNSCredentials(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if !p.Role.AtLeast(auth.RoleAdmin) && p.TenantID != id {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "tenant not found")
		return
	}
	if !s.dnsAutomationReady() {
		httpx.Problem(w, r, http.StatusServiceUnavailable, "unavailable", "dns automation not configured")
		return
	}
	creds, err := s.dnsCreds.List(r.Context(), s.pool, id)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "list dns credentials")
		return
	}
	if creds == nil {
		creds = []dns.Credential{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": creds})
}

// dnsCredUpsertIn is the PUT /tenants/{id}/dns-credentials body. token is the
// provider API token; it is encrypted per-tenant (AES-GCM) before storage and
// never echoed back, logged, or audited.
type dnsCredUpsertIn struct {
	Provider string  `json:"provider"`
	Token    string  `json:"token"`
	Label    *string `json:"label"`
}

// upsertDNSCredential serves PUT /tenants/{id}/dns-credentials (admin only,
// mirroring the policy PATCH route gate). One active credential per
// (tenant, provider): re-saving replaces the secret. Audited in-transaction
// as dns.credential.upsert with provider/label/credential_id — never the
// token.
func (s *Server) upsertDNSCredential(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var in dnsCredUpsertIn
	if !decode(w, r, &in) {
		return
	}
	in.Provider = strings.ToLower(strings.TrimSpace(in.Provider))
	if !dns.SupportedProvider(in.Provider) {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request",
			"unsupported provider (supported: "+dns.ProviderCloudflare+")")
		return
	}
	in.Token = strings.TrimSpace(in.Token)
	if in.Token == "" || len(in.Token) > 4096 {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request", "token must be 1..4096 characters")
		return
	}
	if in.Label != nil {
		l := strings.TrimSpace(*in.Label)
		switch {
		case l == "":
			in.Label = nil
		case len(l) > 200:
			httpx.Problem(w, r, http.StatusBadRequest, "invalid request", "label too long (max 200 characters)")
			return
		default:
			in.Label = &l
		}
	}
	if !s.dnsAutomationReady() {
		httpx.Problem(w, r, http.StatusServiceUnavailable, "unavailable", "dns automation not configured")
		return
	}
	ciphertext, err := s.dnsSvc.Encrypt(id, in.Token)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "encrypt credential")
		return
	}

	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "begin transaction")
		return
	}
	defer tx.Rollback(r.Context())

	// 404 before any mutation when the tenant does not exist (an admin
	// provisiong against a typo'd id must not half-create state).
	if _, err := s.tenants.GetByID(r.Context(), tx, id); err != nil {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "tenant not found")
		return
	}
	// Quota guard applies only to a genuinely NEW (tenant, provider) credential:
	// this route is an upsert keyed on (tenant_id, provider), so re-saving an
	// existing provider's token is an update that must not be blocked at the cap.
	existing, err := s.dnsCreds.List(r.Context(), tx, id)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load dns credentials")
		return
	}
	isNew := true
	for _, ec := range existing {
		if ec.Provider == in.Provider {
			isNew = false
			break
		}
	}
	if isNew && !s.enforceQuota(w, r, tx, id, quotas.DNSCredentials) {
		return
	}
	c, err := s.dnsCreds.Upsert(r.Context(), tx, id, p.UserID, in.Provider, ciphertext, in.Label)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "store credential")
		return
	}
	if err := audit.Write(r.Context(), tx, audit.Entry{
		TenantID: id, ActorID: p.UserID, ActorEmail: p.Email,
		Action: "dns.credential.upsert", TargetType: "dns_credential", TargetID: c.ID.String(),
		Metadata: map[string]any{"provider": c.Provider, "label": c.Label},
	}); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "audit write")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "commit credential upsert")
		return
	}
	httpx.JSON(w, http.StatusOK, c)
}

// deleteDNSCredential serves DELETE /tenants/{id}/dns-credentials/{cid}
// (admin only, in-tx audited dns.credential.delete). A cross-tenant or
// unknown id is the same 404.
func (s *Server) deleteDNSCredential(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	cid, ok := parseUUIDParam(w, r, "cid")
	if !ok {
		return
	}
	if !s.dnsAutomationReady() {
		httpx.Problem(w, r, http.StatusServiceUnavailable, "unavailable", "dns automation not configured")
		return
	}

	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "begin transaction")
		return
	}
	defer tx.Rollback(r.Context())

	if err := s.dnsCreds.Delete(r.Context(), tx, id, cid); err != nil {
		if errors.Is(err, dns.ErrNotFound) {
			httpx.Problem(w, r, http.StatusNotFound, "not found", "credential not found")
			return
		}
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "delete credential")
		return
	}
	if err := audit.Write(r.Context(), tx, audit.Entry{
		TenantID: id, ActorID: p.UserID, ActorEmail: p.Email,
		Action: "dns.credential.delete", TargetType: "dns_credential", TargetID: cid.String(),
	}); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "audit write")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "commit credential delete")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- d4: record automation on the domain inventory -------------------------

// resolveDomainProvider picks the provider for a domain (its stored
// dns_provider when supported, else the only supported one) and resolves a
// usable credential through the tenant-first/platform-fallback service.
// Errors map to the fail-closed statuses: no credential → 409 (operator
// action: store one), anything else → 500.
func (s *Server) resolveDomainProvider(w http.ResponseWriter, r *http.Request, d domain.Domain, tenantID uuid.UUID) (dns.Provider, string, string, bool) {
	providerName := dns.ProviderCloudflare
	if d.DNSProvider != nil && dns.SupportedProvider(*d.DNSProvider) {
		providerName = *d.DNSProvider
	}
	prov, source, err := s.dnsSvc.ForTenant(r.Context(), s.pool, tenantID, providerName)
	if errors.Is(err, dns.ErrNoDNSProvider) {
		httpx.Problem(w, r, http.StatusConflict, "conflict",
			"no DNS provider credential available for "+providerName+" (store a tenant credential via PUT /tenants/{id}/dns-credentials, or configure the platform fallback)")
		return nil, "", "", false
	}
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "resolve dns provider")
		return nil, "", "", false
	}
	return prov, providerName, source, true
}

// zoneCovered verifies the resolved provider actually manages the zone that
// covers domain name — placing records against a zone the account cannot see
// would otherwise surface as a confusing provider 404 AFTER we promised
// automation. Fail closed: unknown → error, not covered → 409.
func (s *Server) zoneCovered(w http.ResponseWriter, r *http.Request, prov dns.Provider, name string) bool {
	dctx, cancel := context.WithTimeout(r.Context(), s.diagTimeout)
	defer cancel()
	ok, err := prov.ZoneExists(dctx, name)
	if err != nil {
		httpx.Problem(w, r, http.StatusBadGateway, "dns provider error", "zone lookup: "+err.Error())
		return false
	}
	if !ok {
		httpx.Problem(w, r, http.StatusConflict, "conflict",
			"the provider account does not manage a zone covering "+name)
		return false
	}
	return true
}

// autoDomainVerification serves POST /domains/{id}/dns/verification
// (operator): mint the verification (same rows + audit as the manual
// endpoint), place the _phishforge.<domain> TXT through the tenant's DNS
// provider, then immediately run the standard verification check. The
// verification rows commit BEFORE any provider call (no network I/O inside a
// transaction); a failed placement leaves the pending row (retryable — the
// next call expires it and mints a fresh token) and a 502.
func (s *Server) autoDomainVerification(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if !s.dnsAutomationReady() {
		httpx.Problem(w, r, http.StatusServiceUnavailable, "unavailable", "dns automation not configured")
		return
	}

	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "begin transaction")
		return
	}
	defer tx.Rollback(r.Context())

	d, err := s.domains.GetByID(r.Context(), tx, p.TenantID, id)
	if errors.Is(err, domain.ErrNotFound) {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "domain not found")
		return
	}
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load domain")
		return
	}
	if !d.CanRequestVerification() {
		httpx.Problem(w, r, http.StatusConflict, "conflict",
			"verification can only be requested while the domain is pending_verification (status '"+string(d.Status)+"')")
		return
	}
	prov, providerName, source, okProv := s.resolveDomainProvider(w, r, d, p.TenantID)
	if !okProv {
		return
	}

	token, err := genVerificationToken()
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "generate token")
		return
	}
	txtRecord := "pf-domain-verify=" + token
	hostname := "_phishforge." + d.Name

	if err := s.domains.ExpirePendingVerifications(r.Context(), tx, p.TenantID, id); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "expire prior verifications")
		return
	}
	v, err := s.domains.CreateVerification(r.Context(), tx, p.TenantID, id, hostname, txtRecord, token)
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "create verification")
		return
	}
	if err := audit.Write(r.Context(), tx, audit.Entry{
		TenantID: p.TenantID, ActorID: p.UserID, ActorEmail: p.Email,
		Action: "domain.verification.create", TargetType: "domain_verification", TargetID: v.ID.String(),
		Metadata: map[string]any{"domain_id": id.String(), "hostname": hostname, "automated": true},
	}); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "audit write")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "commit verification")
		return
	}

	// External placement, after the commit.
	dctx, cancel := context.WithTimeout(r.Context(), s.diagTimeout)
	defer cancel()
	if ok, err := prov.ZoneExists(dctx, d.Name); err != nil {
		httpx.Problem(w, r, http.StatusBadGateway, "dns provider error", "zone lookup: "+err.Error())
		return
	} else if !ok {
		httpx.Problem(w, r, http.StatusConflict, "conflict",
			"the provider account does not manage a zone covering "+d.Name)
		return
	}
	if err := prov.SetTXT(dctx, hostname, txtRecord); err != nil {
		httpx.Problem(w, r, http.StatusBadGateway, "dns provider error", "place TXT: "+err.Error())
		return
	}

	// Immediate check through the shared core; it writes its own audit (with
	// the automation context merged in) and its own problem responses.
	resp, okResp := s.runVerificationCheck(w, r, p, id, v.ID, map[string]any{
		"automated": true, "dns_provider": providerName, "dns_source": source,
	})
	if !okResp {
		return
	}
	resp["verification_id"] = v.ID
	resp["hostname"] = hostname
	resp["txt_record"] = txtRecord
	resp["dns_provider"] = providerName
	resp["dns_source"] = source
	httpx.JSON(w, http.StatusOK, resp)
}

// dnsProxyRecordIn is the POST /domains/{id}/dns/proxy-record body: the
// hostname (the domain itself or one of its subdomains) that should point at
// the public proxy front.
type dnsProxyRecordIn struct {
	Hostname string `json:"hostname"`
}

// createProxyRecord serves POST /domains/{id}/dns/proxy-record (operator):
// ensure an A record at hostname → AITMPROXY_FRONT_IP through the tenant's
// DNS provider. The hostname must normalize and belong to the domain (equal
// or subdomain); the domain must be verified or beyond; the front IP must be
// configured (400 otherwise). Existing A records pointing elsewhere are a
// 409 — repointing live DNS is refused, never automatic.
func (s *Server) createProxyRecord(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var in dnsProxyRecordIn
	if !decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.Hostname) == "" {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request", "hostname is required")
		return
	}
	host, err := aitmproxy.NormalizeHostname(in.Hostname)
	if err != nil {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request", "invalid hostname: "+err.Error())
		return
	}
	if s.frontIP == "" {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request",
			"proxy front IP not configured (AITMPROXY_FRONT_IP)")
		return
	}
	if !s.dnsAutomationReady() {
		httpx.Problem(w, r, http.StatusServiceUnavailable, "unavailable", "dns automation not configured")
		return
	}

	d, err := s.domains.GetByID(r.Context(), s.pool, p.TenantID, id)
	if errors.Is(err, domain.ErrNotFound) {
		httpx.Problem(w, r, http.StatusNotFound, "not found", "domain not found")
		return
	}
	if err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "load domain")
		return
	}
	if host != d.Name && !strings.HasSuffix(host, "."+d.Name) {
		httpx.Problem(w, r, http.StatusBadRequest, "invalid request",
			"hostname must be "+d.Name+" or a subdomain of it")
		return
	}
	switch d.Status {
	case domain.StatusVerified, domain.StatusAuthorized, domain.StatusActive:
		// usable
	default:
		httpx.Problem(w, r, http.StatusConflict, "conflict",
			"proxy records can only be placed for verified domains (status '"+string(d.Status)+"')")
		return
	}
	prov, providerName, source, okProv := s.resolveDomainProvider(w, r, d, p.TenantID)
	if !okProv {
		return
	}
	if !s.zoneCovered(w, r, prov, d.Name) {
		return
	}

	dctx, cancel := context.WithTimeout(r.Context(), s.diagTimeout)
	defer cancel()
	if err := prov.EnsureA(dctx, host, s.frontIP); err != nil {
		if errors.Is(err, dns.ErrARecordConflict) {
			httpx.Problem(w, r, http.StatusConflict, "conflict", err.Error())
			return
		}
		httpx.Problem(w, r, http.StatusBadGateway, "dns provider error", "ensure A record: "+err.Error())
		return
	}

	// The A record is the mutation; audit it in its own transaction
	// (the provider call itself is necessarily outside any DB tx).
	if err := s.auditStandalone(r, p, "domain.dns.proxy_record", "domain", id.String(), map[string]any{
		"hostname": host, "ip": s.frontIP, "provider": providerName, "source": source,
	}); err != nil {
		httpx.Problem(w, r, http.StatusInternalServerError, "internal error", "audit write")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{
		"hostname": host, "ip": s.frontIP, "provider": providerName, "source": source,
	})
}

// auditStandalone writes one audit entry in its own short transaction — for
// consequential external mutations (DNS record placement) that happen outside
// any database transaction by necessity.
func (s *Server) auditStandalone(r *http.Request, p auth.Principal, action, targetType, targetID string, meta map[string]any) error {
	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	if err := audit.Write(r.Context(), tx, audit.Entry{
		TenantID: p.TenantID, ActorID: p.UserID, ActorEmail: p.Email,
		Action: action, TargetType: targetType, TargetID: targetID, Metadata: meta,
	}); err != nil {
		return err
	}
	return tx.Commit(r.Context())
}
