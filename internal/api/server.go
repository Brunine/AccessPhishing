// Package api wires the chi router, middleware, auth, and HTTP handlers.
package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"phishforge/internal/aitmproxy"
	"phishforge/internal/apikey"
	"phishforge/internal/approval"
	"phishforge/internal/auth"
	"phishforge/internal/campaign"
	"phishforge/internal/candidate"
	"phishforge/internal/capturevault"
	"phishforge/internal/client"
	"phishforge/internal/contact"
	"phishforge/internal/crypto"
	"phishforge/internal/dns"
	"phishforge/internal/dnsdiag"
	"phishforge/internal/domain"
	"phishforge/internal/engagement"
	"phishforge/internal/engine"
	"phishforge/internal/engine/adapter"
	"phishforge/internal/enginehealth"
	"phishforge/internal/enginerepo"
	"phishforge/internal/events"
	"phishforge/internal/group"
	"phishforge/internal/httpx"
	"phishforge/internal/llmdraft"
	"phishforge/internal/osintclient"
	"phishforge/internal/osintresult"
	"phishforge/internal/profiles"
	"phishforge/internal/prompttpl"
	"phishforge/internal/qr"
	"phishforge/internal/quotas"
	"phishforge/internal/recipient"
	"phishforge/internal/report"
	"phishforge/internal/sendingprofile"
	"phishforge/internal/suppression"
	tmpl "phishforge/internal/template"
	"phishforge/internal/tenant"
	"phishforge/internal/user"
)

// Enqueuer schedules background tasks (implemented by internal/tasks.Client).
type Enqueuer interface {
	EnqueueCampaignSend(ctx context.Context, tenantID, campaignID uuid.UUID) error
	// EnqueueCandidateCollect schedules an engagement-scoped domain-candidate
	// discovery run (M8d). The actual work is done by the worker.
	EnqueueCandidateCollect(ctx context.Context, tenantID, engagementID, requestedBy uuid.UUID) error
}

// LLMClient drafts message content. Implemented by internal/llm.Client; a nil
// value means the feature is disabled (generate returns 503). Output is treated
// as data (stored as a draft), never executed.
type LLMClient interface {
	Generate(ctx context.Context, prompt string) (string, error)
	Ping(ctx context.Context) error
	Model() string
}

// OSINTClient aggregates passive public info via the OSINT microservice. A nil
// value means the feature is disabled (osint endpoints return 503).
type OSINTClient interface {
	Health(ctx context.Context) error
	Collect(ctx context.Context, domain string) (osintclient.Result, error)
}

// Deps are the dependencies required to build a Server.
type Deps struct {
	Pool     *pgxpool.Pool
	BaseURL  string
	Cipher   *crypto.Cipher
	Enqueuer Enqueuer
	LLM      LLMClient
	Engines  *engine.Manager
	OSINT    OSINTClient
	// Resolver backs the DNS diagnostics; nil uses the system resolver.
	Resolver dnsdiag.Resolver
	// DiagTimeout bounds each DNS/TLS lookup; zero defaults to 10s.
	DiagTimeout time.Duration
	// QRSize is the QR-code PNG edge in pixels; zero defaults to qr.DefaultSize.
	QRSize int
	// QRECLevel is the QR error-correction level (L|M|Q|H); empty defaults to M.
	QRECLevel string
	// AITMProxyPortMin/Max bound the port range the in-process AiTM proxies
	// (M5) bind one-per-campaign. A zero/invalid range defaults to 9100–9199.
	AITMProxyPortMin int
	AITMProxyPortMax int
	// AITMProxyCloneDir is the base directory for per-campaign login-page clones
	// (M5 Phase 2). Empty defaults to a temp directory (tests); production sets
	// it from AITMPROXY_CLONE_DIR.
	AITMProxyCloneDir string
	// AITMProxyCloneTimeout bounds each clone fetch of the upstream login page.
	// Zero defaults to 15s.
	AITMProxyCloneTimeout time.Duration
	// AITMFront enables the shared public HTTPS front (M12 Phase F): ONE
	// SNI-routed TLS listener that relays into the private per-campaign
	// listeners (ADR-0004). Non-nil AITMFront is the certificate source; nil
	// keeps every proxy localhost-only and exposure requests fail closed (400).
	AITMFront     aitmproxy.CertSource
	AITMFrontAddr string
	// M13c DNS automation: DNSService resolves tenant-first/platform-fallback
	// provider credentials and DNSCreds persists them (AES-GCM ciphertexts).
	// Either nil keeps the dns-credential and record-automation endpoints
	// fail-closed (503). AITMFrontIP is the public IPv4 the proxy-record
	// endpoint points A records at; empty keeps that endpoint 400.
	DNSService  *dns.Service
	DNSCreds    *dns.Credentials
	AITMFrontIP string
	// TLSInspector probes a host's leaf certificate for domain diagnostics; nil
	// uses dnsdiag.TLS. Injected in tests to supply a certificate with a known
	// NotAfter. Like the DNS resolver, it is only ever given a stored domain name.
	TLSInspector func(ctx context.Context, host string, port int, timeout time.Duration) (dnsdiag.TLSInfo, error)
	// TLSExpiringThreshold is how close to a cert's NotAfter the derived
	// tls_status flips from "valid" to "expiring". Zero defaults to 30 days.
	TLSExpiringThreshold time.Duration
	// QuotasEnforce turns per-tenant resource quotas from report-only into hard
	// enforcement at create time (M13d, PF_QUOTAS_ENFORCE). Default false: GET
	// always exposes usage, nothing is rejected.
	QuotasEnforce bool
	// PublicLinkHost overrides the origin victim-facing tracking links are
	// built from (M14b, PUBLIC_LINK_HOST): click_url, pixel_url, QR click URLs
	// and delivery-email links. Empty keeps the historical BASE_URL origin.
	// Engine callback URLs intentionally stay on BASE_URL. Validated and
	// trailing-slash-trimmed by config.Load.
	PublicLinkHost string
}

// Server holds dependencies shared by HTTP handlers.
type Server struct {
	pool           *pgxpool.Pool
	baseURL        string
	publicLinkHost string
	cipher         *crypto.Cipher
	enqueuer       Enqueuer
	llm            LLMClient
	drafts         *llmdraft.Repository
	prompttpls     *prompttpl.Repository
	appProfiles    *profiles.Repository
	tenants        *tenant.Repository
	campaigns      *campaign.Repository
	clients        *client.Repository
	engagements    *engagement.Repository
	domains        *domain.Repository
	candidates     *candidate.Repository
	resolver       dnsdiag.Resolver
	diagTimeout    time.Duration
	tlsInspect     func(ctx context.Context, host string, port int, timeout time.Duration) (dnsdiag.TLSInfo, error)
	tlsThreshold   time.Duration
	qrSize         int
	qrECLevel      string
	contacts       *contact.Repository
	groups         *group.Repository
	suppressions   *suppression.Repository
	recipients     *recipient.Repository
	events         *events.Repository
	vaults         *capturevault.Repository
	templates      *tmpl.Repository
	profiles       *sendingprofile.Repository
	approvals      *approval.Repository
	keys           *apikey.Service
	engines        *engine.Manager
	engineRepo     *enginerepo.Repository
	engineReg      *adapter.Registry
	engineHealth   *enginehealth.Repository
	reports        *report.Repository
	osint          OSINTClient
	osintResults   *osintresult.Repository
	users          *user.Repository
	aitm           *aitmproxy.Manager
	aitmFront      *aitmproxy.Front
	dnsSvc         *dns.Service
	dnsCreds       *dns.Credentials
	frontIP        string
	cloneDir       string
	cloneHTTP      *http.Client
	quotas         quotas.Guard
}

// NewServer constructs an API server from its dependencies.
func NewServer(d Deps) *Server {
	resolver := d.Resolver
	if resolver == nil {
		resolver = dnsdiag.DefaultResolver
	}
	diagTimeout := d.DiagTimeout
	if diagTimeout <= 0 {
		diagTimeout = 10 * time.Second
	}
	tlsInspect := d.TLSInspector
	if tlsInspect == nil {
		tlsInspect = dnsdiag.TLS
	}
	tlsThreshold := d.TLSExpiringThreshold
	if tlsThreshold <= 0 {
		tlsThreshold = 30 * 24 * time.Hour
	}
	qrSize := d.QRSize
	if qrSize <= 0 {
		qrSize = qr.DefaultSize
	}
	qrECLevel := d.QRECLevel
	if qrECLevel == "" {
		qrECLevel = "M"
	}
	cloneDir := d.AITMProxyCloneDir
	if cloneDir == "" {
		cloneDir = filepath.Join(os.TempDir(), "phishforge-aitm-clones")
	}
	cloneTimeout := d.AITMProxyCloneTimeout
	if cloneTimeout <= 0 {
		cloneTimeout = 15 * time.Second
	}
	// The clone fetcher never follows redirects (SSRF-safe: it only ever requests
	// the profile-declared login_page_url; a redirect to another host is refused
	// and surfaces as a fetch failure).
	cloneHTTP := &http.Client{
		Timeout: cloneTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	// Engine adapter registry. The builtin local-subprocess adapter is the
	// only driver this milestone; it is kind-agnostic, so it is installed as
	// the fallback (resolves any engine kind). When no supervisor is wired
	// (ENGINE_BINARY_PATH unset) the registry is empty and fails closed — but
	// the start/stop handlers short-circuit to 503 before resolving anyway.
	reg := adapter.NewRegistry()
	if d.Engines != nil {
		b := adapter.NewBuiltin(d.Engines)
		reg.Register(b)
		reg.SetFallback(b)
	}
	// Victim-facing link origin (M14b): trimmed in config; a trailing slash is
	// trimmed again here for direct construction in tests.
	s := &Server{
		pool:           d.Pool,
		baseURL:        d.BaseURL,
		publicLinkHost: strings.TrimRight(d.PublicLinkHost, "/"),
		cipher:         d.Cipher,
		enqueuer:       d.Enqueuer,
		llm:            d.LLM,
		drafts:         llmdraft.NewRepository(),
		prompttpls:     prompttpl.NewRepository(),
		appProfiles:    profiles.NewRepository(),
		tenants:        tenant.NewRepository(),
		campaigns:      campaign.NewRepository(),
		clients:        client.NewRepository(),
		engagements:    engagement.NewRepository(),
		domains:        domain.NewRepository(),
		candidates:     candidate.NewRepository(),
		resolver:       resolver,
		diagTimeout:    diagTimeout,
		tlsInspect:     tlsInspect,
		tlsThreshold:   tlsThreshold,
		qrSize:         qrSize,
		qrECLevel:      qrECLevel,
		contacts:       contact.NewRepository(),
		groups:         group.NewRepository(),
		suppressions:   suppression.NewRepository(),
		recipients:     recipient.NewRepository(),
		events:         events.NewRepository(d.Pool),
		vaults:         capturevault.NewRepository(),
		templates:      tmpl.NewRepository(),
		profiles:       sendingprofile.NewRepository(),
		approvals:      approval.NewRepository(),
		keys:           apikey.NewService(d.Pool),
		engines:        d.Engines,
		engineRepo:     enginerepo.NewRepository(),
		engineReg:      reg,
		engineHealth:   enginehealth.NewRepository(),
		reports:        report.NewRepository(),
		osint:          d.OSINT,
		osintResults:   osintresult.NewRepository(),
		users:          user.NewRepository(),
		aitm:           aitmproxy.NewManager(d.AITMProxyPortMin, d.AITMProxyPortMax, nil),
		cloneDir:       cloneDir,
		cloneHTTP:      cloneHTTP,
		dnsSvc:         d.DNSService,
		dnsCreds:       d.DNSCreds,
		frontIP:        d.AITMFrontIP,
		quotas:         quotas.Guard{Enforce: d.QuotasEnforce},
	}
	// Shared public HTTPS front (M12 Phase F). Without a certificate source the
	// manager stays exposer-less and exposure requests fail closed
	// (aitmproxy.ErrFrontDisabled -> 400).
	if d.AITMFront != nil {
		front := aitmproxy.NewFront(d.AITMFrontAddr, d.AITMFront, nil)
		s.aitm.SetExposer(front)
		s.aitmFront = front
	}
	return s
}

// AITMProxies exposes the AiTM proxy manager so the process can stop every live
// proxy on graceful shutdown.
func (s *Server) AITMProxies() *aitmproxy.Manager { return s.aitm }

// AITMFront exposes the shared public HTTPS front so shutdown can close it
// after every proxy has stopped. Nil when no front is configured.
func (s *Server) AITMFront() *aitmproxy.Front { return s.aitmFront }

// Router builds the root http.Handler with base middleware and routes.
func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(30 * time.Second))

	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/health", s.health)

		// Authenticated area.
		r.Group(func(r chi.Router) {
			r.Use(auth.Authenticate(s.identifier()))

			// Platform-level tenant administration (admin only), plus the M8
			// per-tenant report rollup (operator, own tenant only). Kept in one
			// route group so /tenants/{id}/summary is not shadowed by the mount;
			// roles are applied per-route, not to the whole group.
			r.Route("/tenants", func(r chi.Router) {
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/", s.createTenant)
				r.With(auth.RequireRole(auth.RoleAdmin)).Get("/", s.listTenants)
				r.With(auth.RequireRole(auth.RoleAdmin)).Get("/{id}", s.getTenant)
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}/summary", s.tenantSummary)
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}/summary.pdf", s.tenantSummaryPDF)
				// M12: per-tenant capture/retention policy (ADR-0003). Read is
				// operator (own tenant unless platform admin); PATCH is admin and
				// audited in-transaction (tenant.policy.update).
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}/policy", s.getTenantPolicy)
				r.With(auth.RequireRole(auth.RoleAdmin)).Patch("/{id}/policy", s.patchTenantPolicy)
				// M13d: per-tenant resource quotas. Read is operator (own tenant
				// unless platform admin); PUT is admin, any tenant, audited
				// in-transaction (tenant.quota.update). GET always exposes usage;
				// enforcement at create time is gated by PF_QUOTAS_ENFORCE.
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}/quotas", s.getTenantQuotas)
				r.With(auth.RequireRole(auth.RoleAdmin)).Put("/{id}/quotas/{resource}", s.putTenantQuota)
				// M13c: tenant-brought DNS provider credentials. Read is operator
				// (own tenant unless platform admin); write/delete are admin and
				// audited in-transaction. Ciphertext never leaves the API.
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}/dns-credentials", s.listDNSCredentials)
				r.With(auth.RequireRole(auth.RoleAdmin)).Put("/{id}/dns-credentials", s.upsertDNSCredential)
				r.With(auth.RequireRole(auth.RoleAdmin)).Delete("/{id}/dns-credentials/{cid}", s.deleteDNSCredential)
			})

			// Campaigns, scoped to the principal's tenant (operator or above).
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/campaigns", func(r chi.Router) {
				r.Post("/", s.createCampaign)
				r.Get("/", s.listCampaigns)
				r.Get("/{id}", s.getCampaign)
				r.Patch("/{id}", s.patchCampaign)
				r.Post("/{id}/launch", s.launchCampaign)
				r.Get("/{id}/links", s.campaignLinks)
				// M9b quishing: per-recipient QR codes of the tracking URLs.
				r.Get("/{id}/qrcodes", s.campaignQRCodes)
				r.Get("/{id}/targets", s.campaignTargets)
				r.Post("/{id}/send", s.sendCampaign)
				r.Post("/{id}/engine", s.bindEngine)
				r.Get("/{id}/engine", s.getEngineForCampaign)
				// M5 Phase 1: in-process AiTM reverse-proxy lifecycle (operator).
				// start compiles the campaign's bound profile + InstantiateFlow
				// gate (409/501) and binds to the campaign's engagement; stop
				// tears down; status is read-only (+ profile_stale, M14c);
				// reload (M14c) re-builds the instance through the same gates
				// and swaps it under the running listener — same port/front
				// route, no exposure change (that stays stop + start).
				r.Post("/{id}/proxy/start", s.startCampaignProxy)
				r.Post("/{id}/proxy/reload", s.reloadCampaignProxy)
				r.Post("/{id}/proxy/stop", s.stopCampaignProxy)
				r.Get("/{id}/proxy/status", s.proxyStatus)
				// M8 reporting: read-only KPI aggregates (operator).
				r.Get("/{id}/report", s.campaignReport)
				r.Get("/{id}/report.csv", s.campaignReportCSV)
				r.Get("/{id}/report.pdf", s.campaignReportPDF)
				// M12 Phase C: full-capture session metadata (operator) + the
				// audited Netscape cookie-jar export — values leave the vault
				// only through the audited export path (ADR-0003).
				r.Get("/{id}/sessions", s.campaignSessions)
				r.Get("/{id}/sessions/export", s.campaignSessionsExport)
			})

			// M8a clients: first-class customer records. CRUD is operator
			// (admin inherits). A client cannot be deleted while any engagement
			// references it (409). Tenant-scoped: a cross-tenant id is 404.
			r.Route("/clients", func(r chi.Router) {
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/", s.listClients)
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/", s.createClient)
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}", s.getClient)
				r.With(auth.RequireRole(auth.RoleOperator)).Patch("/{id}", s.patchClient)
				r.With(auth.RequireRole(auth.RoleOperator)).Delete("/{id}", s.deleteClient)
			})

			// M8a engagements: the authorization container for campaigns. List/
			// create/get/patch + request-authorization are operator; authorize and
			// terminate require admin (self-authorization is impossible — the
			// operator cannot reach the authorize route). Roles are per-route so
			// the two admin actions coexist with the operator CRUD under one mount.
			r.Route("/engagements", func(r chi.Router) {
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/", s.listEngagements)
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/", s.createEngagement)
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}", s.getEngagement)
				r.With(auth.RequireRole(auth.RoleOperator)).Patch("/{id}", s.patchEngagement)
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/{id}/request-authorization", s.requestEngagementAuthorization)
				// M8b hardening: domains assigned to this engagement (operator,
				// read-only; excludes revoked assignments).
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}/domains", s.listEngagementDomains)
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/{id}/authorize", s.authorizeEngagement)
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/{id}/terminate", s.terminateEngagement)

				// M8d domain intelligence & procurement: engagement-scoped
				// candidate discovery (operator). collect enqueues a background
				// job and is gated exactly like campaign launch (403/409) — a
				// candidate can only be derived from an authorized engagement's
				// scope. The list/get are read-only; select/reject record the
				// operator's manual pick (purchase + import stay external/manual).
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/{id}/candidates/collect", s.collectCandidates)
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}/candidates", s.listCandidates)
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}/candidates/{cid}", s.getCandidate)
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/{id}/candidates/{cid}/select", s.selectCandidate)
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/{id}/candidates/{cid}/reject", s.rejectCandidate)
				// M8d import promotion: a convenience wrapper that imports the
				// purchased domain and closes the loop (candidate -> imported) in
				// one call; delegates to the same path as POST /domains.
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/{id}/candidates/{cid}/import", s.importCandidateDomain)
			})

			// M8d registrar catalog: the registrars we can obtain comparable
			// price quotes from (operator, read-only, global).
			r.With(auth.RequireRole(auth.RoleOperator)).Get("/registrars", s.listRegistrars)

			// M8b/M8c domain inventory: manual import, TXT ownership
			// verification, assignment to engagements, and DNS/TLS diagnostics.
			// CRUD + verification + assign + diagnostics are operator; the
			// admin-gated actions (assignment authorize/revoke, activate,
			// suspend, retire) are per-route so they coexist under one mount.
			// Ownership (verification) and authorization (assignment authorize)
			// are enforced independently.
			r.Route("/domains", func(r chi.Router) {
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/", s.createDomain)
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/", s.listDomains)
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}", s.getDomain)
				r.With(auth.RequireRole(auth.RoleOperator)).Patch("/{id}", s.patchDomain)
				r.With(auth.RequireRole(auth.RoleOperator)).Delete("/{id}", s.deleteDomain)
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}/diagnostics", s.domainDiagnostics)
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/{id}/verification", s.createDomainVerification)
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/{id}/verification/{vid}/check", s.checkDomainVerification)
				// M13c DNS automation: place the verification TXT through the
				// tenant's provider and immediately check; point a verified
				// hostname at the public proxy front. Both fail closed.
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/{id}/dns/verification", s.autoDomainVerification)
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/{id}/dns/proxy-record", s.createProxyRecord)
				r.With(auth.RequireRole(auth.RoleOperator)).Post("/{id}/assign", s.assignDomain)
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/{id}/assignments", s.listDomainAssignments)
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/{id}/assignments/{aid}/authorize", s.authorizeDomainAssignment)
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/{id}/assignments/{aid}/revoke", s.revokeDomainAssignment)
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/{id}/activate", s.activateDomain)
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/{id}/suspend", s.suspendDomain)
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/{id}/retire", s.retireDomain)
			})

			// Dashboard activity feed: recent audit entries + events (operator).
			r.With(auth.RequireRole(auth.RoleOperator)).Get("/activity", s.activity)

			// M7 OSINT orchestration: passive public-info aggregation via the
			// OSINT microservice (operator). No scanning from the API side.
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/osint", func(r chi.Router) {
				r.Get("/status", s.osintStatus)
				r.Post("/collect", s.osintCollect)
				r.Get("/results", s.osintResultsList)
			})

			// M6 LLM: generate drafts, promote approved drafts to templates
			// (operator). Draft approval uses the existing /approvals flow with
			// subject_type 'llm_draft'; there is no new decision path here.
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/llm", func(r chi.Router) {
				r.Post("/generate", s.llmGenerate)
				r.Get("/drafts", s.listDrafts)
				r.Get("/drafts/{id}", s.getDraft)
				r.Post("/drafts/{id}/promote", s.promoteDraft)
				r.Post("/drafts/{id}/discard", s.discardDraft)
			})

			// M6 prompt-template library (operator). Templates feed
			// /llm/generate via an optional template_id; /{id}/render is a
			// no-LLM dry run.
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/prompt-templates", func(r chi.Router) {
				r.Post("/", s.createPromptTemplate)
				r.Get("/", s.listPromptTemplates)
				r.Get("/{id}", s.getPromptTemplate)
				r.Patch("/{id}", s.updatePromptTemplate)
				r.Delete("/{id}", s.deletePromptTemplate)
				r.Post("/{id}/render", s.renderPromptTemplate)
			})

			// Operator self-service API key management (tenant-scoped).
			// M10b application profiles (operator): the runtime contract for the
			// M5 AiTM proxy. CRUD + versioned YAML import. Validation uses the
			// exact VALIDATION.md rule IDs; reserved auth/MFA methods are storable
			// but refused at launch (409/501), not at import.
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/profiles", func(r chi.Router) {
				r.Post("/", s.createProfile)
				r.Get("/", s.listProfiles)
				r.Post("/import", s.importProfile)
				r.Get("/{id}", s.getProfile)
				r.Put("/{id}", s.updateProfile)
				r.Delete("/{id}", s.deleteProfile)
			})

			r.With(auth.RequireRole(auth.RoleOperator)).Route("/api-keys", func(r chi.Router) {
				r.Get("/", s.listAPIKeys)
				r.Post("/", s.createAPIKey)
				r.Post("/{id}/revoke", s.revokeAPIKey)
			})

			// Operator user management (tenant-scoped). List is operator;
			// create + deactivate require admin.
			r.Route("/users", func(r chi.Router) {
				r.With(auth.RequireRole(auth.RoleOperator)).Get("/", s.listUsers)
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/", s.createUser)
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/{id}/deactivate", s.deactivateUser)
			})

			// Platform-admin cross-tenant oversight (admin = platform-level in
			// this internal, self-hosted deployment; read-only KPI rollups).
			r.With(auth.RequireRole(auth.RoleAdmin)).Route("/platform", func(r chi.Router) {
				r.Get("/tenants", s.platformTenants)
				r.Get("/tenants/{id}/summary", s.platformTenantSummary)
				r.Get("/tenants/{id}/summary.pdf", s.platformTenantSummaryPDF)
			})

			// M3 delivery: templates, sending profiles, approvals (operator).
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/templates", func(r chi.Router) {
				r.Post("/", s.createTemplate)
				r.Get("/", s.listTemplates)
				r.Get("/{id}", s.getTemplate)
				r.Patch("/{id}", s.updateTemplate)
				r.Delete("/{id}", s.deleteTemplate)
			})
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/sending-profiles", func(r chi.Router) {
				r.Post("/", s.createSendingProfile)
				r.Get("/", s.listSendingProfiles)
				r.Get("/{id}", s.getSendingProfile)
				r.Delete("/{id}", s.deleteSendingProfile)
			})
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/approvals", func(r chi.Router) {
				r.Post("/", s.requestApproval)
				r.Get("/", s.listApprovals)
				// Decisions require admin.
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/{id}/approve", s.approveApproval)
				r.With(auth.RequireRole(auth.RoleAdmin)).Post("/{id}/reject", s.rejectApproval)
			})

			// M2 target management (operator or above, tenant-scoped).
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/contacts", func(r chi.Router) {
				r.Post("/", s.createContact)
				r.Get("/", s.listContacts)
				r.Post("/import", s.importContacts)
				r.Get("/{id}", s.getContact)
				r.Patch("/{id}", s.updateContact)
				r.Delete("/{id}", s.deleteContact)
			})
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/contact-groups", func(r chi.Router) {
				r.Post("/", s.createGroup)
				r.Get("/", s.listGroups)
				r.Get("/{id}", s.getGroup)
				r.Delete("/{id}", s.deleteGroup)
			})
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/suppressions", func(r chi.Router) {
				r.Post("/", s.addSuppression)
				r.Get("/", s.listSuppressions)
				r.Delete("/", s.deleteSuppression)
			})

			// M5 part 1: managed engine lifecycle (operator).
			r.With(auth.RequireRole(auth.RoleOperator)).Route("/engines", func(r chi.Router) {
				r.Post("/", s.createEngine)
				r.Get("/", s.listEngines)
				r.Get("/{id}", s.getEngine)
				r.Post("/{id}/start", s.startEngine)
				r.Post("/{id}/stop", s.stopEngine)
				r.Get("/{id}/health", s.engineHealthStatus)
				r.Get("/{id}/logs", s.engineLogs)
				r.Delete("/{id}", s.deleteEngine)
			})
		})

		// Public engine ingest (per-run bearer token, capture-only). Separate
		// group from tracking: engines post in batches, so a larger budget.
		r.Group(func(r chi.Router) {
			r.Use(newRateLimiter(600, time.Minute).middleware)
			// Relative to the /api/v1 mount: resolves to the documented
			// /api/v1/engines/{id}/events the engine reporter posts to
			// (handlers_engines.go ORCHESTRATOR_CALLBACK_URL). The earlier
			// absolute pattern here doubled the prefix (/api/v1/api/v1/...),
			// leaving the endpoint unreachable at its own callback URL.
			r.Post("/engines/{id}/events", s.engineEvents)
		})

	})

	// Public tracking (token-authenticated via path; no auth middleware),
	// behind a per-IP rate limit. Separate group mounted at root.
	r.Group(func(r chi.Router) {
		r.Use(newRateLimiter(60, time.Minute).middleware)
		r.Get("/t/{token}", s.trackClick)
		r.Get("/px/{token}", s.trackOpen)
	})

	return r
}

// identifier resolves a principal from the X-API-Key header.
func (s *Server) identifier() auth.Identifier {
	return func(r *http.Request) (auth.Principal, error) {
		token := r.Header.Get("X-API-Key")
		if token == "" {
			return auth.Principal{}, errors.New("missing X-API-Key header")
		}
		id, err := s.keys.Verify(r.Context(), token)
		if err != nil {
			return auth.Principal{}, err
		}
		return auth.Principal{
			UserID:   id.UserID,
			TenantID: id.TenantID,
			Email:    id.Email,
			Role:     auth.Role(id.Role),
			KeyID:    id.KeyID,
		}, nil
	}
}

// health reports liveness and database connectivity.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	status, dbStatus, code := "ok", "ok", http.StatusOK
	if err := s.pool.Ping(ctx); err != nil {
		status, dbStatus, code = "degraded", "down", http.StatusServiceUnavailable
	}

	// LLM is an optional sub-check: an unreachable host does not fail health,
	// so the API keeps serving even when the model host is down.
	llmStatus := "disabled"
	if s.llm != nil {
		if err := s.llm.Ping(ctx); err != nil {
			llmStatus = "down"
		} else {
			llmStatus = "ok"
		}
	}

	httpx.JSON(w, code, map[string]any{
		"status": status,
		"db":     dbStatus,
		"llm":    llmStatus,
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}
