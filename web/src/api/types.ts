// Types mirror the Go JSON shapes served by the PhishForge API.

export type Role = "admin" | "operator" | "viewer";

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export interface Group {
  id: string;
  tenant_id: string;
  name: string;
  created_at: string;
}

export interface Contact {
  id: string;
  tenant_id: string;
  group_id?: string;
  email: string;
  first_name?: string;
  last_name?: string;
  phone?: string;
  phone_e164?: string;
  attributes?: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface ImportResult {
  created: number;
  duplicates: number;
  suppressed: number;
}

export type CampaignStatus =
  | "draft"
  | "scheduled"
  | "running"
  | "paused"
  | "completed"
  | "archived";

export type CampaignChannel = "email" | "qr";

export interface Campaign {
  id: string;
  tenant_id: string;
  name: string;
  status: CampaignStatus;
  channel: CampaignChannel;
  landing_url?: string;
  template_id?: string;
  sending_profile_id?: string;
  engine_id?: string;
  engagement_id?: string;
  engagement_status?: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export type EngagementStatus =
  | "draft"
  | "pending_authorization"
  | "authorized"
  | "active"
  | "expired"
  | "terminated";

export interface Engagement {
  id: string;
  tenant_id: string;
  name: string;
  client_name: string;
  client_id?: string;
  status: EngagementStatus;
  effective_status: EngagementStatus;
  roe_reference?: string;
  authorized_scope: string[];
  authorized_at?: string;
  authorized_by?: string;
  starts_at?: string;
  expires_at?: string;
  notes?: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface EngagementInput {
  name: string;
  client_name: string;
  client_id?: string | null;
  roe_reference?: string | null;
  authorized_scope?: string[];
  starts_at?: string | null;
  expires_at?: string | null;
  notes?: string | null;
}

// M8a: first-class, tenant-scoped customer records. Engagements reference a
// client by name plus the optional client_id link (validated server-side to
// resolve inside the caller's tenant). contact_email/notes are omitted by the
// server when null.
export interface Client {
  id: string;
  tenant_id: string;
  name: string;
  contact_email?: string | null;
  notes?: string | null;
  created_at: string;
  updated_at: string;
}

// Create body for a client — only name is required (1..200 chars, unique per
// tenant; duplicate name is 409).
export interface ClientInput {
  name: string;
  contact_email?: string | null;
  notes?: string | null;
}

// Partial update. contact_email set to "" (or whitespace) clears it to null.
export interface ClientPatch {
  name?: string;
  contact_email?: string | null;
  notes?: string | null;
}

export type DomainStatus =
  | "candidate"
  | "pending_purchase"
  | "pending_verification"
  | "verified"
  | "authorized"
  | "active"
  | "suspended"
  | "expired"
  | "retired";

export interface Domain {
  id: string;
  tenant_id: string;
  name: string;
  registrar?: string | null;
  status: DomainStatus;
  registered_at?: string | null;
  expires_at?: string | null;
  dns_provider?: string | null;
  nameservers?: string[];
  tls_status?: string | null;
  notes?: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface DomainInput {
  name: string;
  registrar?: string | null;
  status?: "candidate" | "pending_purchase" | "pending_verification";
  registered_at?: string | null;
  expires_at?: string | null;
  dns_provider?: string | null;
  nameservers?: string[];
  notes?: string | null;
}

// M8d domain-candidate pipeline: discover lookalike candidates for an
// engagement's authorized_scope, rank them deterministically (the score is a
// pure function of availability, inventory conflict and cheapest 3-year
// price — never from an LLM; 'llm'-source names are advisory only), let the
// operator pick/reject, buy externally, then import via the candidate
// convenience route which links the new inventory domain back to the
// candidate. No domain is ever purchased or registered by the platform.
export type CandidateStatus =
  | "suggested"
  | "scored"
  | "selected"
  | "rejected"
  | "imported";

export type CandidateSource = "lookalike" | "llm";

export interface CandidateScore {
  value: number;
  availability_base: number;
  cost_bonus: number;
  available?: boolean | null;
  conflict: boolean;
  min_cost_3y_cents?: number | null;
  cheapest_registrar: string;
  currency: string;
  reasons: string[];
}

// Normalized registrar price quote. Prices are integer cents; null means
// unpriced.
export interface DomainPriceQuote {
  id: string;
  candidate_id: string;
  registrar: string;
  currency: string;
  first_year_cents?: number | null;
  renewal_cents?: number | null;
  transfer_cents?: number | null;
  available?: boolean | null;
  quoted_at: string;
  created_at: string;
}

// score is stored as JSONB server-side and served as the CandidateScore
// object; quotes are populated by the list/get handlers and omitted when
// empty.
export interface DomainCandidate {
  id: string;
  tenant_id: string;
  engagement_id: string;
  source: CandidateSource;
  name: string;
  fuzzer?: string | null;
  available?: boolean | null;
  score: CandidateScore;
  rank?: number | null;
  status: CandidateStatus;
  notes?: string | null;
  created_by?: string | null;
  created_at: string;
  updated_at: string;
  quotes?: DomainPriceQuote[];
}

// 202 body of POST /engagements/{id}/candidates/collect — discovery runs
// asynchronously in the worker; poll the candidates list for results.
export interface CollectCandidatesResponse {
  status: string;
  engagement_id: string;
  message: string;
}

// A domain summary joined with its non-revoked assignment to an engagement
// (GET /engagements/{id}/domains).
export interface EngagementDomain {
  domain_id: string;
  name: string;
  status: DomainStatus;
  tls_status?: string | null;
  expires_at?: string | null;
  assignment_id: string;
  assignment_status: "pending" | "authorized";
  authorized_at?: string | null;
}

export interface DomainPatch {
  registrar?: string | null;
  status?: DomainStatus;
  registered_at?: string | null;
  expires_at?: string | null;
  dns_provider?: string | null;
  nameservers?: string[];
  tls_status?: string | null;
  notes?: string | null;
}

export type DomainAssignmentStatus = "pending" | "authorized" | "revoked";

export interface DomainAssignment {
  id: string;
  tenant_id: string;
  domain_id: string;
  engagement_id: string;
  status: DomainAssignmentStatus;
  authorized_by?: string | null;
  authorized_at?: string | null;
  notes?: string | null;
  created_at: string;
  updated_at: string;
}

export interface DomainVerificationChallenge {
  id: string;
  hostname: string;
  token: string;
  txt_record: string;
}

export interface DomainVerificationCheck {
  verified: boolean;
  txt_records?: string[];
  lookup_error?: string;
}

export interface DomainDiagnostics {
  domain: string;
  status: string;
  dns: {
    nameservers?: string[];
    spf?: string;
    dmarc?: string;
    dkim?: string | null;
    dkim_note?: string;
  };
  tls?: {
    subject_cn?: string;
    sans?: string[];
    issuer?: string;
    not_before?: string;
    not_after?: string;
    days_until_expiry?: number;
    covers_domain?: boolean;
  } | null;
  ownership: {
    verified: boolean;
  };
  warnings?: string[];
  errors?: string[];
}

export interface Template {
  id: string;
  tenant_id: string;
  kind: string;
  name: string;
  subject?: string;
  body: string;
  created_at: string;
  updated_at: string;
}

export type TLSMode = "none" | "starttls" | "smtps";

export type DeliveryChannel = "smtp" | "graph" | "gmail" | "sms";

export interface SendingProfile {
  id: string;
  tenant_id: string;
  name: string;
  channel: DeliveryChannel;
  smtp_host: string;
  smtp_port: number;
  smtp_user?: string;
  api_tenant_id?: string;
  api_client_id?: string;
  sms_provider?: string;
  sms_sender_id?: string;
  from_address: string;
  from_name?: string;
  tls_mode: TLSMode;
  created_at: string;
  updated_at: string;
}

export type ApprovalStatus = "draft" | "approved" | "rejected" | "sent";

export interface Approval {
  id: string;
  tenant_id: string;
  subject_type: string;
  subject_id: string;
  status: ApprovalStatus;
  requested_by?: string;
  decided_by?: string;
  decided_at?: string;
  notes?: string;
  created_at: string;
  updated_at: string;
}

export interface CampaignLink {
  recipient_id: string;
  contact_id: string;
  token: string;
  click_url: string;
  pixel_url: string;
}

export interface QRCodeEntry {
  recipient_id: string;
  contact_id: string;
  token: string;
  click_url: string;
  qr_png_base64: string;
  data_uri: string;
}

export interface QRCodesResponse {
  campaign_id: string;
  channel: CampaignChannel;
  size: number;
  ec_level: string;
  items: QRCodeEntry[];
}

export type TargetState =
  | "pending"
  | "sent"
  | "delivered"
  | "opened"
  | "scanned"
  | "clicked"
  | "creds"
  | "session_hijacked"
  | "post_exploitation"
  | "bounced"
  | "failed";

export interface CampaignTarget {
  contact_id: string;
  email: string;
  first_name?: string;
  token: string;
  state: TargetState;
  last_event_at?: string;
}

export interface AuditRecord {
  id: string;
  actor_email?: string;
  action: string;
  target_type?: string;
  target_id?: string;
  metadata?: Record<string, unknown>;
  created_at: string;
}

export interface EventRecord {
  id: string;
  tenant_id: string;
  campaign_id: string;
  contact_id?: string;
  type: string;
  occurred_at: string;
  created_at: string;
}

export interface Activity {
  audit: AuditRecord[];
  events: EventRecord[];
}

export interface ReportTotals {
  recipients: number;
  pending: number;
  sent: number;
  delivered: number;
  opened: number;
  scanned: number;
  clicked: number;
  creds: number;
  session_hijacked: number;
  post_exploitation: number;
  bounced: number;
  failed: number;
}

export interface ReportRates {
  delivered: number;
  opened: number;
  clicked: number;
  creds: number;
  session_hijacked: number;
}

export interface TimelineBucket {
  bucket: string;
  counts: Record<string, number>;
}

export interface CampaignReport {
  campaign_id: string;
  name: string;
  status: string;
  bucket: "hour" | "day";
  totals: ReportTotals;
  rates: ReportRates;
  timeline: TimelineBucket[];
}

export interface CampaignSummary {
  campaign_id: string;
  name: string;
  status: string;
  totals: ReportTotals;
  rates: ReportRates;
}

export interface TenantSummary {
  tenant_id: string;
  totals: ReportTotals;
  rates: ReportRates;
  campaigns: CampaignSummary[];
}

export interface PlatformTenant {
  tenant_id: string;
  name: string;
  slug: string;
  campaigns: number;
  totals: ReportTotals;
  rates: ReportRates;
}

export interface OSINTLookalike {
  domain: string;
  fuzzer: string;
}

export interface OSINTAvailability {
  domain: string;
  available: boolean | null;
  status_code?: number;
}

export interface OSINTCollection {
  domain: string;
  subdomain_source: string;
  subdomains: string[];
  lookalikes: OSINTLookalike[];
  availability: OSINTAvailability[];
}

export interface OSINTResult {
  id: string;
  tenant_id: string;
  domain: string;
  created_by?: string;
  created_at: string;
  result: OSINTCollection;
}

export interface OSINTStatus {
  service: "ok" | "down";
}

export interface User {
  id: string;
  email: string;
  role: "admin" | "operator" | "viewer";
  active: boolean;
  created_at: string;
}

export interface APIKey {
  id: string;
  name: string;
  created_at: string;
  last_used_at?: string;
  revoked_at?: string;
}

export interface CreatedAPIKey {
  id: string;
  name: string;
  created_at: string;
  token: string;
}

// M10b application profile ("phishlet"): the validated YAML contract one AiTM
// proxy serves a target login surface from. spec is the canonical JSON form of
// the last validated YAML document (the checksum basis) — the original YAML is
// not retained, the console renders it back from spec for editing.
export interface AppProfile {
  id: string;
  tenant_id: string;
  name: string;
  version: number;
  spec: Record<string, unknown>;
  checksum: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

// One VALIDATION.md rule failure carried on a profile import/update rejection
// (400 problem body with a violations array).
export interface ProfileViolation {
  id: string;
  severity: string;
  message: string;
  path?: string;
}

// M5/M12/M14c AiTM proxy running state. running=false omits the rest;
// profile_id/version/checksum are stamped from the M10b profile row the
// snapshot was compiled from. profile_stale is status-endpoint-only and
// reports bound-profile drift (checksum/version) since compile.
export interface ProxyStatus {
  running: boolean;
  addr?: string;
  port?: number;
  started_at?: string;
  upstream?: string;
  clone_snapshot_hash?: string;
  clone_generated_at?: string;
  upstream_fetch_ok?: boolean;
  exposed_host?: string;
  front_addr?: string;
  profile_id?: string;
  profile_version?: number;
  profile_checksum?: string;
  profile_stale?: boolean;
}

// M12 (ADR-0003): metadata-only captured session. Cookie VALUES never appear
// here — plaintext leaves the vault exclusively through the audited
// /sessions/export?format=netscape download.
export interface SessionSummary {
  id: string;
  recipient_id: string;
  contact_id?: string;
  host?: string;
  cookie_names: string[];
  captured_at: string;
}

export interface SessionList {
  campaign_id: string;
  sessions: SessionSummary[];
}

// M6 LLM drafting pipeline. A draft is model output stored for human review —
// it is never executed or auto-sent. Promotion into a real Template requires
// an approved 'llm_draft' entry in the Approvals queue (two human gates before
// anything reaches a recipient).

export type LLMDraftKind = "email" | "sms" | "landing";

export type LLMDraftStatus = "draft" | "approved" | "rejected" | "discarded";

export interface LLMDraft {
  id: string;
  tenant_id: string;
  created_by?: string;
  kind: LLMDraftKind;
  name: string;
  subject?: string;
  body: string;
  model: string;
  prompt_summary: string;
  status: LLMDraftStatus;
  created_at: string;
  updated_at: string;
}

// Structured brief for /llm/generate. Fields are data the server interpolates
// into its own prompt — they are never passed to the model as instructions.
// topic is required unless template_id is set.
export interface LLMGenerateInput {
  kind?: LLMDraftKind;
  topic?: string;
  tone?: string;
  notes?: string;
  audience?: string;
  name?: string;
  template_id?: string;
  variables?: Record<string, string>;
}

// A reusable prompt-template brief. user_template is a Go text/template that
// may only reference the declared variables ({{.FirstName}} style — enforced
// server-side at save time with a 400); system_prompt is a literal instruction
// and is never variable-substituted.
export interface PromptVariable {
  name: string;
  example?: string;
  description?: string;
}

export interface PromptTemplate {
  id: string;
  tenant_id: string;
  name: string;
  kind: LLMDraftKind;
  system_prompt: string;
  user_template: string;
  variables: PromptVariable[];
  is_default: boolean;
  created_at: string;
  updated_at: string;
}

// Full-replacement body for prompt-template create/update (PATCH); the server
// re-validates on every save.
export interface PromptTemplateInput {
  name: string;
  kind?: LLMDraftKind;
  system_prompt?: string;
  user_template: string;
  variables?: PromptVariable[];
  is_default?: boolean;
}

// Response of the /prompt-templates/{id}/render dry-run — the prompt the LLM
// would receive, without contacting it.
export interface PromptRender {
  kind: string;
  system_prompt: string;
  rendered_user: string;
  prompt: string;
  context: Record<string, string>;
}

// M12 (ADR-0003) tenant capture/retention policy. capture_only strips captured
// values at ingest (names only); full_capture additionally AES-256-GCM-encrypts
// every capture into the vault. The retention fields drive the worker purge
// job; auto_purge=false skips purging entirely. All fields required in GET.
export type TenantCaptureMode = "capture_only" | "full_capture";

export interface TenantPolicy {
  tenant_id: string;
  capture: TenantCaptureMode;
  store_passwords: boolean;
  credential_retention_days: number;
  session_retention_days: number;
  event_retention_days: number;
  artifact_retention_days: number;
  auto_purge: boolean;
  created_at: string;
  updated_at: string;
}

// Partial PATCH body for /tenants/{id}/policy — omitted fields are unchanged.
// The server rejects store_passwords=true while capture=capture_only (400) and
// clamps retention to 0..3650; the UI coerces store_passwords=false when
// switching to capture_only instead of relying on the 400.
export interface TenantPolicyUpdate {
  capture?: TenantCaptureMode;
  store_passwords?: boolean;
  credential_retention_days?: number;
  session_retention_days?: number;
  event_retention_days?: number;
  artifact_retention_days?: number;
  auto_purge?: boolean;
}

// M13d — the 13 fixed quota resources, in the server's stable enum order.
export type QuotaResource =
  | "campaigns"
  | "contacts"
  | "recipients"
  | "templates"
  | "sending_profiles"
  | "domains"
  | "engines"
  | "api_keys"
  | "users"
  | "engagements"
  | "clients"
  | "app_profiles"
  | "dns_credentials";

export interface TenantQuotaStatus {
  resource: QuotaResource;
  used: number;
  // null = uncapped (no quota row; the resource is never auto-provisioned).
  limit: number | null;
}

// GET /tenants/{id}/quotas — usage is always exposed; enforcement at create
// time only happens when the server runs with PF_QUOTAS_ENFORCE.
export interface TenantQuotasResponse {
  enforcing: boolean;
  items: TenantQuotaStatus[];
}

// M8d registrar catalog (GET /registrars, read-only): the registrars the
// platform can obtain comparable candidate price quotes from.
export type RegistrarApiKind = "porkbun" | "namecheap" | "cloudflare" | "manual";

export interface RegistrarProvider {
  id: string;
  name: string;
  api_kind: RegistrarApiKind;
  enabled: boolean;
  base_url?: string | null;
  notes?: string | null;
  created_at: string;
}

// M13c — a stored DNS provider credential. Metadata only: the token is
// AES-256-GCM encrypted per tenant and never echoed back by the API.
export interface DnsCredential {
  id: string;
  tenant_id: string;
  provider: "cloudflare";
  label?: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

// PUT /tenants/{id}/dns-credentials — one active credential per (tenant,
// provider); re-saving replaces the secret. 1..4096 chars, never returned.
export interface DnsCredentialUpsert {
  provider: "cloudflare";
  token: string;
  label?: string | null;
}

export type DnsSource = "tenant" | "platform";

// POST /domains/{id}/dns/verification — mints a verification, places the
// _phishforge.<domain> TXT record through the tenant (or platform fallback)
// DNS credential, then runs the check immediately. verified=false in a 200
// means the TXT has not propagated yet — re-running the plain check is safe.
export interface DnsAutoVerificationResult {
  verification_id: string;
  hostname: string;
  txt_record: string;
  verified: boolean;
  promoted: boolean;
  dns_provider: string;
  dns_source: DnsSource;
  txt_records: string[];
  lookup_error?: string;
}

// POST /domains/{id}/dns/proxy-record — places the A record pointing hostname
// at the AiTM proxy front IP (AITMPROXY_FRONT_IP). An existing A record
// pointing elsewhere is never repointed automatically (409).
export interface DnsProxyRecordResult {
  hostname: string;
  ip: string;
  provider: string;
  source: DnsSource;
}

export interface ListResponse<T> {
  items: T[];
  limit?: number;
  offset?: number;
}
