// Thin fetch wrapper around the PhishForge API. Every request carries the
// operator's X-API-Key (stored in localStorage). Errors are RFC 7807
// problem+json; we surface title + detail as an ApiError.

import type {
  Activity,
  APIKey,
  AppProfile,
  Approval,
  Campaign,
  CampaignLink,
  QRCodesResponse,
  CampaignReport,
  CampaignTarget,
  CollectCandidatesResponse,
  CreatedAPIKey,
  Client,
  ClientInput,
  ClientPatch,
  Contact,
  DnsAutoVerificationResult,
  DnsCredential,
  DnsCredentialUpsert,
  DnsProxyRecordResult,
  QuotaResource,
  RegistrarProvider,
  TenantPolicy,
  TenantPolicyUpdate,
  TenantQuotasResponse,
  Domain,
  DomainAssignment,
  DomainCandidate,
  DomainDiagnostics,
  DomainInput,
  DomainPatch,
  DomainVerificationChallenge,
  DomainVerificationCheck,
  Engagement,
  EngagementDomain,
  EngagementInput,
  Group,
  ImportResult,
  ListResponse,
  LLMDraft,
  LLMGenerateInput,
  OSINTResult,
  OSINTStatus,
  PlatformTenant,
  ProfileViolation,
  PromptRender,
  PromptTemplate,
  PromptTemplateInput,
  ProxyStatus,
  SendingProfile,
  SessionList,
  Template,
  Tenant,
  TenantSummary,
  User,
} from "./types";

const KEY_STORAGE = "phishforge.apiKey";
const ROLE_STORAGE = "phishforge.role";

export function getKey(): string {
  try {
    return localStorage.getItem(KEY_STORAGE) ?? "";
  } catch {
    return "";
  }
}

export function setKey(key: string): void {
  try {
    localStorage.setItem(KEY_STORAGE, key);
  } catch {
    /* ignore (private mode) */
  }
}

export function clearSession(): void {
  try {
    localStorage.removeItem(KEY_STORAGE);
    localStorage.removeItem(ROLE_STORAGE);
  } catch {
    /* ignore */
  }
}

export function getStoredRole(): string {
  try {
    return localStorage.getItem(ROLE_STORAGE) ?? "";
  } catch {
    return "";
  }
}

export function setStoredRole(role: string): void {
  try {
    localStorage.setItem(ROLE_STORAGE, role);
  } catch {
    /* ignore */
  }
}

export class ApiError extends Error {
  status: number;
  title: string;
  detail: string;
  // Profile-import rejections (M10b) carry the exact VALIDATION.md rule
  // failures on the problem body; every other error leaves this undefined.
  violations?: ProfileViolation[];
  constructor(status: number, title: string, detail: string, violations?: ProfileViolation[]) {
    super(detail || title || `HTTP ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.title = title;
    this.detail = detail;
    this.violations = violations;
  }
}

const BASE = "/api/v1";

interface SendOptions {
  method: string;
  path: string;
  body?: string;
  contentType?: string;
}

// Shared fetch + error handling for request (JSON bodies) and requestRaw
// (raw string bodies such as text/yaml profile imports).
async function send<T>(opts: SendOptions): Promise<T> {
  const headers: Record<string, string> = { "X-API-Key": getKey() };
  if (opts.contentType) headers["Content-Type"] = opts.contentType;

  const res = await fetch(BASE + opts.path, {
    method: opts.method,
    headers,
    body: opts.body,
  });

  if (res.status === 204) return undefined as T;

  const text = await res.text();
  let data: unknown = undefined;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }

  if (!res.ok) {
    const p = (data ?? {}) as {
      title?: string;
      detail?: string;
      violations?: ProfileViolation[];
    };
    throw new ApiError(
      res.status,
      p.title ?? res.statusText,
      p.detail ?? (typeof data === "string" ? data : ""),
      p.violations
    );
  }
  return data as T;
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown
): Promise<T> {
  return send<T>({
    method,
    path,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    contentType: body !== undefined ? "application/json" : undefined,
  });
}

// requestRaw posts a raw string body with an explicit content type and parses
// responses identically to request(). Used for text/yaml profile imports.
async function requestRaw<T>(
  method: string,
  path: string,
  contentType: string,
  raw: string
): Promise<T> {
  return send<T>({ method, path, body: raw, contentType });
}

function items<T>(r: ListResponse<T>): T[] {
  return r.items ?? [];
}

// downloadFile fetches an export (with the API key) and triggers a browser
// download. It reads the filename from Content-Disposition when present, else
// uses the fallback. It never renders the payload — exports carry only states,
// counts and timestamps (the API guarantees no secret material).
async function downloadFile(path: string, fallback: string): Promise<void> {
  const res = await fetch(BASE + path, { headers: { "X-API-Key": getKey() } });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new ApiError(res.status, res.statusText, text);
  }
  const blob = await res.blob();
  const cd = res.headers.get("Content-Disposition") ?? "";
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
  const name = m ? decodeURIComponent(m[1]) : fallback;

  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// Probe the principal's role without a dedicated whoami endpoint: admin can
// list tenants; operator can list campaigns; otherwise viewer. A 401 means the
// key itself is invalid.
export async function detectRole(): Promise<"admin" | "operator" | "viewer"> {
  try {
    await request("GET", "/tenants?limit=1");
    return "admin";
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) throw e;
  }
  try {
    await request("GET", "/campaigns?limit=1");
    return "operator";
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) throw e;
  }
  return "viewer";
}

export const api = {
  health: () => request<{ status: string; db: string }>("GET", "/health"),

  tenants: {
    list: () => request<ListResponse<Tenant>>("GET", "/tenants").then(items),
    create: (b: { name: string; slug: string }) =>
      request<Tenant>("POST", "/tenants", b),
    summary: (id: string) =>
      request<TenantSummary>("GET", `/tenants/${id}/summary`),
    summaryPdf: (id: string) =>
      downloadFile(`/tenants/${id}/summary.pdf`, `tenant-${id}.pdf`),
  },

  groups: {
    list: () =>
      request<ListResponse<Group>>("GET", "/contact-groups").then(items),
    create: (b: { name: string }) =>
      request<Group>("POST", "/contact-groups", b),
    remove: (id: string) => request<void>("DELETE", `/contact-groups/${id}`),
  },

  contacts: {
    list: (groupId?: string) =>
      request<ListResponse<Contact>>(
        "GET",
        "/contacts" + (groupId ? `?group_id=${groupId}` : "")
      ).then(items),
    create: (b: Partial<Contact>) => request<Contact>("POST", "/contacts", b),
    remove: (id: string) => request<void>("DELETE", `/contacts/${id}`),
    import: (contacts: Partial<Contact>[], groupId?: string) =>
      request<ImportResult>("POST", "/contacts/import", {
        contacts,
        group_id: groupId || undefined,
      }),
  },

  campaigns: {
    list: () =>
      request<ListResponse<Campaign>>("GET", "/campaigns").then(items),
    get: (id: string) => request<Campaign>("GET", `/campaigns/${id}`),
    create: (b: { name: string; channel?: string; engagement_id?: string }) =>
      request<Campaign>("POST", "/campaigns", b),
    patch: (id: string, b: { status?: string; engagement_id?: string }) =>
      request<Campaign>("PATCH", `/campaigns/${id}`, b),
    launch: (
      id: string,
      b: {
        group_id?: string;
        contact_ids?: string[];
        template_id?: string;
        sending_profile_id?: string;
        app_profile_id?: string;
        landing_url?: string;
      }
    ) => request<{ status: string; recipients: number }>(
      "POST",
      `/campaigns/${id}/launch`,
      b
    ),
    links: (id: string) =>
      request<ListResponse<CampaignLink>>(
        "GET",
        `/campaigns/${id}/links`
      ).then(items),
    qrcodes: (id: string) =>
      request<QRCodesResponse>("GET", `/campaigns/${id}/qrcodes`),
    targets: (id: string) =>
      request<ListResponse<CampaignTarget>>(
        "GET",
        `/campaigns/${id}/targets`
      ).then(items),
    send: (id: string) =>
      request<{ status: string }>("POST", `/campaigns/${id}/send`),
    report: (id: string, bucket: "hour" | "day" = "day") =>
      request<CampaignReport>("GET", `/campaigns/${id}/report?bucket=${bucket}`),
    reportCsv: (id: string) =>
      downloadFile(`/campaigns/${id}/report.csv`, `campaign-${id}.csv`),
    reportPdf: (id: string, bucket: "hour" | "day" = "day") =>
      downloadFile(`/campaigns/${id}/report.pdf?bucket=${bucket}`, `campaign-${id}.pdf`),

    // M5/M12/M14c AiTM proxy lifecycle. start optionally carries expose_host
    // (shared public HTTPS front, tenant-verified domain); reload swaps the
    // live instance for one compiled from the campaign's CURRENT bound
    // profile — explicit operator action, same port/exposure preserved.
    proxy: {
      start: (id: string, exposeHost?: string) =>
        request<ProxyStatus>(
          "POST",
          `/campaigns/${id}/proxy/start`,
          exposeHost ? { expose_host: exposeHost } : undefined
        ),
      stop: (id: string) =>
        request<ProxyStatus>("POST", `/campaigns/${id}/proxy/stop`),
      status: (id: string) =>
        request<ProxyStatus>("GET", `/campaigns/${id}/proxy/status`),
      reload: (id: string) =>
        request<ProxyStatus>("POST", `/campaigns/${id}/proxy/reload`),
    },

    // M12 (ADR-0003) captured-session surface: metadata-only list; plaintext
    // cookie values leave the vault exclusively through the audited export.
    sessions: {
      list: (id: string) =>
        request<SessionList>("GET", `/campaigns/${id}/sessions`),
      exportNetscape: (id: string) =>
        downloadFile(
          `/campaigns/${id}/sessions/export?format=netscape`,
          `sessions-${id}.txt`
        ),
    },
  },

  templates: {
    list: () =>
      request<ListResponse<Template>>("GET", "/templates").then(items),
    get: (id: string) => request<Template>("GET", `/templates/${id}`),
    create: (b: Partial<Template>) => request<Template>("POST", "/templates", b),
    update: (id: string, b: Partial<Template>) =>
      request<Template>("PATCH", `/templates/${id}`, b),
    remove: (id: string) => request<void>("DELETE", `/templates/${id}`),
  },

  // M6 LLM drafting pipeline (local Ollama). generate posts the structured
  // brief — the server builds the prompt itself; output is stored as a draft
  // for human review, never executed or auto-sent. promote requires the
  // llm_draft subject to be approved via /approvals (403 otherwise).
  llm: {
    generate: (b: LLMGenerateInput) =>
      request<LLMDraft>("POST", "/llm/generate", b),
    drafts: () =>
      request<ListResponse<LLMDraft>>("GET", "/llm/drafts").then(items),
    draft: (id: string) => request<LLMDraft>("GET", `/llm/drafts/${id}`),
    promote: (id: string) =>
      request<Template>("POST", `/llm/drafts/${id}/promote`),
    discard: (id: string) =>
      request<LLMDraft>("POST", `/llm/drafts/${id}/discard`),
  },

  // M6 prompt-template library: reusable briefs with declared variables.
  // user_template is validated server-side (only declared {{.Var}} refs);
  // render is the no-LLM dry-run tester.
  promptTemplates: {
    list: () =>
      request<ListResponse<PromptTemplate>>("GET", "/prompt-templates").then(
        items
      ),
    get: (id: string) =>
      request<PromptTemplate>("GET", `/prompt-templates/${id}`),
    create: (b: PromptTemplateInput) =>
      request<PromptTemplate>("POST", "/prompt-templates", b),
    update: (id: string, b: PromptTemplateInput) =>
      request<PromptTemplate>("PATCH", `/prompt-templates/${id}`, b),
    remove: (id: string) =>
      request<void>("DELETE", `/prompt-templates/${id}`),
    render: (id: string, variables?: Record<string, string>) =>
      request<PromptRender>("POST", `/prompt-templates/${id}/render`, {
        variables,
      }),
  },

  profiles: {
    list: () =>
      request<ListResponse<SendingProfile>>(
        "GET",
        "/sending-profiles"
      ).then(items),
    create: (b: Record<string, unknown>) =>
      request<SendingProfile>("POST", "/sending-profiles", b),
    remove: (id: string) => request<void>("DELETE", `/sending-profiles/${id}`),
  },

  // M10b application profiles ("phishlets") — NOT the sending profiles above
  // (those keep the /sending-profiles paths). Create goes through the raw
  // text/yaml import; update takes the JSON {spec_yaml} envelope. Rejected
  // documents surface their VALIDATION.md rule IDs via ApiError.violations.
  appProfiles: {
    list: () =>
      request<ListResponse<AppProfile>>("GET", "/profiles").then(items),
    get: (id: string) => request<AppProfile>("GET", `/profiles/${id}`),
    importYAML: (yaml: string) =>
      requestRaw<AppProfile>("POST", "/profiles/import", "text/yaml", yaml),
    update: (id: string, specYAML: string) =>
      request<AppProfile>("PUT", `/profiles/${id}`, { spec_yaml: specYAML }),
    remove: (id: string) => request<void>("DELETE", `/profiles/${id}`),
  },

  // M8a first-class client records. Delete is refused with 409 while any
  // engagement references the client.
  clients: {
    list: () =>
      request<ListResponse<Client>>("GET", "/clients").then(items),
    get: (id: string) => request<Client>("GET", `/clients/${id}`),
    create: (b: ClientInput) => request<Client>("POST", "/clients", b),
    update: (id: string, b: ClientPatch) =>
      request<Client>("PATCH", `/clients/${id}`, b),
    remove: (id: string) => request<void>("DELETE", `/clients/${id}`),
  },

  engagements: {
    list: () =>
      request<ListResponse<Engagement>>("GET", "/engagements").then(items),
    get: (id: string) => request<Engagement>("GET", `/engagements/${id}`),
    create: (b: EngagementInput) =>
      request<Engagement>("POST", "/engagements", b),
    update: (id: string, b: EngagementInput) =>
      request<Engagement>("PATCH", `/engagements/${id}`, b),
    requestAuthorization: (id: string) =>
      request<Engagement>("POST", `/engagements/${id}/request-authorization`),
    authorize: (id: string) =>
      request<Engagement>("POST", `/engagements/${id}/authorize`),
    terminate: (id: string) =>
      request<Engagement>("POST", `/engagements/${id}/terminate`),
    // M8b: non-revoked domain assignments for the engagement, joined with the
    // domain summary.
    domains: (id: string) =>
      request<ListResponse<EngagementDomain>>(
        "GET",
        `/engagements/${id}/domains`
      ).then(items),
  },

  // M8d candidate pipeline. collect enqueues an async discovery run (202;
  // poll list for results) gated exactly like campaign launch. The operator
  // picks a ranked candidate, buys it externally, then import wraps
  // POST /domains to create the inventory domain and close the loop — the
  // request body is the same DomainInput, the path candidate wins.
  candidates: {
    collect: (id: string) =>
      request<CollectCandidatesResponse>(
        "POST",
        `/engagements/${id}/candidates/collect`
      ),
    list: (id: string) =>
      request<ListResponse<DomainCandidate>>(
        "GET",
        `/engagements/${id}/candidates`
      ).then(items),
    get: (id: string, cid: string) =>
      request<DomainCandidate>("GET", `/engagements/${id}/candidates/${cid}`),
    select: (id: string, cid: string) =>
      request<DomainCandidate>(
        "POST",
        `/engagements/${id}/candidates/${cid}/select`
      ),
    reject: (id: string, cid: string) =>
      request<DomainCandidate>(
        "POST",
        `/engagements/${id}/candidates/${cid}/reject`
      ),
    import: (id: string, cid: string, b: DomainInput) =>
      request<Domain>("POST", `/engagements/${id}/candidates/${cid}/import`, b),
  },

  domains: {
    list: () =>
      request<ListResponse<Domain>>("GET", "/domains").then(items),
    get: (id: string) => request<Domain>("GET", `/domains/${id}`),
    create: (b: DomainInput) => request<Domain>("POST", "/domains", b),
    patch: (id: string, b: DomainPatch) =>
      request<Domain>("PATCH", `/domains/${id}`, b),
    remove: (id: string) => request<void>("DELETE", `/domains/${id}`),
    createVerification: (id: string) =>
      request<DomainVerificationChallenge>(
        "POST",
        `/domains/${id}/verification`
      ),
    checkVerification: (id: string, vid: string) =>
      request<DomainVerificationCheck>(
        "POST",
        `/domains/${id}/verification/${vid}/check`
      ),
    assign: (id: string, engagementId: string, notes?: string) =>
      request<DomainAssignment>("POST", `/domains/${id}/assign`, {
        engagement_id: engagementId,
        notes: notes || undefined,
      }),
    assignments: (id: string) =>
      request<ListResponse<DomainAssignment>>(
        "GET",
        `/domains/${id}/assignments`
      ).then(items),
    authorizeAssignment: (id: string, aid: string) =>
      request<DomainAssignment>(
        "POST",
        `/domains/${id}/assignments/${aid}/authorize`
      ),
    revokeAssignment: (id: string, aid: string) =>
      request<DomainAssignment>(
        "POST",
        `/domains/${id}/assignments/${aid}/revoke`
      ),
    activate: (id: string) =>
      request<Domain>("POST", `/domains/${id}/activate`),
    suspend: (id: string) => request<Domain>("POST", `/domains/${id}/suspend`),
    retire: (id: string) => request<Domain>("POST", `/domains/${id}/retire`),
    diagnostics: (id: string) =>
      request<DomainDiagnostics>("GET", `/domains/${id}/diagnostics`),
    // M13c DNS automation. verifyDNS mints the challenge, places the TXT via
    // the tenant/platform DNS credential and checks immediately (verified=
    // false in a 200 = not propagated yet). proxyRecord places the A record
    // pointing hostname at the proxy front — it never repoints an existing
    // record (409).
    verifyDNS: (id: string) =>
      request<DnsAutoVerificationResult>(
        "POST",
        `/domains/${id}/dns/verification`
      ),
    proxyRecord: (id: string, hostname: string) =>
      request<DnsProxyRecordResult>("POST", `/domains/${id}/dns/proxy-record`, {
        hostname,
      }),
  },

  approvals: {
    list: () =>
      request<ListResponse<Approval>>("GET", "/approvals").then(items),
    request: (b: { subject_type: string; subject_id: string }) =>
      request<Approval>("POST", "/approvals", b),
    approve: (id: string) =>
      request<Approval>("POST", `/approvals/${id}/approve`),
    reject: (id: string) => request<Approval>("POST", `/approvals/${id}/reject`),
  },

  activity: (limit = 50) =>
    request<Activity>("GET", `/activity?limit=${limit}`),

  users: {
    list: () => request<ListResponse<User>>("GET", "/users").then(items),
    create: (b: { email: string; role: string }) =>
      request<User>("POST", "/users", b),
    deactivate: (id: string) =>
      request<User>("POST", `/users/${id}/deactivate`),
  },

  platform: {
    tenants: () =>
      request<ListResponse<PlatformTenant>>("GET", "/platform/tenants").then(items),
    summary: (id: string) =>
      request<TenantSummary>("GET", `/platform/tenants/${id}/summary`),
    summaryPdf: (id: string) =>
      downloadFile(`/platform/tenants/${id}/summary.pdf`, `tenant-${id}.pdf`),
  },

  apiKeys: {
    list: () => request<ListResponse<APIKey>>("GET", "/api-keys").then(items),
    create: (name: string) =>
      request<CreatedAPIKey>("POST", "/api-keys", { name }),
    revoke: (id: string) =>
      request<{ status: string }>("POST", `/api-keys/${id}/revoke`),
  },

  // M12/M13 admin-ops surfaces. Policy read + quota/dns-credential read are
  // operator (own tenant unless platform admin); policy PATCH, quota PUT and
  // credential PUT/DELETE are admin-only and audited server-side.
  tenantOps: {
    policy: (id: string) =>
      request<TenantPolicy>("GET", `/tenants/${id}/policy`),
    patchPolicy: (id: string, b: TenantPolicyUpdate) =>
      request<TenantPolicy>("PATCH", `/tenants/${id}/policy`, b),
    quotas: (id: string) =>
      request<TenantQuotasResponse>("GET", `/tenants/${id}/quotas`),
    putQuota: (id: string, resource: QuotaResource, limit: number | null) =>
      request<{ resource: string; limit: number | null }>(
        "PUT",
        `/tenants/${id}/quotas/${resource}`,
        { limit }
      ),
    // Metadata only — the API never returns the stored token.
    dnsCredentials: (id: string) =>
      request<ListResponse<DnsCredential>>(
        "GET",
        `/tenants/${id}/dns-credentials`
      ).then(items),
    upsertDnsCredential: (id: string, b: DnsCredentialUpsert) =>
      request<DnsCredential>("PUT", `/tenants/${id}/dns-credentials`, b),
    removeDnsCredential: (id: string, cid: string) =>
      request<void>("DELETE", `/tenants/${id}/dns-credentials/${cid}`),
  },

  // M8d registrar catalog — global, read-only.
  registrars: {
    list: () =>
      request<ListResponse<RegistrarProvider>>("GET", "/registrars").then(
        items
      ),
  },

  osint: {
    status: () => request<OSINTStatus>("GET", "/osint/status"),
    collect: (domain: string) =>
      request<OSINTResult>("POST", "/osint/collect", { domain }),
    results: () =>
      request<ListResponse<OSINTResult>>("GET", "/osint/results").then(items),
  },
};
