import { useEffect, useState } from "react";
import { api } from "../api/client";
import { useSession } from "../auth";
import { useAsync } from "../hooks";
import type {
  DnsCredential,
  QuotaResource,
  TenantCaptureMode,
  TenantQuotaStatus,
} from "../api/types";
import {
  Badge,
  Empty,
  ErrorBanner,
  Field,
  PageHeader,
  Spinner,
  Table,
  timeago,
} from "../components/ui";

// Operators cannot list tenants and the API has no whoami endpoint, so their
// own tenant id is derived from the first tenant-scoped record the console can
// show them (the same id the API stamps on every row they own).
async function resolveOwnTenantId(): Promise<string | null> {
  const probes: Array<() => Promise<Array<{ tenant_id: string }>>> = [
    () => api.domains.list(),
    () => api.clients.list(),
    () => api.templates.list(),
    () => api.engagements.list(),
    () => api.llm.drafts(),
  ];
  for (const probe of probes) {
    try {
      const rows = await probe();
      if (rows.length > 0 && rows[0].tenant_id) return rows[0].tenant_id;
    } catch {
      /* try the next source */
    }
  }
  return null;
}

export default function TenantOps() {
  const { isAdmin } = useSession();

  // Admins pick any tenant from the platform list; operators get their own
  // tenant resolved implicitly.
  const tenantsState = useAsync(
    isAdmin ? () => api.tenants.list() : () => Promise.resolve(null),
    [isAdmin]
  );
  const ownState = useAsync(
    isAdmin ? () => Promise.resolve(null) : resolveOwnTenantId,
    [isAdmin]
  );

  const [selected, setSelected] = useState("");
  const tenants = tenantsState.data;

  useEffect(() => {
    if (tenants && tenants.length > 0 && !selected) setSelected(tenants[0].id);
  }, [tenants, selected]);

  const tenantId = isAdmin ? selected : (ownState.data ?? "");
  const tenantName =
    tenants?.find((t) => t.id === tenantId)?.name ??
    (tenantId ? tenantId.slice(0, 8) + "…" : "");

  return (
    <div>
      <PageHeader
        title="Tenant Ops"
        subtitle="Capture policy, quotas and DNS provider credentials — the M12/M13 admin-ops surfaces."
      />

      {isAdmin ? (
        <div className="card mb-6 max-w-md">
          <Field
            label="Tenant"
            hint="Policy PATCH, quota PUT and credential PUT/DELETE apply to the selected tenant and are audited."
          >
            <select
              className="input"
              value={selected}
              onChange={(e) => setSelected(e.target.value)}
            >
              {(tenants ?? []).map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.slug})
                </option>
              ))}
            </select>
          </Field>
        </div>
      ) : ownState.loading ? (
        <Spinner label="Resolving your tenant…" />
      ) : !tenantId ? (
        <Empty>
          Could not determine your tenant id — it appears on any tenant-scoped
          record (domain, client, template…). Create one record first, then
          reload this page.
        </Empty>
      ) : (
        <p className="mb-4 text-xs text-slate-500">
          Showing your own tenant (<code className="font-mono">{tenantName}</code>
          ). Mutations here are admin-only.
        </p>
      )}

      <ErrorBanner error={tenantsState.error} />
      <ErrorBanner error={ownState.error} />

      {tenantId && (
        <div className="space-y-6">
          <PolicyPanel tenantId={tenantId} isAdmin={isAdmin} />
          <QuotasPanel tenantId={tenantId} isAdmin={isAdmin} />
          <DnsCredentialsPanel tenantId={tenantId} isAdmin={isAdmin} />
          <RegistrarsPanel />
        </div>
      )}
    </div>
  );
}

function Section({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section className="card space-y-3">
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      {children}
    </section>
  );
}

const RETENTION_FIELDS = [
  ["credential_retention_days", "Credential retention (days)"],
  ["session_retention_days", "Session retention (days)"],
  ["event_retention_days", "Event retention (days)"],
  ["artifact_retention_days", "Artifact retention (days)"],
] as const;

type RetentionKey = (typeof RETENTION_FIELDS)[number][0];

// M12 capture/retention policy (ADR-0003). capture_only strips captured values
// at ingest — store_passwords must stay false; full_capture vaults every
// capture encrypted (requires ARTIFACT_ENC_KEY server-side). PATCH is admin
// and audited as tenant.policy.update.
function PolicyPanel({
  tenantId,
  isAdmin,
}: {
  tenantId: string;
  isAdmin: boolean;
}) {
  const { data: policy, loading, error, reload } = useAsync(
    () => api.tenantOps.policy(tenantId),
    [tenantId]
  );

  const [capture, setCapture] = useState<TenantCaptureMode>("capture_only");
  const [storePasswords, setStorePasswords] = useState(false);
  const [retention, setRetention] = useState<Record<RetentionKey, string>>({
    credential_retention_days: "",
    session_retention_days: "",
    event_retention_days: "",
    artifact_retention_days: "",
  });
  const [autoPurge, setAutoPurge] = useState(true);
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<unknown>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (!policy) return;
    setCapture(policy.capture);
    setStorePasswords(policy.store_passwords);
    setAutoPurge(policy.auto_purge);
    setRetention({
      credential_retention_days: String(policy.credential_retention_days),
      session_retention_days: String(policy.session_retention_days),
      event_retention_days: String(policy.event_retention_days),
      artifact_retention_days: String(policy.artifact_retention_days),
    });
  }, [policy]);

  // Server rule: capture_only coerces store_passwords=false; explicit
  // store_passwords=true together with capture_only is a 400.
  const effectiveStorePasswords = capture === "full_capture" && storePasswords;
  const retentionValid = Object.values(retention).every((v) => {
    if (v === "") return false;
    const n = Number(v);
    return Number.isInteger(n) && n >= 0 && n <= 3650;
  });

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!policy) return;
    setFormErr(null);
    setSaved(false);
    setBusy(true);
    try {
      await api.tenantOps.patchPolicy(tenantId, {
        capture,
        store_passwords: effectiveStorePasswords,
        credential_retention_days: Number(retention.credential_retention_days),
        session_retention_days: Number(retention.session_retention_days),
        event_retention_days: Number(retention.event_retention_days),
        artifact_retention_days: Number(retention.artifact_retention_days),
        auto_purge: autoPurge,
      });
      setSaved(true);
      reload();
    } catch (err) {
      setFormErr(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section title="Capture & retention policy (M12)">
      <ErrorBanner error={error} />
      <ErrorBanner error={formErr} />
      {loading || !policy ? (
        <Spinner />
      ) : isAdmin ? (
        <form onSubmit={save} className="grid gap-4 sm:grid-cols-2">
          <Field
            label="Capture mode"
            hint="capture_only strips captured values at ingest (names only)."
          >
            <select
              className="input"
              value={capture}
              onChange={(e) => {
                const v = e.target.value as TenantCaptureMode;
                setCapture(v);
                if (v === "capture_only") setStorePasswords(false);
              }}
            >
              <option value="capture_only">capture_only</option>
              <option value="full_capture">full_capture</option>
            </select>
          </Field>
          <label className="mt-6 flex items-center gap-2 text-sm text-slate-300">
            <input
              type="checkbox"
              className="size-4"
              checked={effectiveStorePasswords}
              disabled={capture === "capture_only"}
              onChange={(e) => setStorePasswords(e.target.checked)}
            />
            Store passwords (legacy flag; vault encryption applies)
          </label>

          {RETENTION_FIELDS.map(([key, label]) => (
            <Field key={key} label={label} hint="0–3650 days.">
              <input
                className="input"
                type="number"
                min={0}
                max={3650}
                value={retention[key]}
                onChange={(e) =>
                  setRetention((r) => ({ ...r, [key]: e.target.value }))
                }
              />
            </Field>
          ))}

          <label className="mt-6 flex items-center gap-2 text-sm text-slate-300">
            <input
              type="checkbox"
              className="size-4"
              checked={autoPurge}
              onChange={(e) => setAutoPurge(e.target.checked)}
            />
            Auto-purge (worker job honours the retention windows)
          </label>

          <div className="sm:col-span-2 flex items-center gap-3">
            <button
              className="btn-primary"
              disabled={busy || !retentionValid}
            >
              {busy ? "Saving…" : "Save policy"}
            </button>
            {saved && (
              <span className="text-xs text-emerald-300">
                Saved — audited as tenant.policy.update.
              </span>
            )}
          </div>
        </form>
      ) : (
        <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
          <PolicyRow label="Capture" value={policy.capture} mono />
          <PolicyRow
            label="Store passwords"
            value={policy.store_passwords ? "yes" : "no"}
          />
          <PolicyRow
            label="Credential retention"
            value={`${policy.credential_retention_days} days`}
          />
          <PolicyRow
            label="Session retention"
            value={`${policy.session_retention_days} days`}
          />
          <PolicyRow
            label="Event retention"
            value={`${policy.event_retention_days} days`}
          />
          <PolicyRow
            label="Artifact retention"
            value={`${policy.artifact_retention_days} days`}
          />
          <PolicyRow
            label="Auto-purge"
            value={policy.auto_purge ? "on" : "off"}
          />
        </dl>
      )}
      <p className="text-xs text-slate-500">
        full_capture additionally stores every capture AES-256-GCM encrypted in
        the capture vault (needs ARTIFACT_ENC_KEY; without it ingest records
        names only with a vault_error batch status). capture=capture_only
        coerces store_passwords off.
      </p>
    </Section>
  );
}

function PolicyRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex gap-2">
      <dt className="w-44 shrink-0 text-slate-500">{label}</dt>
      <dd className={`flex-1 text-slate-200 ${mono ? "font-mono text-xs" : ""}`}>
        {value}
      </dd>
    </div>
  );
}

// M13d quotas. GET always exposes usage; hard enforcement at create time only
// happens when the server runs with PF_QUOTAS_ENFORCE. PUT is admin, per
// resource, {limit: integer >= 0 | null} (null = uncapped).
function QuotasPanel({
  tenantId,
  isAdmin,
}: {
  tenantId: string;
  isAdmin: boolean;
}) {
  const { data, loading, error, reload } = useAsync(
    () => api.tenantOps.quotas(tenantId),
    [tenantId]
  );
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [busyResource, setBusyResource] = useState<string | null>(null);
  const [actErr, setActErr] = useState<unknown>(null);

  async function put(resource: QuotaResource, limit: number | null) {
    setActErr(null);
    setBusyResource(resource);
    try {
      await api.tenantOps.putQuota(tenantId, resource, limit);
      setDrafts((d) => {
        const next = { ...d };
        delete next[resource];
        return next;
      });
      reload();
    } catch (err) {
      setActErr(err);
    } finally {
      setBusyResource(null);
    }
  }

  return (
    <Section title="Resource quotas (M13d)">
      <ErrorBanner error={error} />
      <ErrorBanner error={actErr} />
      {loading || !data ? (
        <Spinner />
      ) : (
        <>
          <div className="flex items-center gap-2 text-sm text-slate-400">
            <span>Enforcement:</span>
            <Badge value={data.enforcing ? "active" : "draft"} />
            <span>
              {data.enforcing
                ? "guarded creates reject with 403 once the cap is hit."
                : "report-only — usage is tracked, caps are not enforced (PF_QUOTAS_ENFORCE off)."}
            </span>
          </div>
          <Table
            head={
              <tr>
                <th className="th">Resource</th>
                <th className="th">Used</th>
                <th className="th">Limit</th>
                {isAdmin && <th className="th">Set cap</th>}
              </tr>
            }
          >
            {data.items.map((q) => (
              <QuotaRow
                key={q.resource}
                quota={q}
                isAdmin={isAdmin}
                draft={drafts[q.resource] ?? ""}
                busy={busyResource === q.resource}
                onDraft={(v) =>
                  setDrafts((d) => ({ ...d, [q.resource]: v }))
                }
                onPut={put}
              />
            ))}
          </Table>
        </>
      )}
    </Section>
  );
}

function QuotaRow({
  quota,
  isAdmin,
  draft,
  busy,
  onDraft,
  onPut,
}: {
  quota: TenantQuotaStatus;
  isAdmin: boolean;
  draft: string;
  busy: boolean;
  onDraft: (v: string) => void;
  onPut: (resource: QuotaResource, limit: number | null) => void;
}) {
  const parsed = draft === "" ? NaN : Number(draft);
  const valid = Number.isInteger(parsed) && parsed >= 0;
  const over = quota.limit != null && quota.used > quota.limit;

  return (
    <tr>
      <td className="td font-mono text-xs text-slate-300">{quota.resource}</td>
      <td className={`td ${over ? "text-rose-300" : "text-slate-200"}`}>
        {quota.used}
        {over && " (over cap)"}
      </td>
      <td className="td text-slate-400">
        {quota.limit == null ? "uncapped" : quota.limit}
      </td>
      {isAdmin && (
        <td className="td">
          <div className="flex items-center justify-end gap-2">
            <input
              className="input h-8 w-24 text-xs"
              type="number"
              min={0}
              placeholder={quota.limit == null ? "∞" : String(quota.limit)}
              value={draft}
              onChange={(e) => onDraft(e.target.value)}
            />
            <button
              className="btn-primary px-2 py-1 text-xs"
              disabled={busy || !valid}
              title={valid ? `Set cap to ${parsed}` : "Enter a non-negative integer"}
              onClick={() => onPut(quota.resource, parsed)}
            >
              {busy ? "Saving…" : "Set"}
            </button>
            <button
              className="btn-ghost px-2 py-1 text-xs"
              disabled={busy || quota.limit == null}
              title={
                quota.limit == null
                  ? "Already uncapped"
                  : "Remove the cap (limit = null)"
              }
              onClick={() => onPut(quota.resource, null)}
            >
              Uncap
            </button>
          </div>
        </td>
      )}
    </tr>
  );
}

// M13c tenant DNS credentials (currently Cloudflare only). The token is
// AES-256-GCM encrypted per tenant and never echoed back — the form is
// write-only; re-saving replaces the secret. PUT/DELETE are admin and audited.
function DnsCredentialsPanel({
  tenantId,
  isAdmin,
}: {
  tenantId: string;
  isAdmin: boolean;
}) {
  const { data, loading, error, reload } = useAsync(
    () => api.tenantOps.dnsCredentials(tenantId),
    [tenantId]
  );

  const [token, setToken] = useState("");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [formErr, setFormErr] = useState<unknown>(null);

  async function upsert(e: React.FormEvent) {
    e.preventDefault();
    setFormErr(null);
    setBusy(true);
    try {
      await api.tenantOps.upsertDnsCredential(tenantId, {
        provider: "cloudflare",
        token: token.trim(),
        label: label.trim() || null,
      });
      setToken("");
      setLabel("");
      reload();
    } catch (err) {
      setFormErr(err);
    } finally {
      setBusy(false);
    }
  }

  async function remove(c: DnsCredential) {
    if (
      !window.confirm(
        `Delete the stored ${c.provider} credential${c.label ? ` (“${c.label}”)` : ""}? DNS automation for this provider stops working until a new token is stored.`
      )
    )
      return;
    setFormErr(null);
    setBusyId(c.id);
    try {
      await api.tenantOps.removeDnsCredential(tenantId, c.id);
      reload();
    } catch (err) {
      setFormErr(err);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Section title="DNS provider credentials (M13c)">
      <ErrorBanner error={error} />
      <ErrorBanner error={formErr} />
      {loading ? (
        <Spinner />
      ) : !data || data.length === 0 ? (
        <Empty>
          No DNS credentials stored. Domain DNS automation (TXT placement,
          proxy-front A records) falls back to the platform credential, if any.
        </Empty>
      ) : (
        <Table
          head={
            <tr>
              <th className="th">Provider</th>
              <th className="th">Label</th>
              <th className="th">Created</th>
              <th className="th">Updated</th>
              {isAdmin && <th className="th"></th>}
            </tr>
          }
        >
          {data.map((c) => (
            <tr key={c.id}>
              <td className="td font-mono text-xs text-slate-300">
                {c.provider}
              </td>
              <td className="td text-slate-200">{c.label || "—"}</td>
              <td className="td text-slate-400">{timeago(c.created_at)}</td>
              <td className="td text-slate-400">{timeago(c.updated_at)}</td>
              {isAdmin && (
                <td className="td text-right">
                  <button
                    className="btn-danger px-2 py-1 text-xs"
                    disabled={busyId === c.id}
                    onClick={() => remove(c)}
                  >
                    {busyId === c.id ? "Deleting…" : "Delete"}
                  </button>
                </td>
              )}
            </tr>
          ))}
        </Table>
      )}

      {isAdmin ? (
        <form
          onSubmit={upsert}
          className="grid gap-3 border-t border-ink-700 pt-4 sm:grid-cols-[160px_1fr_1fr_auto] sm:items-end"
        >
          <Field label="Provider">
            <select className="input" value="cloudflare" disabled>
              <option value="cloudflare">cloudflare</option>
            </select>
          </Field>
          <Field label="API token" hint="Stored encrypted; never displayed again.">
            <input
              className="input font-mono"
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="••••••••••••"
              autoComplete="off"
            />
          </Field>
          <Field label="Label (optional)">
            <input
              className="input"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="ops account"
            />
          </Field>
          <button
            className="btn-primary h-[34px]"
            disabled={busy || !token.trim()}
          >
            {busy ? "Saving…" : "Save credential"}
          </button>
        </form>
      ) : (
        <p className="text-xs text-slate-500">
          Credential management is admin-only.
        </p>
      )}
      <p className="text-xs text-slate-500">
        One active credential per provider — re-saving replaces the stored
        secret. Tokens are never echoed back or audited; upsert/delete are
        audited as dns.credential.upsert / dns.credential.delete.
      </p>
    </Section>
  );
}

// M8d registrar catalog — global and read-only; the registrars the candidate
// pipeline can obtain comparable price quotes from.
function RegistrarsPanel() {
  const { data, loading, error } = useAsync(() => api.registrars.list(), []);

  return (
    <Section title="Registrar catalog (M8d)">
      <ErrorBanner error={error} />
      {loading ? (
        <Spinner />
      ) : !data || data.length === 0 ? (
        <Empty>No registrars configured.</Empty>
      ) : (
        <Table
          head={
            <tr>
              <th className="th">Name</th>
              <th className="th">API kind</th>
              <th className="th">Enabled</th>
              <th className="th">Base URL</th>
              <th className="th">Notes</th>
            </tr>
          }
        >
          {data.map((r) => (
            <tr key={r.id}>
              <td className="td font-medium text-slate-200">{r.name}</td>
              <td className="td font-mono text-xs text-slate-400">
                {r.api_kind}
              </td>
              <td className="td">
                <Badge value={r.enabled ? "active" : "retired"} />
              </td>
              <td className="td max-w-xs truncate font-mono text-xs text-slate-400">
                {r.base_url || "—"}
              </td>
              <td className="td max-w-sm truncate text-slate-400">
                {r.notes || "—"}
              </td>
            </tr>
          ))}
        </Table>
      )}
    </Section>
  );
}
