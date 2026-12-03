import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import type { Approval, Campaign, ProxyStatus } from "../api/types";
import { useSession } from "../auth";
import { useAsync } from "../hooks";
import { FunnelChart, TimelineChart } from "../components/charts";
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

export default function CampaignDetail() {
  const { id = "" } = useParams();
  const camp = useAsync(() => api.campaigns.get(id), [id]);

  if (camp.loading) return <Spinner />;
  if (camp.error) return <ErrorBanner error={camp.error} />;
  if (!camp.data) return <Empty>Campaign not found.</Empty>;

  const c = camp.data;
  return (
    <div>
      <PageHeader
        title={c.name}
        subtitle={`Campaign ${c.id}`}
        actions={
          <div className="flex items-center gap-2">
            {c.engagement_status && (
              <span className="text-xs text-slate-500">
                engagement <Badge value={c.engagement_status} />
              </span>
            )}
            <Badge value={c.channel === "qr" ? "QR / quishing" : "email"} />
            <Badge value={c.status} />
          </div>
        }
      />
      <Link to="/campaigns" className="mb-4 inline-block text-sm text-slate-400 hover:text-slate-200">
        ← All campaigns
      </Link>

      {c.status === "draft" ? (
        <LaunchForm campaign={c} onLaunched={() => camp.reload()} />
      ) : (
        <LaunchedView campaign={c} />
      )}
    </div>
  );
}

function LaunchForm({
  campaign,
  onLaunched,
}: {
  campaign: Campaign;
  onLaunched: () => void;
}) {
  const groups = useAsync(() => api.groups.list());
  const templates = useAsync(() => api.templates.list());
  const profiles = useAsync(() => api.profiles.list());
  const appProfiles = useAsync(() => api.appProfiles.list());
  const engagements = useAsync(() => api.engagements.list());

  const [groupId, setGroupId] = useState("");
  const [templateId, setTemplateId] = useState("");
  const [profileId, setProfileId] = useState("");
  const [appProfileId, setAppProfileId] = useState("");
  const [engagementId, setEngagementId] = useState(campaign.engagement_id ?? "");
  const [landing, setLanding] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  const isQR = campaign.channel === "qr";

  async function launch(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      // Bind the chosen engagement first if it changed (draft-only); launch
      // then enforces that it is authorized and unexpired.
      if (engagementId && engagementId !== campaign.engagement_id) {
        await api.campaigns.patch(campaign.id, { engagement_id: engagementId });
      }
      await api.campaigns.launch(campaign.id, {
        group_id: groupId || undefined,
        // QR campaigns carry no email template / sending profile — the operator
        // distributes the generated QR codes manually. An application profile
        // binding is channel-independent: it is what allows an AiTM proxy to
        // be started on the campaign afterwards.
        template_id: isQR ? undefined : templateId || undefined,
        sending_profile_id: isQR ? undefined : profileId || undefined,
        app_profile_id: appProfileId || undefined,
        landing_url: landing || undefined,
      });
      onLaunched();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={launch} className="card max-w-2xl space-y-4">
      <h2 className="text-sm font-semibold text-slate-200">Launch campaign</h2>
      <p className="text-xs text-slate-500">
        Snapshots the selected group's contacts (suppressed addresses skipped),
        assigns the template + sending profile, and moves the campaign to
        <span className="text-amber-200"> scheduled</span>.
      </p>
      <ErrorBanner error={err} />

      <Field
        label="Engagement"
        hint="Required before launch — must be authorized and unexpired. Create/authorize on the Engagements page."
      >
        <select
          className="input"
          value={engagementId}
          onChange={(e) => setEngagementId(e.target.value)}
          required
        >
          <option value="">Select an engagement…</option>
          {(engagements.data ?? []).map((en) => (
            <option key={en.id} value={en.id}>
              {en.name} — {en.client_name} [{en.effective_status}]
            </option>
          ))}
        </select>
      </Field>

      <Field label="Target group">
        <select className="input" value={groupId} onChange={(e) => setGroupId(e.target.value)} required>
          <option value="">Select a group…</option>
          {(groups.data ?? []).map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </Field>

      {isQR ? (
        <p className="rounded-md border border-ink-600 bg-ink-800/40 px-3 py-2 text-xs text-slate-400">
          This is a <span className="text-indigo-300">QR / quishing</span>{" "}
          campaign — no email template or sending profile is needed. After launch,
          open the QR panel to download each recipient's QR code and distribute it
          manually (print, embed in a payload PDF, etc.).
        </p>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Template">
            <select className="input" value={templateId} onChange={(e) => setTemplateId(e.target.value)} required>
              <option value="">Select…</option>
              {(templates.data ?? []).map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.kind})
                </option>
              ))}
            </select>
          </Field>
          <Field label="Sending profile">
            <select className="input" value={profileId} onChange={(e) => setProfileId(e.target.value)} required>
              <option value="">Select…</option>
              {(profiles.data ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  [{p.channel}] {p.name} —{" "}
                  {p.channel === "sms" ? p.sms_sender_id ?? p.sms_provider : p.from_address}
                </option>
              ))}
            </select>
          </Field>
        </div>
      )}

      <Field
        label="Application profile (AiTM proxy)"
        hint="Optional — binds an M10b profile (phishlet) so an AiTM proxy can be started on the campaign page after launch. Runtime-supported: form/basic auth, none/totp_field MFA."
      >
        <select className="input" value={appProfileId} onChange={(e) => setAppProfileId(e.target.value)}>
          <option value="">None — classic landing redirect</option>
          {(appProfiles.data ?? []).map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} (v{p.version})
            </option>
          ))}
        </select>
      </Field>

      <Field label="Landing URL (optional)" hint="Where /t/{token} redirects on click.">
        <input className="input" value={landing} onChange={(e) => setLanding(e.target.value)} placeholder="https://portal.example.test/login" />
      </Field>

      <button className="btn-primary" disabled={busy || !groupId || !engagementId}>
        {busy ? "Launching…" : "Launch"}
      </button>
    </form>
  );
}

function ReportSection({ campaignId }: { campaignId: string }) {
  const [bucket, setBucket] = useState<"hour" | "day">("day");
  const [poll, setPoll] = useState(false);
  const report = useAsync(() => api.campaigns.report(campaignId, bucket), [campaignId, bucket]);
  const [csvErr, setCsvErr] = useState<unknown>(null);
  const [downloading, setDownloading] = useState(false);
  const [pdfBusy, setPdfBusy] = useState(false);

  // Bounded 30s poll (opt-in). report.reload is stable (useAsync).
  useEffect(() => {
    if (!poll) return;
    const t = setInterval(() => report.reload(), 30000);
    return () => clearInterval(t);
  }, [poll, report.reload]);

  async function exportCsv() {
    setCsvErr(null);
    setDownloading(true);
    try {
      await api.campaigns.reportCsv(campaignId);
    } catch (e) {
      setCsvErr(e);
    } finally {
      setDownloading(false);
    }
  }

  async function exportPdf() {
    setCsvErr(null);
    setPdfBusy(true);
    try {
      await api.campaigns.reportPdf(campaignId, bucket);
    } catch (e) {
      setCsvErr(e);
    } finally {
      setPdfBusy(false);
    }
  }

  return (
    <div className="card space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-slate-200">Report</h2>
        <div className="flex items-center gap-2 text-xs">
          <div className="flex overflow-hidden rounded border border-ink-600">
            {(["hour", "day"] as const).map((b) => (
              <button
                key={b}
                className={`px-2 py-1 ${bucket === b ? "bg-ink-700 text-slate-100" : "text-slate-400 hover:text-slate-200"}`}
                onClick={() => setBucket(b)}
              >
                {b}
              </button>
            ))}
          </div>
          <label className="flex items-center gap-1 text-slate-400">
            <input type="checkbox" checked={poll} onChange={(e) => setPoll(e.target.checked)} />
            auto 30s
          </label>
          <button className="text-slate-400 hover:text-slate-200" onClick={() => report.reload()}>
            Refresh
          </button>
          <button className="btn-ghost px-2 py-1" onClick={exportCsv} disabled={downloading}>
            {downloading ? "…" : "Download CSV"}
          </button>
          <button className="btn-ghost px-2 py-1" onClick={exportPdf} disabled={pdfBusy}>
            {pdfBusy ? "…" : "Download PDF"}
          </button>
        </div>
      </div>

      <ErrorBanner error={report.error} />
      <ErrorBanner error={csvErr} />

      {report.loading && !report.data ? (
        <Spinner />
      ) : report.data ? (
        <div className="space-y-6">
          <div>
            <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-500">
              Funnel ({report.data.totals.recipients} recipients)
            </h3>
            <FunnelChart totals={report.data.totals} />
          </div>
          <div>
            <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-500">
              Event timeline (by {report.data.bucket})
            </h3>
            <TimelineChart timeline={report.data.timeline} />
          </div>
        </div>
      ) : (
        <Empty>No report data.</Empty>
      )}
      <p className="text-xs text-slate-600">
        The CSV export contains per-recipient state and stage timestamps only —
        no captured credentials or session material.
      </p>
    </div>
  );
}

// QRPanel lists each recipient's QR code for a quishing campaign. The PNGs are
// rendered inline from the data_uri returned by GET /campaigns/{id}/qrcodes.
function QRPanel({ campaignId }: { campaignId: string }) {
  const qrcodes = useAsync(() => api.campaigns.qrcodes(campaignId), [campaignId]);

  return (
    <div className="card">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold text-slate-200">
          Per-recipient QR codes
        </h2>
        <button className="text-xs text-slate-400 hover:text-slate-200" onClick={() => qrcodes.reload()}>
          Refresh
        </button>
      </div>
      <p className="mb-4 text-xs text-slate-500">
        Each QR encodes the recipient's tracking URL. Scanning it records a{" "}
        <span className="text-indigo-300">scanned</span> event, then the click.
        Right-click → Save image to export, or embed in your payload.
      </p>
      <ErrorBanner error={qrcodes.error} />
      {qrcodes.loading ? (
        <Spinner />
      ) : !qrcodes.data || qrcodes.data.items.length === 0 ? (
        <Empty>No recipients snapshotted.</Empty>
      ) : (
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4">
          {qrcodes.data.items.map((q) => (
            <figure key={q.recipient_id} className="rounded-md border border-ink-600 bg-white p-2 text-center">
              <img
                src={q.data_uri}
                alt={`QR for ${q.token}`}
                className="mx-auto h-auto w-full max-w-[160px]"
              />
              <figcaption className="mt-1 break-all font-mono text-[10px] text-slate-600">
                {q.token}
              </figcaption>
            </figure>
          ))}
        </div>
      )}
    </div>
  );
}

function LaunchedView({ campaign }: { campaign: Campaign }) {
  const isQR = campaign.channel === "qr";
  const targets = useAsync(() => api.campaigns.targets(campaign.id), [campaign.id]);
  const links = useAsync(() => api.campaigns.links(campaign.id), [campaign.id]);
  const approvals = useAsync(() => api.approvals.list());

  const [showLinks, setShowLinks] = useState(false);
  const [sendMsg, setSendMsg] = useState<string | null>(null);
  const [sendErr, setSendErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [requesting, setRequesting] = useState(false);

  const templateApproval: Approval | undefined = (approvals.data ?? []).find(
    (a) => a.subject_type === "template" && a.subject_id === campaign.template_id
  );
  const approved = templateApproval?.status === "approved";

  async function send() {
    setSendErr(null);
    setSendMsg(null);
    setBusy(true);
    try {
      const res = await api.campaigns.send(campaign.id);
      setSendMsg(`Enqueued (${res.status}). The worker will deliver to recipients.`);
      setTimeout(() => targets.reload(), 1200);
    } catch (e) {
      setSendErr(e);
    } finally {
      setBusy(false);
    }
  }

  async function requestApproval() {
    if (!campaign.template_id) return;
    setSendErr(null);
    setRequesting(true);
    try {
      await api.approvals.request({
        subject_type: "template",
        subject_id: campaign.template_id,
      });
      approvals.reload();
    } catch (e) {
      setSendErr(e);
    } finally {
      setRequesting(false);
    }
  }

  return (
    <div className="space-y-6">
      <ReportSection campaignId={campaign.id} />

      <div className="card">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
          <span className="text-slate-400">
            Template:{" "}
            <span className="font-mono text-slate-300">
              {campaign.template_id ?? "—"}
            </span>
          </span>
          <span className="text-slate-400">
            Profile:{" "}
            <span className="font-mono text-slate-300">
              {campaign.sending_profile_id ?? "—"}
            </span>
          </span>
          <span className="text-slate-400">
            Approval:{" "}
            {templateApproval ? (
              <Badge value={templateApproval.status} />
            ) : (
              <span className="text-slate-500">none</span>
            )}
          </span>
          <span className="text-slate-400">
            Engagement:{" "}
            {campaign.engagement_status ? (
              <Badge value={campaign.engagement_status} />
            ) : (
              <span className="text-slate-500">none</span>
            )}
          </span>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-3">
          {isQR ? (
            <span className="text-xs text-slate-500">
              QR campaigns have no send step — distribute the QR codes below
              manually.
            </span>
          ) : (
            <>
              <button className="btn-primary" onClick={send} disabled={busy}>
                {busy ? "Sending…" : "Send campaign"}
              </button>
              {!approved && (
                <button className="btn-ghost" onClick={requestApproval} disabled={requesting || !campaign.template_id}>
                  {requesting ? "Requesting…" : "Request template approval"}
                </button>
              )}
              <button className="btn-ghost" onClick={() => setShowLinks((v) => !v)}>
                {showLinks ? "Hide links" : "Show links"}
              </button>
            </>
          )}
        </div>

        {sendMsg && (
          <div className="mt-3 rounded-md border border-emerald-900 bg-emerald-950/40 px-3 py-2 text-sm text-emerald-200">
            {sendMsg}
          </div>
        )}
        <div className="mt-3">
          <ErrorBanner error={sendErr} />
        </div>
        {!approved && (
          <p className="mt-1 text-xs text-slate-500">
            Sending is gated: the template must be approved (admin) on the
            Approvals page before the API will accept a send.
          </p>
        )}
      </div>

      <ProxyPanel campaignId={campaign.id} />

      {isQR && <QRPanel campaignId={campaign.id} />}

      {!isQR && showLinks && (
        <div className="card">
          <h2 className="mb-3 text-sm font-semibold text-slate-200">
            Per-recipient tracking links
          </h2>
          {links.loading ? (
            <Spinner />
          ) : !links.data || links.data.length === 0 ? (
            <Empty>No recipients.</Empty>
          ) : (
            <Table
              head={
                <tr>
                  <th className="th">Click URL</th>
                  <th className="th">Pixel URL</th>
                </tr>
              }
            >
              {links.data.map((l) => (
                <tr key={l.recipient_id}>
                  <td className="td font-mono text-xs text-indigo-300">{l.click_url}</td>
                  <td className="td font-mono text-xs text-slate-400">{l.pixel_url}</td>
                </tr>
              ))}
            </Table>
          )}
        </div>
      )}

      <SessionsPanel campaignId={campaign.id} />

      <div>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">
            Recipients &amp; state
          </h2>
          <button className="text-xs text-slate-400 hover:text-slate-200" onClick={() => targets.reload()}>
            Refresh
          </button>
        </div>
        <ErrorBanner error={targets.error} />
        {targets.loading ? (
          <Spinner />
        ) : !targets.data || targets.data.length === 0 ? (
          <Empty>No recipients snapshotted.</Empty>
        ) : (
          <Table
            head={
              <tr>
                <th className="th">Email</th>
                <th className="th">State</th>
                <th className="th">Last event</th>
              </tr>
            }
          >
            {targets.data.map((t) => (
              <tr key={t.contact_id}>
                <td className="td">{t.email}</td>
                <td className="td">
                  <Badge value={t.state} />
                </td>
                <td className="td text-slate-400">{timeago(t.last_event_at)}</td>
              </tr>
            ))}
          </Table>
        )}
      </div>
    </div>
  );
}

// ProxyPanel drives the campaign's AiTM proxy lifecycle (M5/M12/M14c): start
// (optionally through the shared public HTTPS front), stop, and the explicit
// operator-triggered hot reload. Status auto-refreshes every 15s when opted
// in; profile_stale reports bound-profile drift — the proxy keeps serving its
// frozen snapshot until the operator hits Reload.
function ProxyPanel({ campaignId }: { campaignId: string }) {
  const { isOperator } = useSession();
  const status = useAsync(
    () => api.campaigns.proxy.status(campaignId),
    [campaignId]
  );
  const [exposeHost, setExposeHost] = useState("");
  const [busy, setBusy] = useState<null | "start" | "stop" | "reload">(null);
  const [err, setErr] = useState<unknown>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [auto, setAuto] = useState(false);

  // Bounded 15s poll (opt-in). status.reload is stable (useAsync).
  useEffect(() => {
    if (!auto) return;
    const t = setInterval(() => status.reload(), 15000);
    return () => clearInterval(t);
  }, [auto, status.reload]);

  async function act(kind: "start" | "stop" | "reload") {
    setErr(null);
    setMsg(null);
    setBusy(kind);
    try {
      let res: ProxyStatus | undefined;
      if (kind === "start") {
        res = await api.campaigns.proxy.start(
          campaignId,
          exposeHost.trim() || undefined
        );
      } else if (kind === "stop") {
        res = await api.campaigns.proxy.stop(campaignId);
      } else {
        res = await api.campaigns.proxy.reload(campaignId);
      }
      if (kind === "stop") {
        setMsg("Proxy stopped.");
      } else if (res) {
        setMsg(
          kind === "start"
            ? `Proxy running on ${res.addr}${
                res.exposed_host
                  ? ` — public front: ${res.front_addr} → ${res.exposed_host}`
                  : ""
              }.`
            : `Proxy reloaded — now serving the current bound profile (v${
                res.profile_version ?? "?"
              }).`
        );
      }
      setExposeHost("");
      status.reload();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(null);
    }
  }

  const s = status.data;

  return (
    <div className="card">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-slate-200">AiTM proxy</h2>
        <div className="flex items-center gap-3 text-xs">
          <label className="flex items-center gap-1 text-slate-400">
            <input
              type="checkbox"
              checked={auto}
              onChange={(e) => setAuto(e.target.checked)}
            />
            auto 15s
          </label>
          <button
            className="text-slate-400 hover:text-slate-200"
            onClick={() => status.reload()}
          >
            Refresh
          </button>
        </div>
      </div>

      <p className="mb-4 text-xs text-slate-500">
        Serves the campaign's bound application profile as an in-process
        reverse proxy that captures credentials and session cookies, then
        forwards upstream. Start/stop/reload are audited (campaign.proxy.*);
        reload is the explicit M14c hot swap — never automatic, same listener.
      </p>

      <ErrorBanner error={status.error} />
      <ErrorBanner error={err} />
      {msg && (
        <div className="mb-4 rounded-md border border-emerald-900 bg-emerald-950/40 px-3 py-2 text-sm text-emerald-200">
          {msg}
        </div>
      )}

      {status.loading && !s ? (
        <Spinner />
      ) : s && s.running ? (
        <div className="space-y-4">
          {s.profile_stale && (
            <div className="flex flex-wrap items-center gap-3 rounded-md border border-amber-800 bg-amber-950/40 px-3 py-2 text-sm text-amber-200">
              <span>
                Profile drift: the bound profile changed since this snapshot
                was compiled. The proxy is still serving the frozen snapshot —
                reload to swap it under the same listener.
              </span>
              <button
                className="btn-primary"
                onClick={() => act("reload")}
                disabled={busy !== null || !isOperator}
              >
                {busy === "reload" ? "Reloading…" : "Reload now"}
              </button>
            </div>
          )}

          <div className="grid gap-x-6 gap-y-1.5 text-sm sm:grid-cols-2">
            {([
              ["Listener", s.addr],
              ["Port", s.port != null ? String(s.port) : undefined],
              ["Upstream", s.upstream],
              [
                "Public front",
                s.exposed_host
                  ? `${s.exposed_host} (${s.front_addr ?? "front"})`
                  : undefined,
              ],
              ["Started", s.started_at ? timeago(s.started_at) : undefined],
              [
                "Upstream fetch",
                s.upstream_fetch_ok === false
                  ? "failed at start"
                  : s.upstream_fetch_ok
                  ? "ok"
                  : undefined,
              ],
              ["Clone hash", s.clone_snapshot_hash],
              [
                "Profile",
                s.profile_id
                  ? `v${s.profile_version} · ${
                      s.profile_checksum?.slice(0, 12) ?? ""
                    }…`
                  : undefined,
              ],
            ] as [string, string | undefined][])
              .filter(([, v]) => v !== undefined)
              .map(([k, v]) => (
                <div key={k} className="flex items-baseline gap-2">
                  <span className="w-28 shrink-0 text-xs uppercase tracking-wide text-slate-500">
                    {k}
                  </span>
                  <span className="break-all font-mono text-xs text-slate-300">
                    {v}
                  </span>
                </div>
              ))}
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              className="btn-primary"
              onClick={() => act("reload")}
              disabled={busy !== null || !isOperator}
            >
              {busy === "reload" ? "Reloading…" : "Reload profile"}
            </button>
            <button
              className="btn-ghost"
              onClick={() => act("stop")}
              disabled={busy !== null || !isOperator}
            >
              {busy === "stop" ? "Stopping…" : "Stop proxy"}
            </button>
            {!isOperator && (
              <span className="text-xs text-slate-500">
                Operator role required.
              </span>
            )}
          </div>
        </div>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            act("start");
          }}
          className="space-y-3"
        >
          <Field
            label="Public hostname (optional)"
            hint="Serve the proxy through the shared public HTTPS front. Must be (a subdomain of) a tenant-owned verified domain, and the front must be configured — otherwise leave blank for the local listener."
          >
            <input
              className="input"
              value={exposeHost}
              onChange={(e) => setExposeHost(e.target.value)}
              placeholder="login.acme.com"
              disabled={!isOperator}
            />
          </Field>
          <div className="flex flex-wrap items-center gap-3">
            <button className="btn-primary" disabled={busy !== null || !isOperator}>
              {busy === "start" ? "Starting…" : "Start proxy"}
            </button>
            {!isOperator && (
              <span className="text-xs text-slate-500">
                Operator role required.
              </span>
            )}
          </div>
          <p className="text-xs text-slate-500">
            Fails closed: the campaign must sit on an authorized, unexpired
            engagement and be bound to a runtime-supported profile (form/basic
            auth, none/totp_field MFA); a start without a bound profile is
            refused (409). If the bound profile drifted, start compiles the
            CURRENT version — then reload applies spec edits to a live proxy.
          </p>
        </form>
      )}
    </div>
  );
}

// SessionsPanel lists the campaign's captured AiTM sessions — metadata only
// (M12, ADR-0003): cookie names, upstream host, capture time. Cookie VALUES
// leave the vault exclusively through the audited Netscape jar export.
function SessionsPanel({ campaignId }: { campaignId: string }) {
  const { isOperator } = useSession();
  const sessions = useAsync(
    () => api.campaigns.sessions.list(campaignId),
    [campaignId]
  );
  const [downloading, setDownloading] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  async function exportJar() {
    setErr(null);
    setDownloading(true);
    try {
      await api.campaigns.sessions.exportNetscape(campaignId);
    } catch (e) {
      setErr(e);
    } finally {
      setDownloading(false);
    }
  }

  const list = sessions.data?.sessions ?? [];

  return (
    <div className="card">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-slate-200">
          Captured AiTM sessions
        </h2>
        <div className="flex items-center gap-3 text-xs">
          <button
            className="text-slate-400 hover:text-slate-200"
            onClick={() => sessions.reload()}
          >
            Refresh
          </button>
          <button
            className="btn-ghost px-2 py-1"
            onClick={exportJar}
            disabled={downloading || !isOperator}
          >
            {downloading ? "…" : "Export Netscape jar"}
          </button>
        </div>
      </div>

      <p className="mb-4 text-xs text-slate-500">
        Metadata only — cookie names, upstream host, capture time. Cookie
        values are stored AES-256-GCM encrypted and leave the vault exclusively
        through the export (campaign.sessions.export, audited before release) —
        handle it under the engagement's authorization.
      </p>

      <ErrorBanner error={sessions.error} />
      <ErrorBanner error={err} />

      {sessions.loading ? (
        <Spinner />
      ) : list.length === 0 ? (
        <Empty>No sessions captured yet.</Empty>
      ) : (
        <Table
          head={
            <tr>
              <th className="th">Captured</th>
              <th className="th">Host</th>
              <th className="th">Cookie names</th>
              <th className="th">Recipient</th>
            </tr>
          }
        >
          {list.map((ses) => (
            <tr key={ses.id}>
              <td className="td text-slate-400">{timeago(ses.captured_at)}</td>
              <td className="td font-mono text-xs text-slate-300">
                {ses.host || "—"}
              </td>
              <td className="td font-mono text-xs text-slate-300">
                {ses.cookie_names.length === 0
                  ? "—"
                  : ses.cookie_names.join(", ")}
              </td>
              <td className="td font-mono text-xs" title={ses.recipient_id}>
                <span className="text-slate-400">{ses.recipient_id.slice(0, 8)}…</span>
              </td>
            </tr>
          ))}
        </Table>
      )}
    </div>
  );
}
