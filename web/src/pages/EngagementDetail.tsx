import { Fragment, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import type {
  Domain,
  DomainCandidate,
  DomainInput,
  Engagement,
  EngagementDomain,
} from "../api/types";
import { useSession } from "../auth";
import { useAsync } from "../hooks";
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

function fmtDate(iso?: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString();
}

// fmtMoney renders integer cents (null = unpriced) with the quote currency.
function fmtMoney(cents: number | null | undefined, currency: string): string {
  if (cents === null || cents === undefined) return "—";
  return `${(cents / 100).toFixed(2)} ${currency}`;
}

// Candidate rows that can still move: select/reject apply to suggested and
// scored candidates (409 otherwise); import additionally accepts selected
// (the operator already bought the domain externally). Mirrors the server's
// candidate state machine.
function canDecide(c: DomainCandidate): boolean {
  return c.status === "suggested" || c.status === "scored";
}
function canImport(c: DomainCandidate): boolean {
  return c.status === "suggested" || c.status === "scored" || c.status === "selected";
}

// EngagementDetail is the per-engagement operator surface closing the M8a/M8d
// loop: lifecycle actions, the ranked domain-candidate pipeline (collect →
// review → select/reject → buy externally → import into inventory) and the
// engagement↔domain assignment list. Discovery is async (202) — results land
// here after the worker run; the candidate score is deterministic (never LLM
// derived) and no domain is ever purchased or registered by the platform.
export default function EngagementDetail() {
  const { id = "" } = useParams();
  const { isAdmin, isOperator } = useSession();

  const eng = useAsync(() => api.engagements.get(id), [id]);
  const cands = useAsync(() => api.candidates.list(id), [id]);
  const doms = useAsync(() => api.engagements.domains(id), [id]);

  // lifecycle actions
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<unknown>(null);

  // candidate collect
  const [collectBusy, setCollectBusy] = useState(false);
  const [collectErr, setCollectErr] = useState<unknown>(null);
  const [collectNotice, setCollectNotice] = useState("");

  // candidate row actions
  const [rowBusyId, setRowBusyId] = useState<string | null>(null);
  const [rowErr, setRowErr] = useState<unknown>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  // import panel
  const [importing, setImporting] = useState<DomainCandidate | null>(null);
  const [importName, setImportName] = useState("");
  const [importRegistrar, setImportRegistrar] = useState("");
  const [importBusy, setImportBusy] = useState(false);
  const [importErr, setImportErr] = useState<unknown>(null);
  const [imported, setImported] = useState<Domain | null>(null);

  const e: Engagement | null = eng.data;

  // The collect gate mirrors campaign launch: status must be authorized
  // (effective_status also folds expiry in), and the engagement must declare
  // an authorized_scope — otherwise the API answers 403/409.
  const collectReady =
    !!e &&
    e.effective_status === "authorized" &&
    (e.authorized_scope?.length ?? 0) > 0;

  async function lifecycle(
    kind: "request" | "authorize" | "terminate"
  ) {
    if (!e) return;
    setActionErr(null);
    setBusyId(e.id);
    try {
      if (kind === "request") await api.engagements.requestAuthorization(e.id);
      else if (kind === "authorize") await api.engagements.authorize(e.id);
      else await api.engagements.terminate(e.id);
      eng.reload();
    } catch (err) {
      setActionErr(err);
    } finally {
      setBusyId(null);
    }
  }

  async function collect() {
    setCollectErr(null);
    setCollectNotice("");
    setCollectBusy(true);
    try {
      const res = await api.candidates.collect(id);
      setCollectNotice(res.message || "Candidate discovery queued.");
    } catch (err) {
      setCollectErr(err);
    } finally {
      setCollectBusy(false);
    }
  }

  async function decide(c: DomainCandidate, kind: "select" | "reject") {
    setRowErr(null);
    setRowBusyId(c.id);
    try {
      if (kind === "select") await api.candidates.select(id, c.id);
      else await api.candidates.reject(id, c.id);
      cands.reload();
    } catch (err) {
      setRowErr(err);
    } finally {
      setRowBusyId(null);
    }
  }

  function openImport(c: DomainCandidate) {
    setRowErr(null);
    setImporting(c);
    setImportName(c.name);
    setImportRegistrar("");
    setImportErr(null);
  }

  async function submitImport(ev: React.FormEvent) {
    ev.preventDefault();
    if (!importing) return;
    setImportErr(null);
    setImportBusy(true);
    try {
      const body: DomainInput = {
        name: importName.trim(),
        registrar: importRegistrar.trim() || null,
      };
      const created = await api.candidates.import(id, importing.id, body);
      setImported(created);
      setImporting(null);
      cands.reload();
      doms.reload();
    } catch (err) {
      setImportErr(err);
    } finally {
      setImportBusy(false);
    }
  }

  if (eng.loading) return <Spinner label="Loading engagement…" />;
  if (eng.error || !e) {
    return (
      <div>
        <Link to="/engagements" className="text-indigo-300 hover:underline">
          ← Back to engagements
        </Link>
        <div className="mt-4">
          <ErrorBanner error={eng.error ?? new Error("Engagement not found.")} />
        </div>
      </div>
    );
  }

  const canRequest = e.status === "draft" || e.status === "pending_authorization";
  const canAuthorize = e.status === "pending_authorization";
  const canTerminate = e.status !== "terminated";

  return (
    <div>
      <Link to="/engagements" className="text-sm text-indigo-300 hover:underline">
        ← Back to engagements
      </Link>
      <PageHeader
        title={e.name}
        subtitle={`Client: ${e.client_name}${e.client_id ? " (linked client record)" : ""}`}
        actions={
          isOperator ? (
            <div className="flex gap-2">
              {canRequest && (
                <button
                  className="btn-ghost px-2 py-1 text-xs"
                  disabled={busyId === e.id}
                  onClick={() => lifecycle("request")}
                >
                  Request auth
                </button>
              )}
              {canAuthorize && (
                <button
                  className="btn-primary px-2 py-1 text-xs"
                  disabled={!isAdmin || busyId === e.id}
                  title={isAdmin ? "Authorize" : "Admin only"}
                  onClick={() => lifecycle("authorize")}
                >
                  Authorize
                </button>
              )}
              {canTerminate && (
                <button
                  className="btn-danger px-2 py-1 text-xs"
                  disabled={!isAdmin || busyId === e.id}
                  title={isAdmin ? "Terminate (emergency stop)" : "Admin only"}
                  onClick={() => lifecycle("terminate")}
                >
                  Terminate
                </button>
              )}
            </div>
          ) : undefined
        }
      />

      <div className="card mb-6 grid gap-4 sm:grid-cols-2">
        <div>
          <span className="label">Status</span>
          <div className="flex items-center gap-2">
            <Badge value={e.effective_status} />
            {e.effective_status !== e.status && (
              <span className="text-xs text-slate-500">status: {e.status}</span>
            )}
          </div>
        </div>
        <div>
          <span className="label">Authorized</span>
          <span className="text-sm text-slate-300">{fmtDate(e.authorized_at)}</span>
        </div>
        <div>
          <span className="label">Window</span>
          <span className="text-sm text-slate-300">
            {fmtDate(e.starts_at)} → {fmtDate(e.expires_at)}
          </span>
        </div>
        <div>
          <span className="label">RoE reference</span>
          <span className="text-sm text-slate-300">{e.roe_reference ?? "—"}</span>
        </div>
        <div className="sm:col-span-2">
          <span className="label">Authorized scope</span>
          <div className="rounded-md border border-ink-700 bg-ink-900 px-3 py-2 font-mono text-xs text-slate-300">
            {e.authorized_scope.length === 0
              ? "— (empty; candidate discovery requires at least one entry)"
              : e.authorized_scope.map((s) => <div key={s}>{s}</div>)}
          </div>
        </div>
        {e.notes && (
          <div className="sm:col-span-2">
            <span className="label">Notes</span>
            <span className="text-sm text-slate-300">{e.notes}</span>
          </div>
        )}
        <div className="sm:col-span-2 text-xs text-slate-500">
          Created {timeago(e.created_at)} · updated {timeago(e.updated_at)}
        </div>
      </div>

      <ErrorBanner error={actionErr} />

      {/* ---- candidates ---- */}
      <div className="card mb-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">
              Domain candidates
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              Ranked lookalike suggestions from the engagement's authorized
              scope. Scores are deterministic (availability, inventory
              conflict, cheapest 3-year price) — never model output. The
              platform never buys a domain: pick one, purchase it at the
              registrar, then import it here.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              className="btn-ghost px-2 py-1 text-xs"
              onClick={() => cands.reload()}
            >
              Reload
            </button>
            {isOperator && (
              <button
                className="btn-primary px-2 py-1 text-xs"
                disabled={!collectReady || collectBusy}
                title={
                  collectReady
                    ? "Queue candidate discovery (async)"
                    : e.effective_status !== "authorized"
                      ? "Engagement must be authorized (and unexpired) — same gate as campaign launch"
                      : "Add at least one authorized_scope entry first"
                }
                onClick={() => collect()}
              >
                {collectBusy ? "Queueing…" : "Collect candidates"}
              </button>
            )}
          </div>
        </div>

        <div className="mt-3 space-y-2">
          <ErrorBanner error={collectErr} />
          {collectNotice && (
            <div className="rounded-md border border-sky-800 bg-sky-950/50 px-3 py-2 text-sm text-sky-200">
              {collectNotice} Results appear here after the discovery run — use
              Reload to poll.
            </div>
          )}
          <ErrorBanner error={rowErr} />
          {imported && (
            <div className="rounded-md border border-emerald-800 bg-emerald-950/50 px-3 py-2 text-sm text-emerald-200">
              Imported inventory domain{" "}
              <span className="font-mono">{imported.name}</span> (status{" "}
              {imported.status}). Continue on the Domains page: verify
              ownership, then attach it to this engagement.
            </div>
          )}
        </div>

        {cands.loading ? (
          <Spinner />
        ) : !cands.data || cands.data.length === 0 ? (
          <Empty>
            No candidates yet. Collect discovery runs in the background from
            the authorized scope (needs the OSINT service); ranked candidates
            with price quotes appear here.
          </Empty>
        ) : (
          <Table
            head={
              <tr>
                <th className="th">#</th>
                <th className="th">Candidate</th>
                <th className="th">Source</th>
                <th className="th">Score</th>
                <th className="th">Cheapest 3y</th>
                <th className="th">Status</th>
                <th className="th"></th>
              </tr>
            }
          >
            {cands.data.map((c) => {
              const score = c.score;
              const cheapest = score.min_cost_3y_cents;
              return (
                <Fragment key={c.id}>
                  <tr>
                    <td className="td text-slate-400">{c.rank ?? "—"}</td>
                    <td className="td">
                      <div className="font-mono text-sm text-slate-200">
                        {c.name}
                      </div>
                      {c.fuzzer && (
                        <div className="font-mono text-xs text-slate-500">
                          fuzzer: {c.fuzzer}
                        </div>
                      )}
                    </td>
                    <td className="td">
                      <Badge value={c.source} />
                    </td>
                    <td className="td">
                      <div className="text-sm text-slate-200">
                        {score.value}
                        {score.conflict && (
                          <span className="ml-2 rounded bg-rose-950/70 px-1.5 py-0.5 text-xs text-rose-300">
                            inventory conflict
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-slate-500">
                        avail {score.availability_base} · cost bonus {score.cost_bonus}
                      </div>
                    </td>
                    <td className="td text-slate-300">
                      {fmtMoney(cheapest, score.currency)}
                      <div className="text-xs text-slate-500">
                        {cheapest !== null && cheapest !== undefined
                          ? score.cheapest_registrar
                          : "unpriced"}
                      </div>
                    </td>
                    <td className="td">
                      <Badge value={c.status} />
                    </td>
                    <td className="td text-right">
                      {isOperator && (
                        <div className="flex justify-end gap-2">
                          {canDecide(c) && (
                            <>
                              <button
                                className="btn-primary px-2 py-1 text-xs"
                                disabled={rowBusyId === c.id}
                                onClick={() => decide(c, "select")}
                              >
                                Select
                              </button>
                              <button
                                className="btn-ghost px-2 py-1 text-xs"
                                disabled={rowBusyId === c.id}
                                onClick={() => decide(c, "reject")}
                              >
                                Reject
                              </button>
                            </>
                          )}
                          {canImport(c) && (
                            <button
                              className="btn-ghost px-2 py-1 text-xs"
                              disabled={rowBusyId === c.id}
                              onClick={() => openImport(c)}
                            >
                              Import…
                            </button>
                          )}
                          <button
                            className="text-indigo-300 hover:underline"
                            onClick={() =>
                              setExpandedId(expandedId === c.id ? null : c.id)
                            }
                          >
                            {expandedId === c.id ? "Hide" : "Details"}
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                  {expandedId === c.id && (
                    <tr className="bg-ink-900/60">
                      <td className="td" colSpan={7}>
                        <div className="grid gap-4 py-2 sm:grid-cols-2">
                          <div>
                            <span className="label">Score reasons</span>
                            <ul className="mt-1 list-inside list-disc text-xs text-slate-400">
                              {score.reasons.length === 0 ? (
                                <li>—</li>
                              ) : (
                                score.reasons.map((r, i) => <li key={i}>{r}</li>)
                              )}
                            </ul>
                          </div>
                          <div>
                            <span className="label">Registrar quotes</span>
                            <table className="mt-1 w-full text-xs">
                              <thead>
                                <tr className="text-left text-slate-500">
                                  <th className="py-1 pr-2 font-medium">Registrar</th>
                                  <th className="py-1 pr-2 font-medium">First year</th>
                                  <th className="py-1 pr-2 font-medium">Renewal</th>
                                  <th className="py-1 font-medium">Avail</th>
                                </tr>
                              </thead>
                              <tbody className="text-slate-300">
                                {(c.quotes ?? []).length === 0 ? (
                                  <tr>
                                    <td colSpan={4} className="py-1 text-slate-500">
                                      no quotes recorded
                                    </td>
                                  </tr>
                                ) : (
                                  (c.quotes ?? []).map((q) => (
                                    <tr key={q.id}>
                                      <td className="py-1 pr-2">{q.registrar}</td>
                                      <td className="py-1 pr-2">
                                        {fmtMoney(q.first_year_cents, q.currency)}
                                      </td>
                                      <td className="py-1 pr-2">
                                        {fmtMoney(q.renewal_cents, q.currency)}
                                      </td>
                                      <td className="py-1">
                                        {q.available === null || q.available === undefined
                                          ? "?"
                                          : q.available
                                            ? "yes"
                                            : "no"}
                                      </td>
                                    </tr>
                                  ))
                                )}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </Table>
        )}
      </div>

      {/* ---- import panel ---- */}
      {importing && (
        <form onSubmit={submitImport} className="card mb-6 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">
            Import purchased domain —{" "}
            <span className="font-mono">{importing.name}</span>
          </h2>
          <ErrorBanner error={importErr} />
          <p className="text-xs text-slate-500">
            You buy the domain at the registrar yourself; this import creates
            the inventory domain (same body as Domains → import) and links it
            to the candidate. Duplicate name returns 409; the candidate must
            belong to this engagement.
          </p>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Domain name" hint="Lowercase bare domain, unique per tenant.">
              <input
                className="input font-mono"
                value={importName}
                onChange={(ev) => setImportName(ev.target.value)}
                required
              />
            </Field>
            <Field label="Registrar (optional)">
              <input
                className="input"
                value={importRegistrar}
                onChange={(ev) => setImportRegistrar(ev.target.value)}
                placeholder="namecheap"
              />
            </Field>
          </div>
          <div className="flex gap-2">
            <button className="btn-primary" disabled={importBusy || !importName.trim()}>
              {importBusy ? "Importing…" : "Import domain"}
            </button>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => setImporting(null)}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {/* ---- assigned domains ---- */}
      <div>
        <h2 className="mb-2 text-sm font-semibold text-slate-200">
          Assigned domains
        </h2>
        <ErrorBanner error={doms.error} />
        {doms.loading ? (
          <Spinner />
        ) : !doms.data || doms.data.length === 0 ? (
          <Empty>
            No domains assigned to this engagement. Import a candidate above,
            or attach an existing inventory domain from the Domains page.
          </Empty>
        ) : (
          <Table
            head={
              <tr>
                <th className="th">Domain</th>
                <th className="th">Status</th>
                <th className="th">TLS</th>
                <th className="th">Expires</th>
                <th className="th">Assignment</th>
                <th className="th">Authorized at</th>
              </tr>
            }
          >
            {doms.data.map((d: EngagementDomain) => (
              <tr key={d.assignment_id}>
                <td className="td">
                  <Link
                    className="font-mono text-sm text-indigo-300 hover:underline"
                    to="/domains"
                  >
                    {d.name}
                  </Link>
                </td>
                <td className="td">
                  <Badge value={d.status} />
                </td>
                <td className="td text-slate-400">{d.tls_status ?? "—"}</td>
                <td className="td text-slate-400">{fmtDate(d.expires_at)}</td>
                <td className="td">
                  <Badge value={d.assignment_status} />
                </td>
                <td className="td text-slate-400">{fmtDate(d.authorized_at)}</td>
              </tr>
            ))}
          </Table>
        )}
      </div>
    </div>
  );
}
