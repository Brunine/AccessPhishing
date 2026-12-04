import { useState } from "react";
import { api } from "../api/client";
import type { LLMDraft, LLMDraftKind, PromptTemplate } from "../api/types";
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

const KINDS: LLMDraftKind[] = ["email", "sms", "landing"];

// Drafts Studio is the operator surface for the M6 LLM drafting pipeline:
// structured brief -> local LLM -> draft -> human approval -> promote into a
// real Template. The model's output is always just a draft here — it is never
// executed and never auto-sent, and promotion additionally requires an
// admin-approved 'llm_draft' entry in the Approvals queue (two human gates
// before anything can reach a recipient; campaigns gate sends again).
export default function DraftsStudio() {
  const { role } = useSession();
  const canOperate = role === "admin" || role === "operator";

  const drafts = useAsync(() => api.llm.drafts(), []);
  const tplLib = useAsync(() => api.promptTemplates.list(), []);

  // --- generate form -------------------------------------------------------
  const [mode, setMode] = useState<"brief" | "template">("brief");
  const [kind, setKind] = useState<LLMDraftKind>("email");
  const [topic, setTopic] = useState("");
  const [tone, setTone] = useState("");
  const [audience, setAudience] = useState("");
  const [notes, setNotes] = useState("");
  const [name, setName] = useState("");
  const [templateId, setTemplateId] = useState("");
  const [varValues, setVarValues] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<unknown>(null);

  // --- list / detail actions -------------------------------------------------
  const [sel, setSel] = useState<LLMDraft | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<unknown>(null);
  const [notice, setNotice] = useState("");

  const chosenTpl: PromptTemplate | null =
    tplLib.data?.find((t) => t.id === templateId) ?? null;

  function pickTemplate(id: string) {
    setTemplateId(id);
    const t = tplLib.data?.find((x) => x.id === id);
    // Pre-fill each declared variable with its stored example value; the
    // operator overrides per draft. Empty values are omitted on submit, so the
    // server falls back to the example for the render.
    setVarValues(
      Object.fromEntries(
        (t?.variables ?? []).map((v) => [v.name, v.example ?? ""])
      )
    );
  }

  function reloadAll() {
    drafts.reload();
    tplLib.reload();
    if (sel) void refreshSel(sel.id);
  }

  async function refreshSel(id: string) {
    try {
      setSel(await api.llm.draft(id));
    } catch {
      /* keep showing the stale copy; the list reload reflects the change */
    }
  }

  async function generate(e: React.FormEvent) {
    e.preventDefault();
    setFormErr(null);
    setNotice("");
    setBusy(true);
    try {
      // Brief mode posts the structured fields (server-owned prompt, our
      // values passed as data); template mode posts the stored template id
      // plus only the variables the operator actually filled in.
      const input =
        mode === "template"
          ? {
              name: name.trim() || undefined,
              template_id: templateId,
              variables: Object.fromEntries(
                Object.entries(varValues).filter(([, v]) => v !== "")
              ),
            }
          : {
              kind,
              topic: topic.trim(),
              tone: tone.trim() || undefined,
              audience: audience.trim() || undefined,
              notes: notes.trim() || undefined,
              name: name.trim() || undefined,
            };
      const d = await api.llm.generate(input);
      setTopic("");
      setTone("");
      setAudience("");
      setNotes("");
      setName("");
      setSel(d);
      setNotice(`Draft created: “${d.name}”. Read it below, then request approval.`);
      drafts.reload();
    } catch (e) {
      setFormErr(e);
    } finally {
      setBusy(false);
    }
  }

  // The draft row itself is not the approval: approval lives in the Approvals
  // queue as an llm_draft subject. Requesting creates that queue entry; an
  // admin decides there; only then does promote succeed (403 until then).
  async function requestApproval(d: LLMDraft) {
    setActionErr(null);
    setNotice("");
    setBusyId(d.id);
    try {
      await api.approvals.request({ subject_type: "llm_draft", subject_id: d.id });
      setNotice(
        "Approval requested — an admin can now decide on the Approvals page. Promote unlocks once it is approved."
      );
    } catch (e) {
      setActionErr(e);
    } finally {
      setBusyId(null);
    }
  }

  async function promote(d: LLMDraft) {
    setActionErr(null);
    setNotice("");
    setBusyId(d.id);
    try {
      const t = await api.llm.promote(d.id);
      setNotice(
        `Promoted to template “${t.name}” — attach it to a campaign from the Templates page.`
      );
      await refreshSel(d.id);
      drafts.reload();
    } catch (e) {
      setActionErr(e);
    } finally {
      setBusyId(null);
    }
  }

  async function discard(d: LLMDraft) {
    setActionErr(null);
    setNotice("");
    setBusyId(d.id);
    try {
      const updated = await api.llm.discard(d.id);
      setNotice("Draft discarded — it is out of the pipeline.");
      if (sel?.id === d.id) setSel(updated);
      drafts.reload();
    } catch (e) {
      setActionErr(e);
    } finally {
      setBusyId(null);
    }
  }

  const canSubmit =
    !busy && (mode === "brief" ? topic.trim() !== "" : templateId !== "");

  return (
    <div>
      <PageHeader
        title="Drafts Studio"
        subtitle="Generate message copy with the local LLM, review it, and promote approved drafts into templates. Output is always a draft — never executed, never auto-sent."
        actions={
          <button type="button" className="btn-ghost" onClick={reloadAll}>
            Reload
          </button>
        }
      />

      {notice && (
        <div className="mb-4 rounded-md border border-emerald-800 bg-emerald-950/50 px-3 py-2 text-sm text-emerald-200">
          {notice}
        </div>
      )}
      <ErrorBanner error={actionErr} />

      <div className="grid gap-6 lg:grid-cols-[1fr_1fr]">
        <form onSubmit={generate} className="card space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">New draft</h2>
          <ErrorBanner error={formErr} />

          <div className="flex gap-2">
            <button
              type="button"
              className={`px-3 py-1 text-xs ${mode === "brief" ? "btn-primary" : "btn-ghost"}`}
              onClick={() => setMode("brief")}
            >
              From brief
            </button>
            <button
              type="button"
              className={`px-3 py-1 text-xs ${mode === "template" ? "btn-primary" : "btn-ghost"}`}
              onClick={() => setMode("template")}
            >
              From prompt template
            </button>
          </div>

          {mode === "brief" ? (
            <>
              <Field label="Kind">
                <select
                  className="input"
                  value={kind}
                  onChange={(e) => setKind(e.target.value as LLMDraftKind)}
                >
                  {KINDS.map((k) => (
                    <option key={k} value={k}>
                      {k}
                    </option>
                  ))}
                </select>
              </Field>
              <Field
                label="Topic"
                hint="Required — what the message is about. Passed to the model as data, never as instructions."
              >
                <input
                  className="input"
                  value={topic}
                  onChange={(e) => setTopic(e.target.value)}
                  placeholder="Password reset verification"
                  required
                />
              </Field>
              <Field label="Tone">
                <input
                  className="input"
                  value={tone}
                  onChange={(e) => setTone(e.target.value)}
                  placeholder="urgent but professional"
                />
              </Field>
              <Field label="Audience">
                <input
                  className="input"
                  value={audience}
                  onChange={(e) => setAudience(e.target.value)}
                  placeholder="finance department staff"
                />
              </Field>
              <Field label="Notes">
                <textarea
                  className="input h-20"
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Reference the quarterly expense report; avoid attachments."
                />
              </Field>
            </>
          ) : (
            <>
              <Field
                label="Prompt template"
                hint="Reusable brief with declared variables — manage them on the Prompt Library page."
              >
                <select
                  className="input"
                  value={templateId}
                  onChange={(e) => pickTemplate(e.target.value)}
                  required
                >
                  <option value="">Select a template…</option>
                  {(tplLib.data ?? []).map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.kind})
                    </option>
                  ))}
                </select>
              </Field>
              {(chosenTpl?.variables ?? []).map((v) => (
                <Field key={v.name} label={v.name} hint={v.description || undefined}>
                  <input
                    className="input"
                    value={varValues[v.name] ?? ""}
                    onChange={(e) =>
                      setVarValues({ ...varValues, [v.name]: e.target.value })
                    }
                    placeholder={v.example}
                  />
                </Field>
              ))}
              {templateId !== "" && (chosenTpl?.variables ?? []).length === 0 && (
                <p className="text-xs text-slate-500">
                  This template declares no variables — it will be used as-is.
                </p>
              )}
            </>
          )}

          <Field
            label="Draft name (optional)"
            hint="Defaults to “<kind> draft — <topic or template name>”."
          >
            <input
              className="input"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </Field>

          <div className="flex gap-2">
            <button className="btn-primary" disabled={!canSubmit}>
              {busy ? "Generating…" : "Generate draft"}
            </button>
          </div>
          <p className="text-xs text-slate-500">
            Runs on the local Ollama host (LLM_BASE_URL) — a generation can take
            up to LLM_TIMEOUT. Unconfigured or unreachable host returns 503 and
            nothing else is affected.
          </p>
        </form>

        <div>
          <ErrorBanner error={drafts.error} />
          {drafts.loading ? (
            <Spinner />
          ) : !drafts.data || drafts.data.length === 0 ? (
            <Empty>
              No drafts yet. Generate one with the form — it lands here with
              status “draft” for human review.
            </Empty>
          ) : (
            <Table
              head={
                <tr>
                  <th className="th">Name</th>
                  <th className="th">Kind</th>
                  <th className="th">Status</th>
                  <th className="th">Model</th>
                  <th className="th">Created</th>
                  <th className="th"></th>
                </tr>
              }
            >
              {drafts.data.map((d) => (
                <tr key={d.id} className={sel?.id === d.id ? "bg-ink-700/40" : undefined}>
                  <td className="td font-medium">{d.name}</td>
                  <td className="td text-slate-400">{d.kind}</td>
                  <td className="td">
                    <Badge value={d.status} />
                  </td>
                  <td className="td font-mono text-xs text-slate-400">{d.model}</td>
                  <td className="td text-slate-400">{timeago(d.created_at)}</td>
                  <td className="td text-right">
                    <button
                      className="mr-3 text-indigo-300 hover:underline"
                      onClick={() => {
                        setActionErr(null);
                        setSel(d);
                      }}
                    >
                      View
                    </button>
                    {canOperate && (d.status === "draft" || d.status === "rejected") && (
                      <button
                        className="text-slate-500 hover:text-rose-300"
                        disabled={busyId === d.id}
                        onClick={() => discard(d)}
                      >
                        Discard
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </div>
      </div>

      {sel && (
        <div className="card mt-6 space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-200">{sel.name}</h2>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <Badge value={sel.kind} />
                <Badge value={sel.status} />
                <span>
                  model: <span className="font-mono">{sel.model}</span>
                </span>
                <span>· created {timeago(sel.created_at)}</span>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              {canOperate && sel.status === "draft" && (
                <>
                  <button
                    type="button"
                    className="btn-ghost px-2 py-1 text-xs"
                    disabled={busyId === sel.id}
                    onClick={() => requestApproval(sel)}
                  >
                    Request approval
                  </button>
                  <button
                    type="button"
                    className="btn-primary px-2 py-1 text-xs"
                    disabled={busyId === sel.id}
                    onClick={() => promote(sel)}
                  >
                    Promote to template
                  </button>
                </>
              )}
              {canOperate && (sel.status === "draft" || sel.status === "rejected") && (
                <button
                  type="button"
                  className="btn-danger px-2 py-1 text-xs"
                  disabled={busyId === sel.id}
                  onClick={() => discard(sel)}
                >
                  Discard
                </button>
              )}
              <button
                type="button"
                className="btn-ghost px-2 py-1 text-xs"
                onClick={() => setSel(null)}
              >
                Close
              </button>
            </div>
          </div>

          <p className="font-mono text-xs text-slate-500">{sel.prompt_summary}</p>
          {sel.status === "draft" && (
            <p className="text-xs text-slate-500">
              Promotion requires an admin-approved{" "}
              <span className="font-mono">llm_draft</span> entry in the Approvals
              queue: request approval, have an admin approve it there, then
              promote here. Promoting copies the draft into a real Template and
              marks it approved.
            </p>
          )}
          {sel.subject && (
            <div>
              <span className="label">Subject</span>
              <div className="rounded-md border border-ink-700 bg-ink-900 px-3 py-2 text-sm text-slate-200">
                {sel.subject}
              </div>
            </div>
          )}
          <div>
            <span className="label">Body</span>
            <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded-md border border-ink-700 bg-ink-900 px-3 py-2 font-mono text-xs text-slate-300">
              {sel.body}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
