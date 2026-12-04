import { useState } from "react";
import { api } from "../api/client";
import type { PromptRender, PromptTemplate, PromptVariable } from "../api/types";
import { useSession } from "../auth";
import { useAsync } from "../hooks";
import {
  Empty,
  ErrorBanner,
  Field,
  PageHeader,
  Spinner,
  Table,
  timeago,
} from "../components/ui";

const KINDS = ["email", "sms", "landing"] as const;

// Same identifier rule the server enforces (internal/prompttpl): a variable
// name must match [A-Za-z_][A-Za-z0-9_]*; the user_template may only reference
// declared names, enforced server-side with a 400 at save time.
const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

const EMPTY_FORM = {
  name: "",
  kind: "email" as (typeof KINDS)[number],
  system_prompt: "",
  user_template: "",
  is_default: false,
};

// Prompt Template Library: CRUD for the reusable LLM briefs (M6) plus the
// no-LLM render tester. system_prompt is stored literally; only user_template
// is variable-substituted ({{.Var}} style), and only with declared variables.
export default function PromptTemplates() {
  const { role } = useSession();
  const canOperate = role === "admin" || role === "operator";

  const list = useAsync(() => api.promptTemplates.list(), []);

  // --- editor state ---------------------------------------------------------
  const [editing, setEditing] = useState<PromptTemplate | null>(null);
  const [form, setForm] = useState({ ...EMPTY_FORM });
  const [vars, setVars] = useState<PromptVariable[]>([]);
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<unknown>(null);
  const [notice, setNotice] = useState("");

  // --- render tester state --------------------------------------------------
  const [renderId, setRenderId] = useState("");
  const [renderVars, setRenderVars] = useState<Record<string, string>>({});
  const [rendering, setRendering] = useState(false);
  const [renderErr, setRenderErr] = useState<unknown>(null);
  const [renderOut, setRenderOut] = useState<PromptRender | null>(null);

  function edit(t: PromptTemplate) {
    setEditing(t);
    setForm({
      name: t.name,
      kind: (KINDS as readonly string[]).includes(t.kind)
        ? (t.kind as (typeof KINDS)[number])
        : "email",
      system_prompt: t.system_prompt ?? "",
      user_template: t.user_template,
      is_default: t.is_default,
    });
    setVars(t.variables ?? []);
    setFormErr(null);
  }

  function resetForm() {
    setEditing(null);
    setForm({ ...EMPTY_FORM });
    setVars([]);
    setFormErr(null);
  }

  function addVar() {
    setVars([...vars, { name: "", example: "", description: "" }]);
  }

  function setVar(i: number, patch: Partial<PromptVariable>) {
    setVars(vars.map((v, idx) => (idx === i ? { ...v, ...patch } : v)));
  }

  function removeVar(i: number) {
    setVars(vars.filter((_, idx) => idx !== i));
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setFormErr(null);
    setNotice("");
    const bad = vars.find((v) => !IDENT_RE.test(v.name.trim()));
    if (bad) {
      setFormErr(
        new Error(
          `Variable name “${bad.name}” is invalid — names must match [A-Za-z_][A-Za-z0-9_]*.`
        )
      );
      return;
    }
    setBusy(true);
    try {
      const input = {
        name: form.name.trim(),
        kind: form.kind,
        system_prompt: form.system_prompt,
        user_template: form.user_template,
        variables: vars
          .filter((v) => v.name.trim() !== "")
          .map((v) => ({ ...v, name: v.name.trim() })),
        is_default: form.is_default,
      };
      if (editing) {
        const t = await api.promptTemplates.update(editing.id, input);
        setNotice(`Template “${t.name}” saved (re-validated server-side).`);
      } else {
        const t = await api.promptTemplates.create(input);
        setNotice(`Template “${t.name}” created.`);
      }
      resetForm();
      list.reload();
    } catch (e) {
      setFormErr(e);
    } finally {
      setBusy(false);
    }
  }

  async function remove(t: PromptTemplate) {
    setFormErr(null);
    setNotice("");
    try {
      await api.promptTemplates.remove(t.id);
      if (editing?.id === t.id) resetForm();
      if (renderId === t.id) {
        setRenderId("");
        setRenderVars({});
        setRenderOut(null);
      }
      list.reload();
    } catch (e) {
      setFormErr(e);
    }
  }

  function pickRender(id: string) {
    setRenderId(id);
    setRenderOut(null);
    setRenderErr(null);
    const t = list.data?.find((x) => x.id === id);
    setRenderVars(
      Object.fromEntries(
        (t?.variables ?? []).map((v) => [v.name, v.example ?? ""])
      )
    );
  }

  async function render() {
    setRenderErr(null);
    setRendering(true);
    try {
      // Only non-empty values are sent; declared examples back the rest.
      const out = await api.promptTemplates.render(
        renderId,
        Object.fromEntries(
          Object.entries(renderVars).filter(([, v]) => v !== "")
        )
      );
      setRenderOut(out);
    } catch (e) {
      setRenderErr(e);
    } finally {
      setRendering(false);
    }
  }

  const renderTpl = list.data?.find((t) => t.id === renderId) ?? null;

  return (
    <div>
      <PageHeader
        title="Prompt Template Library"
        subtitle="Reusable briefs for the local LLM. system_prompt is stored literally; user_template is variable-substituted with declared variables only — undeclared references are rejected at save time."
      />

      {notice && (
        <div className="mb-4 rounded-md border border-emerald-800 bg-emerald-950/50 px-3 py-2 text-sm text-emerald-200">
          {notice}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-[1fr_1fr]">
        <form onSubmit={save} className="card space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">
            {editing ? `Edit template: ${editing.name}` : "New prompt template"}
          </h2>
          <ErrorBanner error={formErr} />

          <Field label="Name">
            <input
              className="input"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              required
            />
          </Field>

          <div className="grid grid-cols-2 gap-3">
            <Field label="Kind">
              <select
                className="input"
                value={form.kind}
                onChange={(e) =>
                  setForm({ ...form, kind: e.target.value as (typeof KINDS)[number] })
                }
              >
                {KINDS.map((k) => (
                  <option key={k} value={k}>
                    {k}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Default">
              <label className="flex h-[38px] items-center gap-2 text-sm text-slate-300">
                <input
                  type="checkbox"
                  checked={form.is_default}
                  onChange={(e) => setForm({ ...form, is_default: e.target.checked })}
                />
                Preselect in Drafts Studio
              </label>
            </Field>
          </div>

          <Field
            label="Variables"
            hint="Declared up front. Names must match [A-Za-z_][A-Za-z0-9_]*; examples pre-fill the Drafts Studio and the render tester."
          >
            <div className="space-y-2">
              {vars.map((v, i) => (
                <div key={i} className="grid grid-cols-[1fr_1fr_1.3fr_auto] gap-2">
                  <input
                    className="input font-mono text-xs"
                    value={v.name}
                    onChange={(e) => setVar(i, { name: e.target.value })}
                    placeholder="FirstName"
                  />
                  <input
                    className="input text-xs"
                    value={v.example ?? ""}
                    onChange={(e) => setVar(i, { example: e.target.value })}
                    placeholder="example value"
                  />
                  <input
                    className="input text-xs"
                    value={v.description ?? ""}
                    onChange={(e) => setVar(i, { description: e.target.value })}
                    placeholder="description"
                  />
                  <button
                    type="button"
                    className="text-slate-500 hover:text-rose-300"
                    onClick={() => removeVar(i)}
                  >
                    Remove
                  </button>
                </div>
              ))}
              <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={addVar}>
                Add variable
              </button>
            </div>
          </Field>

          <Field
            label="system_prompt"
            hint="Literal instruction to the model — never variable-substituted."
          >
            <textarea
              className="input h-24 font-mono text-xs"
              value={form.system_prompt}
              onChange={(e) => setForm({ ...form, system_prompt: e.target.value })}
              placeholder="You are assisting an AUTHORIZED internal security-awareness phishing simulation…"
            />
          </Field>

          <Field
            label="user_template"
            hint={
              "Go text/template; may only reference declared variables, e.g. " +
              "{{.FirstName}} — the server rejects undeclared references with 400."
            }
          >
            <textarea
              className="input h-32 font-mono text-xs"
              value={form.user_template}
              onChange={(e) => setForm({ ...form, user_template: e.target.value })}
              placeholder={
                "Write a short email about {{.Topic}} addressed to {{.FirstName}}."
              }
              required
            />
          </Field>

          <div className="flex gap-2">
            <button
              className="btn-primary"
              disabled={busy || !canOperate}
              title={canOperate ? undefined : "Operator role required"}
            >
              {busy ? "Saving…" : editing ? "Save changes" : "Create template"}
            </button>
            {editing && (
              <button type="button" className="btn-ghost" onClick={resetForm}>
                Cancel
              </button>
            )}
          </div>
        </form>

        <div>
          <ErrorBanner error={list.error} />
          {list.loading ? (
            <Spinner />
          ) : !list.data || list.data.length === 0 ? (
            <Empty>
              No prompt templates yet. Create one on the left — drafts can then
              be generated from it with per-variable values.
            </Empty>
          ) : (
            <Table
              head={
                <tr>
                  <th className="th">Name</th>
                  <th className="th">Kind</th>
                  <th className="th">Vars</th>
                  <th className="th">Updated</th>
                  <th className="th"></th>
                </tr>
              }
            >
              {list.data.map((t) => (
                <tr key={t.id}>
                  <td className="td font-medium">
                    {t.name}
                    {t.is_default && (
                      <span className="ml-2 rounded bg-indigo-900/60 px-1.5 py-0.5 text-xs text-indigo-200">
                        default
                      </span>
                    )}
                  </td>
                  <td className="td text-slate-400">{t.kind}</td>
                  <td className="td font-mono text-xs text-slate-400">
                    {(t.variables ?? []).length}
                  </td>
                  <td className="td text-slate-400">{timeago(t.updated_at)}</td>
                  <td className="td text-right">
                    <button
                      className="mr-3 text-indigo-300 hover:underline"
                      onClick={() => edit(t)}
                    >
                      Edit
                    </button>
                    <button
                      className="text-slate-500 hover:text-rose-300"
                      disabled={!canOperate}
                      title={canOperate ? undefined : "Operator role required"}
                      onClick={() => remove(t)}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </div>
      </div>

      <div className="card mt-6 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200">Render tester</h2>
        <p className="text-xs text-slate-500">
          Dry-run: renders the user template against its declared examples
          overlaid with the values below and shows the exact prompt the LLM
          would receive — without contacting it.
        </p>
        <ErrorBanner error={renderErr} />
        <div className="grid gap-3 sm:grid-cols-[1fr_auto] sm:items-end">
          <Field label="Template">
            <select
              className="input"
              value={renderId}
              onChange={(e) => pickRender(e.target.value)}
            >
              <option value="">Select a template…</option>
              {(list.data ?? []).map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.kind})
                </option>
              ))}
            </select>
          </Field>
          <button
            type="button"
            className="btn-primary"
            disabled={!renderId || rendering}
            onClick={render}
          >
            {rendering ? "Rendering…" : "Render"}
          </button>
        </div>
        {(renderTpl?.variables ?? []).map((v) => (
          <Field key={v.name} label={v.name} hint={v.description || undefined}>
            <input
              className="input"
              value={renderVars[v.name] ?? ""}
              onChange={(e) =>
                setRenderVars({ ...renderVars, [v.name]: e.target.value })
              }
              placeholder={v.example}
            />
          </Field>
        ))}

        {renderOut && (
          <div className="space-y-3">
            <div>
              <span className="label">Rendered user template</span>
              <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-md border border-ink-700 bg-ink-900 px-3 py-2 font-mono text-xs text-slate-300">
                {renderOut.rendered_user}
              </pre>
            </div>
            <div>
              <span className="label">Full prompt (system + user)</span>
              <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-md border border-ink-700 bg-ink-900 px-3 py-2 font-mono text-xs text-slate-300">
                {renderOut.prompt}
              </pre>
            </div>
            <p className="text-xs text-slate-500">
              kind: {renderOut.kind} · context keys:{" "}
              <span className="font-mono">
                {Object.keys(renderOut.context ?? {}).join(", ") || "—"}
              </span>
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
