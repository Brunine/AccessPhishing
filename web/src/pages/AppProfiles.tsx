import { useState } from "react";
import { api, ApiError } from "../api/client";
import type { AppProfile } from "../api/types";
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

// --- YAML rendering --------------------------------------------------------
//
// The console only has the canonical JSON spec (the checksum basis), never the
// original YAML document. The edit form renders spec back to block YAML;
// every string is double-quoted (JSON string escaping is a subset of YAML's
// double-quoted style, including \n and \") so a value's type can never drift
// — "8080" stays a string, 8080 stays a number — and an unmodified round-trip
// through validate + canonicalize reproduces the exact same checksum.

function yamlScalar(v: unknown): string | null {
  switch (typeof v) {
    case "string":
      return JSON.stringify(v);
    case "number":
    case "boolean":
      return String(v);
  }
  return null; // objects, arrays and null render as block/flow collections
}

function isBlock(v: unknown): boolean {
  return v !== null && typeof v === "object";
}

function jsonToYAML(v: unknown, indent: number): string {
  const pad = "  ".repeat(indent);
  const scalar = yamlScalar(v);
  if (scalar !== null) return pad + scalar;
  if (v === null) return pad + "null";
  if (Array.isArray(v)) {
    if (v.length === 0) return pad + "[]";
    return v
      .map((item) => {
        if (isBlock(item)) {
          const inner = jsonToYAML(item, indent + 1);
          const nl = inner.indexOf("\n");
          const rest = nl >= 0 ? inner.slice(nl) : "";
          return `${pad}- ${inner.slice("  ".repeat(indent + 1).length)}${rest}`;
        }
        return `${pad}- ${yamlScalar(item) ?? "null"}`;
      })
      .join("\n");
  }
  const entries = Object.entries(v as Record<string, unknown>);
  if (entries.length === 0) return pad + "{}";
  return entries
    .map(([k, val]) =>
      isBlock(val)
        ? `${pad}${JSON.stringify(k)}:\n${jsonToYAML(val, indent + 1)}`
        : `${pad}${JSON.stringify(k)}: ${yamlScalar(val) ?? "null"}`
    )
    .join("\n");
}

// Violations renders the VALIDATION.md rule failures carried on a rejected
// import/update (400 problem body with a violations array) — every failed
// rule ID in one pass, exactly what the backend returns.
function Violations({ error }: { error: unknown }) {
  const violations = error instanceof ApiError ? error.violations : undefined;
  if (!violations || violations.length === 0) return null;
  return (
    <div className="mb-4 rounded-md border border-rose-800 bg-rose-950/50 px-3 py-2 text-sm text-rose-200">
      <p className="font-semibold">Profile validation failed</p>
      <ul className="mt-1 list-disc space-y-0.5 pl-5 font-mono text-xs">
        {violations.map((v, i) => (
          <li key={i}>
            <span className="text-rose-300">{v.id}</span> ({v.severity}):{" "}
            {v.message}
            {v.path ? ` — ${v.path}` : ""}
          </li>
        ))}
      </ul>
    </div>
  );
}

// ProfileFormError shows the violation list when the API returned one, else
// falls back to the generic banner (which renders nothing for a null error).
function ProfileFormError({ error }: { error: unknown }) {
  if (error instanceof ApiError && error.violations?.length) {
    return <Violations error={error} />;
  }
  return <ErrorBanner error={error} />;
}

const YAML_PLACEHOLDER = `version: 1
metadata:
  name: owa-login
  vendor: Microsoft
  product: "Outlook Web App"
auth:
  login_path: /owa/auth/logon.aspx
  method: form
  fields:
    - selector: "input[name=username]"
      upstream_field: username
      capture: true
    - selector: "input[name=password]"
      upstream_field: password
      capture: true
session:
  success_indicators:
    - type: cookie_set
      name: cadata
  token_locations:
    - type: cookie
      name: cadata
      sensitive: true
`;

export default function AppProfiles() {
  const { data, loading, error, reload } = useAsync(() =>
    api.appProfiles.list()
  );
  const [editing, setEditing] = useState<AppProfile | null>(null);
  const [yaml, setYaml] = useState("");
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<unknown>(null);

  function edit(p: AppProfile) {
    setEditing(p);
    setYaml(jsonToYAML(p.spec, 0));
    setFormErr(null);
  }
  function resetForm() {
    setEditing(null);
    setYaml("");
    setFormErr(null);
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setFormErr(null);
    setBusy(true);
    try {
      // Create goes through the raw text/yaml import; an edit replaces the
      // spec in place via the JSON {spec_yaml} envelope (same version, new
      // checksum — the running proxy serves its frozen snapshot until an
      // explicit reload).
      if (editing) await api.appProfiles.update(editing.id, yaml);
      else await api.appProfiles.importYAML(yaml);
      resetForm();
      reload();
    } catch (e) {
      setFormErr(e);
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string) {
    setFormErr(null);
    try {
      await api.appProfiles.remove(id);
      if (editing?.id === id) resetForm();
      reload();
    } catch (e) {
      setFormErr(e);
    }
  }

  return (
    <div>
      <PageHeader
        title="Application profiles"
        subtitle='M10b "phishlets" — the validated YAML contract an AiTM proxy serves one target login surface from (docs/PROFILES/SCHEMA.md).'
      />

      <div className="grid gap-6 lg:grid-cols-[1fr_1fr]">
        <form onSubmit={save} className="card space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">
            {editing
              ? `Edit profile: ${editing.name} (v${editing.version})`
              : "New profile"}
          </h2>
          <ProfileFormError error={formErr} />
          <Field
            label={editing ? "Profile YAML (spec replaced in place)" : "Profile YAML"}
            hint="Validated against every docs/PROFILES/VALIDATION.md rule; failures list their rule IDs. Updates keep the version and rotate the checksum."
          >
            <textarea
              className="input h-72 font-mono text-xs"
              value={yaml}
              onChange={(e) => setYaml(e.target.value)}
              placeholder={YAML_PLACEHOLDER}
              required
            />
          </Field>
          <div className="flex gap-2">
            <button className="btn-primary" disabled={busy || !yaml.trim()}>
              {busy ? "Saving…" : editing ? "Save changes" : "Create profile"}
            </button>
            {editing && (
              <button type="button" className="btn-ghost" onClick={resetForm}>
                Cancel
              </button>
            )}
          </div>
        </form>

        <div>
          <ErrorBanner error={error} />
          {loading ? (
            <Spinner />
          ) : !data || data.length === 0 ? (
            <Empty>
              No application profiles yet. Paste a profile YAML document to
              create one — one profile per login surface.
            </Empty>
          ) : (
            <Table
              head={
                <tr>
                  <th className="th">Name</th>
                  <th className="th">Version</th>
                  <th className="th">Checksum</th>
                  <th className="th">Updated</th>
                  <th className="th"></th>
                </tr>
              }
            >
              {data.map((p) => (
                <tr key={p.id}>
                  <td className="td font-medium">{p.name}</td>
                  <td className="td text-slate-400">v{p.version}</td>
                  <td className="td font-mono text-xs" title={p.checksum}>
                    <span className="text-slate-400">{p.checksum.slice(0, 12)}…</span>
                  </td>
                  <td className="td text-slate-400">{timeago(p.updated_at)}</td>
                  <td className="td text-right">
                    <button
                      className="mr-3 text-indigo-300 hover:underline"
                      onClick={() => edit(p)}
                    >
                      Edit
                    </button>
                    <button
                      className="text-slate-500 hover:text-rose-300"
                      onClick={() => remove(p.id)}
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
    </div>
  );
}
