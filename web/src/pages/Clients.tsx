import { useState } from "react";
import { api } from "../api/client";
import type { Client, ClientInput, ClientPatch } from "../api/types";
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

// Clients is the M8a surface for first-class, tenant-scoped customer records.
// Engagements reference a client by client_name plus the optional client_id
// link (the server validates that the id resolves inside the caller's
// tenant); deleting a client is refused with 409 while any engagement still
// references it.
export default function Clients() {
  const { isOperator } = useSession();
  const { data, loading, error, reload } = useAsync(() => api.clients.list());

  // create form
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [notes, setNotes] = useState("");
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<unknown>(null);

  // per-row action state + inline editor
  const [editing, setEditing] = useState<Client | null>(null);
  const [editName, setEditName] = useState("");
  const [editEmail, setEditEmail] = useState("");
  const [editNotes, setEditNotes] = useState("");
  const [editBusy, setEditBusy] = useState(false);
  const [editErr, setEditErr] = useState<unknown>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<unknown>(null);
  const [notice, setNotice] = useState("");

  function openEdit(c: Client) {
    setActionErr(null);
    setNotice("");
    setEditing(c);
    setEditName(c.name);
    setEditEmail(c.contact_email ?? "");
    setEditNotes(c.notes ?? "");
  }

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setFormErr(null);
    setBusy(true);
    try {
      const body: ClientInput = {
        name: name.trim(),
        contact_email: email.trim() || null,
        notes: notes.trim() || null,
      };
      await api.clients.create(body);
      setName("");
      setEmail("");
      setNotes("");
      reload();
    } catch (err) {
      setFormErr(err);
    } finally {
      setBusy(false);
    }
  }

  async function saveEdit(e: React.FormEvent) {
    e.preventDefault();
    if (!editing) return;
    setEditErr(null);
    setEditBusy(true);
    try {
      // PATCH is partial; contact_email "" (or whitespace) clears it to null
      // server-side, matching the documented clear semantics.
      const body: ClientPatch = {
        name: editName.trim(),
        contact_email: editEmail.trim(),
        notes: editNotes.trim() || null,
      };
      await api.clients.update(editing.id, body);
      setEditing(null);
      reload();
    } catch (err) {
      setEditErr(err);
    } finally {
      setEditBusy(false);
    }
  }

  async function remove(c: Client) {
    if (
      !window.confirm(
        `Delete client "${c.name}"? This fails with 409 while any engagement still references it.`
      )
    ) {
      return;
    }
    setActionErr(null);
    setNotice("");
    setBusyId(c.id);
    try {
      await api.clients.remove(c.id);
      if (editing?.id === c.id) setEditing(null);
      setNotice(`Client "${c.name}" deleted.`);
      reload();
    } catch (err) {
      setActionErr(err);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div>
      <PageHeader
        title="Clients"
        subtitle="Customer records for engagements (M8a). Creating an engagement can link a client by id; the client name remains the human-facing label."
      />

      {isOperator && (
        <form onSubmit={create} className="card mb-6 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">New client</h2>
          <ErrorBanner error={formErr} />
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Name" hint="Required — unique within your tenant (1..200 chars).">
              <input
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Acme Inc"
                required
              />
            </Field>
            <Field label="Contact email (optional)">
              <input
                className="input"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="ciso@acme.com"
              />
            </Field>
          </div>
          <Field label="Notes (optional)">
            <textarea
              className="input h-16"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Priority customer; RoE signed 2026-11."
            />
          </Field>
          <button className="btn-primary" disabled={busy || !name.trim()}>
            {busy ? "Creating…" : "Create client"}
          </button>
        </form>
      )}

      <ErrorBanner error={actionErr} />
      {notice && (
        <div className="mb-4 rounded-md border border-emerald-800 bg-emerald-950/50 px-3 py-2 text-sm text-emerald-200">
          {notice}
        </div>
      )}

      {editing && (
        <form onSubmit={saveEdit} className="card mb-6 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200">
            Edit client — <span className="font-mono">{editing.name}</span>
          </h2>
          <ErrorBanner error={editErr} />
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Name" hint="Unique within your tenant; a clash returns 409.">
              <input
                className="input"
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
                required
              />
            </Field>
            <Field
              label="Contact email"
              hint="Clear the field to remove the stored value."
            >
              <input
                className="input"
                type="email"
                value={editEmail}
                onChange={(e) => setEditEmail(e.target.value)}
              />
            </Field>
          </div>
          <Field label="Notes">
            <textarea
              className="input h-16"
              value={editNotes}
              onChange={(e) => setEditNotes(e.target.value)}
            />
          </Field>
          <div className="flex gap-2">
            <button className="btn-primary" disabled={editBusy || !editName.trim()}>
              {editBusy ? "Saving…" : "Save changes"}
            </button>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => setEditing(null)}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      <ErrorBanner error={error} />
      {loading ? (
        <Spinner />
      ) : !data || data.length === 0 ? (
        <Empty>
          No clients yet. Clients are optional — engagements can still be
          created with a free-text client name.
        </Empty>
      ) : (
        <Table
          head={
            <tr>
              <th className="th">Name</th>
              <th className="th">Contact email</th>
              <th className="th">Notes</th>
              <th className="th">Created</th>
              <th className="th"></th>
            </tr>
          }
        >
          {data.map((c) => (
            <tr key={c.id}>
              <td className="td font-medium text-slate-200">{c.name}</td>
              <td className="td text-slate-400">{c.contact_email ?? "—"}</td>
              <td className="td max-w-xs truncate text-slate-400">
                {c.notes ?? "—"}
              </td>
              <td className="td text-slate-400">{timeago(c.created_at)}</td>
              <td className="td text-right">
                {isOperator ? (
                  <div className="flex justify-end gap-3">
                    <button
                      className="text-indigo-300 hover:underline"
                      disabled={busyId === c.id}
                      onClick={() => openEdit(c)}
                    >
                      Edit
                    </button>
                    <button
                      className="text-slate-500 hover:text-rose-300"
                      disabled={busyId === c.id}
                      onClick={() => remove(c)}
                    >
                      Delete
                    </button>
                  </div>
                ) : (
                  <span className="text-xs text-slate-500">read-only</span>
                )}
              </td>
            </tr>
          ))}
        </Table>
      )}
      {!isOperator && (
        <p className="mt-3 text-xs text-slate-500">
          You are signed in as a viewer; client management is operator-only.
        </p>
      )}
    </div>
  );
}
