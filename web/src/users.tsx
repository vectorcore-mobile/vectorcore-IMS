// The S-CSCF's Users page: a short list, and a dialog with everything known
// about the user clicked.
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { components } from "./scscf.gen";
import { Pill } from "./ui";

type User = components["schemas"]["SCSCFUser"];

async function getUsers(): Promise<User[]> {
  const r = await fetch("/api/v1/registrations");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

async function deregister(pub: string, reject: boolean): Promise<void> {
  const q = new URLSearchParams({ public: pub, reject: String(reject) });
  const r = await fetch(`/api/v1/registrations?${q}`, { method: "DELETE" });
  if (!r.ok) {
    const body = await r.json().catch(() => null);
    throw new Error(body?.detail ?? `Server answered ${r.status}`);
  }
}

// A number can be shared by several SIMs: both identities name one entry.
const keyOf = (u: User) => `${u.private} ${u.public}`;

function left(iso: string, now: number): string {
  const s = Math.round((Date.parse(iso) - now) / 1000);
  if (s <= 0) return "expired";
  if (s < 60) return `in ${s} s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `in ${m} min` : `in ${Math.floor(m / 60)} h ${m % 60} min`;
}

function matches(u: User, text: string): boolean {
  const t = text.trim().toLowerCase();
  return [u.public, u.private, u.user_agent, ...u.associated, ...u.contacts.map((c) => c.uri)].some((v) => v.toLowerCase().includes(t));
}

export function Users({ allowDeregister }: { allowDeregister: boolean }) {
  const { data, error, refetch } = useQuery({ queryKey: ["users"], queryFn: getUsers, refetchInterval: 5000 });
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<User | null>(null);
  if (!data) return error ? <p role="alert">Cannot read the registrations: {error.message}</p> : null;
  const subs = new Set(data.map((u) => u.private)).size;
  const shown = data.filter((u) => matches(u, filter));
  const current = open && data.find((u) => keyOf(u) === keyOf(open));
  return (
    <>
      {error && <p role="alert">Cannot read the registrations: {error.message}. The list may be out of date.</p>}
      {data.length === 0 ? (
        <p>No users are registered.</p>
      ) : (
        <>
          <div className="list-head">
            <span>
              {data.length} registered public {data.length === 1 ? "identity" : "identities"} for {subs}{" "}
              {subs === 1 ? "subscriber" : "subscribers"}
              {filter.trim() && `, ${shown.length} shown`}. Click one for its details.
            </span>
            <input
              type="search"
              aria-label="Search users"
              placeholder="Search number, IMSI, model, contact"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Public identity</th>
                  <th>Private identity</th>
                  <th>Model</th>
                  <th>Contact</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((u) => (
                  <tr
                    key={keyOf(u)}
                    className="clickable"
                    onClick={() => {
                      // Selecting text to copy is not a click on the row.
                      if (!window.getSelection()?.toString()) setOpen(u);
                    }}
                  >
                    <td>
                      <button className="link" aria-haspopup="dialog" onClick={(e) => (e.stopPropagation(), setOpen(u))}>
                        {u.public}
                      </button>
                    </td>
                    <td>{u.private}</td>
                    <td>{u.user_agent || "–"}</td>
                    <td>{u.contacts.length ? u.contacts.map((c) => <div key={c.uri}>{c.uri}</div>) : "–"}</td>
                  </tr>
                ))}
                {shown.length === 0 && (
                  <tr>
                    <td colSpan={4} className="muted">
                      No user matches the search.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
      {open && (
        <UserDialog
          key={keyOf(open)}
          user={current ?? open}
          gone={!current}
          allowDeregister={allowDeregister}
          onChange={refetch}
          onClose={() => setOpen(null)}
        />
      )}
    </>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function UserDialog({
  user,
  gone,
  allowDeregister,
  onChange,
  onClose,
}: {
  user: User;
  gone: boolean;
  allowDeregister: boolean;
  onChange: () => void;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [failed, setFailed] = useState("");
  const [busy, setBusy] = useState(false);
  // showModal keeps the keyboard inside and closes on Esc.
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
  }, []);
  const act = async (reject: boolean) => {
    const what = reject
      ? `Deregister ${user.public} and tell the phone not to register again?`
      : `Deregister ${user.public}? The phone may register again at once.`;
    if (!window.confirm(what)) return;
    setBusy(true);
    try {
      await deregister(user.public, reject);
      setFailed("");
    } catch (e) {
      setFailed(`Cannot deregister ${user.public}: ${(e as Error).message}`);
    }
    setBusy(false);
    onChange();
  };
  const others = user.associated.filter((a) => a !== user.public);
  const now = Date.now();
  return (
    <dialog
      ref={ref}
      className="details"
      aria-labelledby="user-title"
      onClose={onClose}
      // The dialog has no padding, so a press on it itself is on the backdrop.
      onMouseDown={(e) => e.target === e.currentTarget && ref.current?.close()}
    >
      <div className="details-body">
        <header>
          <h1 id="user-title">{user.public}</h1>
          <Pill tone={gone ? "idle" : "ok"}>{gone ? "Not registered" : "Registered"}</Pill>
          <button aria-label="Close" onClick={() => ref.current?.close()}>
            ✕
          </button>
        </header>
        {gone && <p className="muted">This user is no longer registered. Shown is what was known last.</p>}
        {failed && <p role="alert">{failed}</p>}
        <section>
          <h2>Identity</h2>
          <dl>
            <Field label="Public identity">{user.public}</Field>
            <Field label="Private identity">{user.private}</Field>
            <Field label="Other identities">{others.length ? others.map((a) => <div key={a}>{a}</div>) : "–"}</Field>
            <Field label="Model">{user.user_agent || "–"}</Field>
            <Field label="Reg event subscriptions">{user.watches}</Field>
          </dl>
        </section>
        <section>
          <h2>{user.contacts.length > 1 ? `Contacts (${user.contacts.length})` : "Contact"}</h2>
          {user.contacts.length === 0 && <p className="muted">None.</p>}
          {user.contacts.map((c) => (
            <dl key={c.uri}>
              <Field label="Address">{c.uri}</Field>
              <Field label="P-CSCF">{c.pcscf || "–"}</Field>
              <Field label="Expires">
                {new Date(c.expires).toLocaleString()} <span className="muted">({left(c.expires, now)})</span>
              </Field>
            </dl>
          ))}
        </section>
        <section>
          <h2>Application servers</h2>
          {user.servers.length === 0 ? (
            <p className="muted">None.</p>
          ) : (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Priority</th>
                    <th>Server</th>
                    <th>If it fails</th>
                    <th>When not registered</th>
                  </tr>
                </thead>
                <tbody>
                  {user.servers.map((a, i) => (
                    <tr key={`${i} ${a.priority} ${a.name}`}>
                      <td>{a.priority}</td>
                      <td>{a.name}</td>
                      <td>{a.session_terminated ? "Call ends" : "Call goes on"}</td>
                      <td>{a.unregistered ? "Also used" : "Not used"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        {allowDeregister && !gone && (
          <footer>
            <button disabled={busy} onClick={() => act(false)}>
              Deregister
            </button>
            <button disabled={busy} className="danger" onClick={() => act(true)}>
              Reject
            </button>
            <span className="muted">Reject also tells the phone not to register again.</span>
          </footer>
        )}
      </div>
    </dialog>
  );
}
