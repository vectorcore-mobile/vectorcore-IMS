// The Settings page: the program's configuration file as a form. The form is
// made from the file's schema, which the program sends with the file.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { components } from "./api.gen";

type View = components["schemas"]["View"];
type Schema = components["schemas"]["Schema"];
type Result = components["schemas"]["Result"];
type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
type Obj = { [k: string]: Json };

async function getSettings(): Promise<View> {
  const r = await fetch("/api/v1/settings");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

// saveSettings returns the result, or throws with each problem the server found.
async function saveSettings(version: string, value: Json): Promise<Result> {
  const r = await fetch("/api/v1/settings", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ version, value }),
  });
  const body = await r.json().catch(() => null);
  if (!r.ok) {
    const details: string[] = (body?.errors ?? []).map((e: { message?: string }) => e.message ?? "");
    throw new SaveError(body?.detail ?? `Server answered ${r.status}`, details.filter((d) => d));
  }
  return body;
}

class SaveError extends Error {
  details: string[];
  constructor(msg: string, details: string[]) {
    super(msg);
    this.details = details;
  }
}

const join = (path: string, k: string | number) => (path === "" ? String(k) : `${path}.${k}`);
const under = (path: string, p: string) => path === p || path.startsWith(p + ".");

function zero(s: Schema): Json {
  if (s.enum?.length) return s.enum[0]!;
  switch (s.kind) {
    case "object":
    case "map":
      return {};
    case "list":
      return [];
    case "bool":
      return false;
    case "int":
    case "uint":
    case "float":
      return 0;
  }
  return "";
}

// A new list item or setting: every field, at its zero or first allowed value.
function newItem(s: Schema): Json {
  if (s.kind !== "object") return zero(s);
  const o: Obj = {};
  for (const f of s.fields ?? []) o[f.name] = newItem(f.schema);
  return o;
}

// The empty value of a select box, shown so that it can be told apart.
const optionLabel = (v: string) => (v === "" ? "(none)" : v);

// diff lists the paths whose values differ, as the server does.
function diff(a: Json | undefined, b: Json | undefined, path: string, out: string[]) {
  const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
  if (isObj(a) && isObj(b)) {
    for (const k of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) diff(a[k], b[k], join(path, k), out);
    return;
  }
  if (Array.isArray(a) && Array.isArray(b) && a.length === b.length) {
    a.forEach((x, i) => diff(x, b[i], join(path, i), out));
    return;
  }
  if (JSON.stringify(a) !== JSON.stringify(b)) out.push(path);
}

function at(v: Json | undefined, path: string): Json | undefined {
  if (path === "") return v;
  for (const p of path.split(".")) {
    if (v === null || typeof v !== "object") return undefined;
    v = Array.isArray(v) ? v[Number(p)] : v[p];
  }
  return v;
}

const show = (v: Json | undefined) => (v === undefined ? "(not set)" : JSON.stringify(v));

type Ctx = { view: View; locked: (p: string) => boolean };

function Badges({ path, ctx }: { path: string; ctx: Ctx }) {
  return (
    <>
      {ctx.view.locked.includes(path) && <span className="badge">read-only</span>}
      {ctx.view.restart.includes(path) && <span className="badge">restart to apply</span>}
      {ctx.view.pending.includes(path) && <span className="badge warn">changed, restart needed</span>}
    </>
  );
}

function Help({ path, ctx }: { path: string; ctx: Ctx }) {
  const c = ctx.view.comments[path];
  return c ? <div className="help">{c}</div> : null;
}

function Editor({ s, v, path, set, ctx }: { s: Schema; v: Json; path: string; set: (v: Json) => void; ctx: Ctx }) {
  const off = ctx.locked(path);
  switch (s.kind) {
    case "object":
      return <ObjectEditor s={s} v={v} path={path} set={set} ctx={ctx} />;
    case "map": {
      const m = (v ?? {}) as Obj;
      const keys = Object.keys(m);
      return (
        <div className="list">
          {keys.map((k) => (
            <div className="row" key={k}>
              <input
                className="key"
                defaultValue={k}
                disabled={off}
                aria-label="key"
                onBlur={(e) => {
                  const nk = e.target.value;
                  if (nk === k || nk === "" || nk in m) return;
                  const out: Obj = {};
                  for (const x of keys) out[x === k ? nk : x] = m[x] ?? null;
                  set(out);
                }}
              />
              <Editor s={s.elem!} v={m[k] ?? null} path={join(path, k)} set={(x) => set({ ...m, [k]: x })} ctx={ctx} />
              {!off && (
                <button
                  type="button"
                  onClick={() => {
                    const out = { ...m };
                    delete out[k];
                    set(out);
                  }}
                >
                  Remove
                </button>
              )}
            </div>
          ))}
          {!off && (
            <button
              type="button"
              onClick={() => {
                const k = window.prompt("Key");
                if (k && !(k in m)) set({ ...m, [k]: newItem(s.elem!) });
              }}
            >
              Add
            </button>
          )}
        </div>
      );
    }
    case "list": {
      const l = (v ?? []) as Json[];
      const block = s.elem!.kind === "object" || s.elem!.kind === "map" || s.elem!.kind === "list";
      return (
        <div className="list">
          {l.map((x, i) => (
            <div className={block ? "item" : "row"} key={i}>
              {block && <div className="item-head">Item {i + 1}</div>}
              <Editor s={s.elem!} v={x} path={join(path, i)} set={(y) => set(l.map((z, j) => (j === i ? y : z)))} ctx={ctx} />
              {!off && (
                <button type="button" onClick={() => set(l.filter((_, j) => j !== i))}>
                  Remove
                </button>
              )}
            </div>
          ))}
          {!off && (
            <button
              type="button"
              onClick={() => {
                // For a list of fixed values, the first one not yet listed.
                const free = s.elem!.enum?.find((e) => !l.includes(e));
                set([...l, free ?? newItem(s.elem!)]);
              }}
            >
              Add
            </button>
          )}
        </div>
      );
    }
    case "bool":
      return <input type="checkbox" checked={v === true} disabled={off} onChange={(e) => set(e.target.checked)} />;
    case "int":
    case "uint":
    case "float":
      return (
        <input
          type="number"
          value={typeof v === "number" ? v : ""}
          step={s.kind === "float" ? "any" : 1}
          min={s.kind === "uint" ? 0 : undefined}
          disabled={off}
          onChange={(e) => set(e.target.value === "" ? 0 : Number(e.target.value))}
        />
      );
  }
  if (s.enum?.length) {
    const cur = typeof v === "string" ? v : "";
    // A value the program would refuse is still shown, so that it is not lost unseen.
    const opts = s.enum.includes(cur) ? s.enum : [...s.enum, cur];
    return (
      <select value={cur} disabled={off} onChange={(e) => set(e.target.value)}>
        {opts.map((o) => (
          <option key={o} value={o}>
            {optionLabel(o)}
            {s.enum!.includes(o) ? "" : " (not allowed)"}
          </option>
        ))}
      </select>
    );
  }
  return (
    <input
      type="text"
      value={typeof v === "string" ? v : ""}
      placeholder={s.kind === "duration" ? "e.g. 30s, 5m" : undefined}
      disabled={off}
      onChange={(e) => set(e.target.value)}
    />
  );
}

function ObjectEditor({ s, v, path, set, ctx }: { s: Schema; v: Json; path: string; set: (v: Json) => void; ctx: Ctx }) {
  const o = (v ?? {}) as Obj;
  const off = ctx.locked(path);
  return (
    <div className="object">
      {(s.fields ?? []).map((f) => {
        const p = join(path, f.name);
        const present = f.name in o && o[f.name] !== null;
        const nested = f.schema.kind === "object" || f.schema.kind === "list" || f.schema.kind === "map";
        const label = (
          <span className="label">
            {f.name}
            <Badges path={p} ctx={ctx} />
          </span>
        );
        if (!present) {
          return (
            <div className="setting absent" key={f.name}>
              {label}
              <span className="muted">not in the file</span>
              {!off && !ctx.locked(p) && (
                <button type="button" onClick={() => set({ ...o, [f.name]: newItem(f.schema) })}>
                  Add
                </button>
              )}
              <Help path={p} ctx={ctx} />
            </div>
          );
        }
        const editor = <Editor s={f.schema} v={o[f.name] ?? null} path={p} set={(x) => set({ ...o, [f.name]: x })} ctx={ctx} />;
        if (nested) {
          return (
            <fieldset key={f.name}>
              <legend>{label}</legend>
              <Help path={p} ctx={ctx} />
              {editor}
            </fieldset>
          );
        }
        return (
          <div className="setting" key={f.name}>
            <label>
              {label}
              {editor}
            </label>
            <Help path={p} ctx={ctx} />
          </div>
        );
      })}
    </div>
  );
}

export function Settings() {
  const qc = useQueryClient();
  const { data: raw, error, refetch } = useQuery({ queryKey: ["settings"], queryFn: getSettings });
  // Lists may be missing from an older server: treat them as empty.
  const data = raw && {
    ...raw,
    locked: raw.locked ?? [],
    restart: raw.restart ?? [],
    pending: raw.pending ?? [],
    comments: raw.comments ?? {},
  };
  const [draft, setDraft] = useState<Json>(null);
  const [review, setReview] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result | null>(null);
  const [problem, setProblem] = useState<{ msg: string; details: string[] } | null>(null);
  useEffect(() => {
    if (raw) setDraft(structuredClone(raw.value as Json));
  }, [raw]);
  if (error) return <p role="alert">Could not read the settings: {String(error)}</p>;
  if (!data || draft === null) return <p>Loading…</p>;
  const ctx: Ctx = { view: data, locked: (p) => data.locked.some((l) => under(p, l)) };
  const changed: string[] = [];
  diff(data.value as Json, draft, "", changed);
  const needRestart = changed.filter((c) => data.restart.some((r) => under(c, r)));

  const save = async () => {
    setBusy(true);
    setProblem(null);
    try {
      const r = await saveSettings(data.version, draft);
      setResult(r);
      setReview(false);
      await refetch();
      qc.invalidateQueries({ queryKey: ["status"] });
    } catch (e) {
      setProblem(e instanceof SaveError ? { msg: e.message, details: e.details } : { msg: String(e), details: [] });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="settings">
      <p className="muted">
        File: <code>{data.path}</code>. Saving keeps the old file as <code>{data.path}.bak</code>, then re-reads the
        file and puts in use what can be without a restart. The program also re-reads it on SIGHUP.
      </p>
      {data.comments[""] && <div className="help file-notes">{data.comments[""]}</div>}
      {data.pending.length > 0 && (
        <p role="alert" className="warn">
          Restart needed: these settings in the file are not in use yet: {data.pending.join(", ")}.
        </p>
      )}
      {data.apply_error && (
        <p role="alert" className="warn">
          The file's settings could not be put in use, the previous ones still are: {data.apply_error}
        </p>
      )}
      {result && (
        <p role="status" className="ok">
          Saved.{" "}
          {(result.changed ?? []).length > 0 ? `In use now: ${result.changed.join(", ")}.` : "Nothing to put in use now."}
          {(result.pending ?? []).length > 0 && ` After a restart: ${result.pending.join(", ")}.`}
          {result.apply_error && ` Not put in use: ${result.apply_error}`}
        </p>
      )}
      {problem && (
        <div role="alert" className="warn">
          {problem.msg}
          {problem.details.length > 0 && (
            <ul>
              {problem.details.map((d) => (
                <li key={d}>{d}</li>
              ))}
            </ul>
          )}
        </div>
      )}
      <div className="actions">
        <button type="button" disabled={changed.length === 0 || busy} onClick={() => setReview(true)}>
          Review {changed.length} change{changed.length === 1 ? "" : "s"}
        </button>
        <button
          type="button"
          disabled={changed.length === 0 || busy}
          onClick={() => {
            setDraft(structuredClone(data.value as Json));
            setReview(false);
            setProblem(null);
          }}
        >
          Discard changes
        </button>
      </div>
      {review && changed.length > 0 && (
        <div className="review">
          <table>
            <thead>
              <tr>
                <th>Setting</th>
                <th>Now</th>
                <th>New</th>
              </tr>
            </thead>
            <tbody>
              {changed.map((c) => (
                <tr key={c}>
                  <td>
                    {c}
                    {data.restart.some((r) => under(c, r)) && <span className="badge">after restart</span>}
                  </td>
                  <td>{show(at(data.value as Json, c))}</td>
                  <td>{show(at(draft, c))}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {needRestart.length > 0 && <p className="muted">Some changes are put in use only by a restart.</p>}
          <button type="button" disabled={busy} onClick={save}>
            {busy ? "Saving…" : "Save"}
          </button>{" "}
          <button type="button" disabled={busy} onClick={() => setReview(false)}>
            Back
          </button>
        </div>
      )}
      <ObjectEditor s={data.schema} v={draft} path="" set={setDraft} ctx={ctx} />
    </div>
  );
}
