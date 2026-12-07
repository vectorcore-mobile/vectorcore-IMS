// The frame and building blocks of every page: a sidebar with this program's
// pages, a header with its state, number tiles, panels, a message-rate chart,
// a neighbour list and a short live log.
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { NavLink } from "react-router";
import type { components } from "./api.gen";

type LogLine = components["schemas"]["LogLine"];

export function since(iso: string, now = Date.now()): string {
  const s = Math.max(0, Math.floor((now - Date.parse(iso)) / 1000));
  const d = Math.floor(s / 86400);
  const h = Math.floor(s / 3600) % 24;
  const m = Math.floor(s / 60) % 60;
  if (d > 0) return `${d} d ${h} h`;
  if (h > 0) return `${h} h ${m} min`;
  return `${m} min`;
}

export const fmt = (n: number) => n.toLocaleString();

export type Tone = "ok" | "warn" | "bad" | "idle";

export function Pill({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={`pill ${tone}`}>{children}</span>;
}

export function Tile({ label, value, note, tone }: { label: string; value: ReactNode; note?: ReactNode; tone?: Tone }) {
  return (
    <div className="tile">
      <div className="tile-label">{label}</div>
      <div className={`tile-value ${tone ?? ""}`}>{value}</div>
      {note !== undefined && <div className="tile-note">{note}</div>}
    </div>
  );
}

export function Panel({ title, aside, children, wide }: { title: string; aside?: ReactNode; children: ReactNode; wide?: boolean }) {
  return (
    <section className={wide ? "panel wide" : "panel"}>
      <div className="panel-head">
        <h2>{title}</h2>
        {aside}
      </div>
      {children}
    </section>
  );
}

export type Neighbour = { name: string; detail?: string; state: string; tone: Tone };

export function Neighbours({ items, empty }: { items: Neighbour[]; empty: string }) {
  if (items.length === 0) return <p className="muted">{empty}</p>;
  return (
    <ul className="neighbours">
      {items.map((n) => (
        <li key={`${n.name} ${n.detail ?? ""}`}>
          <span>
            {n.name} {n.detail && <span className="mono muted">{n.detail}</span>}
          </span>
          <Pill tone={n.tone}>{n.state}</Pill>
        </li>
      ))}
    </ul>
  );
}

// Diameter peer states (RFC 6733 §5.6): only OPEN carries requests.
export const diameterTone = (s: string): Tone => (s === "OPEN" ? "ok" : s === "SUSPECT" || s === "WAIT_CE" || s === "REOPEN" ? "warn" : "bad");

// useRate turns a running total into per-second rates between polls; the
// server keeps no history, so the chart starts empty when the page opens.
// polled is when the total was read: a new sample on every poll, also when
// the total did not change.
export function useRate(total: number | undefined, polled: number, keep = 60): number[] {
  const last = useRef<{ t: number; v: number } | null>(null);
  const [rates, setRates] = useState<number[]>([]);
  useEffect(() => {
    if (total === undefined || !polled) return;
    const now = polled;
    const prev = last.current;
    last.current = { t: now, v: total };
    if (!prev || now <= prev.t) return;
    // A restart resets the totals: skip that interval.
    const r = total >= prev.v ? ((total - prev.v) * 1000) / (now - prev.t) : 0;
    setRates((rs) => [...rs, r].slice(-keep));
  }, [total, polled, keep]);
  return rates;
}

export function RateChart({ rates, label }: { rates: number[]; label: string }) {
  const max = Math.max(1, ...rates);
  const cur = rates.length ? rates[rates.length - 1]! : 0;
  return (
    <div>
      <div className="chart-head">
        <span>{label}</span>
        <span className="mono">
          now {cur.toFixed(1)}/s · peak {max === 1 && cur < 1 ? "0" : max.toFixed(1)}/s
        </span>
      </div>
      {rates.length < 2 ? (
        <p className="muted chart-empty">Collecting: the chart fills as the page stays open.</p>
      ) : (
        <div className="bars" role="img" aria-label={`${label}: now ${cur.toFixed(1)} per second`}>
          {rates.map((r, i) => (
            <div key={i} style={{ height: `${Math.max(2, (r / max) * 100)}%` }} />
          ))}
        </div>
      )}
    </div>
  );
}

async function getLogs(): Promise<LogLine[]> {
  const r = await fetch("/api/v1/logs");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

export const levelClass = (l: string) => l.toLowerCase().replace(/[^a-z].*/, "");

export function LiveLog({ lines = 6 }: { lines?: number }) {
  const { data, error } = useQuery({ queryKey: ["logs"], queryFn: getLogs, refetchInterval: 2000 });
  return (
    <Panel title="Live log" aside={<NavLink to="/logs">All records</NavLink>} wide>
      {error && <p role="alert">Cannot read the logs: {error.message}</p>}
      {data && data.length === 0 && <p className="muted">No records yet.</p>}
      {data && data.length > 0 && (
        <div className="livelog mono">
          {[...data]
            .reverse()
            .slice(0, lines)
            .map((l, i) => (
              <div key={`${l.time}-${i}`}>
                <span className={`lt ${levelClass(l.level)}`}>{new Date(l.time).toLocaleTimeString()}</span>{" "}
                <span className={`lv ${levelClass(l.level)}`}>{l.level}</span> {l.message}
                {l.fields.length > 0 && (
                  <span className="muted"> · {l.fields.map((f) => `${f.key}=${f.value}`).join(" ")}</span>
                )}
              </div>
            ))}
        </div>
      )}
    </Panel>
  );
}

type SettingsBadge = { pending: string[] | null; apply_error?: string };

async function getPending(): Promise<SettingsBadge> {
  const r = await fetch("/api/v1/settings");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

export type Page = { to: string; label: string };

export function Shell({
  role,
  host,
  version,
  pages,
  live,
  children,
}: {
  role: string;
  host?: string;
  version?: string;
  pages: Page[];
  live: boolean | undefined;
  children: ReactNode;
}) {
  // Its own query key: the Settings page keeps its draft under "settings".
  const { data: set } = useQuery({ queryKey: ["settings-badge"], queryFn: getPending, refetchInterval: 15000 });
  const pending = set?.pending?.length ?? 0;
  return (
    <div className="shell">
      <nav className="side" aria-label="Pages">
        <div className="brand">VectorCore {role}</div>
        <div className="host mono">{host ?? ""}</div>
        {pages.map((p) => (
          <NavLink key={p.to} to={p.to} end={p.to === "/"}>
            {p.label}
          </NavLink>
        ))}
        {version && <div className="side-foot muted">{version}</div>}
      </nav>
      <div className="content">
        <div className="badges">
          {set?.apply_error && (
            <NavLink to="/settings" className="pill bad">
              Settings not applied
            </NavLink>
          )}
          {pending > 0 && (
            <NavLink to="/settings" className="pill warn">
              {pending === 1 ? "1 setting waits for a restart" : `${pending} settings wait for a restart`}
            </NavLink>
          )}
          {live !== undefined && <Pill tone={live ? "ok" : "bad"}>{live ? "Live" : "No answer from the server"}</Pill>}
        </div>
        {children}
      </div>
    </div>
  );
}

export function PageHead({ title, sub }: { title: string; sub?: ReactNode }) {
  return (
    <div className="page-head">
      <h1>{title}</h1>
      {sub && <div className="muted">{sub}</div>}
    </div>
  );
}
