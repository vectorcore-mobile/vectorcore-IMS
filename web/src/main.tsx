import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { StrictMode, useEffect, useState, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router";
import type { components } from "./api.gen";
import type { components as icscf } from "./icscf.gen";
import type { components as scscf } from "./scscf.gen";
import type { components as ecscf } from "./ecscf.gen";
import type { components as bgcf } from "./bgcf.gen";
import type { components as ibcf } from "./ibcf.gen";
import { Settings } from "./settings";
import {
  LiveLog,
  Neighbours,
  PageHead,
  Panel,
  Pill,
  RateChart,
  Shell,
  Tile,
  diameterTone,
  fmt,
  levelClass,
  since,
  useRate,
  type Neighbour,
  type Tone,
} from "./ui";
import "./style.css";

type Status = components["schemas"]["Status"];
type ICSCFStatus = icscf["schemas"]["ICSCFStatus"];
// Each program answers /status with its own kind; role tells which.
type SCSCFStatus = scscf["schemas"]["SCSCFStatus"];
type SCSCFUser = scscf["schemas"]["SCSCFUser"];
type SCSCFCall = scscf["schemas"]["SCSCFCall"];
type ECSCFStatus = ecscf["schemas"]["ECSCFStatus"];
type ECSCFCall = ecscf["schemas"]["ECSCFCall"];
type BGCFStatus = bgcf["schemas"]["BGCFStatus"];
type BGCFTarget = bgcf["schemas"]["BGCFTarget"];
type IBCFStatus = ibcf["schemas"]["IBCFStatus"];
type IBCFTarget = ibcf["schemas"]["IBCFTarget"];
type IBCFCall = ibcf["schemas"]["IBCFCall"];
type AnyStatus =
  | (Status & { role: Exclude<Status["role"], "icscf" | "scscf" | "ecscf" | "bgcf" | "ibcf"> })
  | ICSCFStatus
  | SCSCFStatus
  | ECSCFStatus
  | BGCFStatus
  | IBCFStatus;
type Phone = components["schemas"]["Phone"];
type Call = components["schemas"]["Call"];
type LogLine = components["schemas"]["LogLine"];

const roleNames: Record<Status["role"], string> = {
  pcscf: "P-CSCF",
  icscf: "I-CSCF",
  scscf: "S-CSCF",
  ecscf: "E-CSCF",
  bgcf: "BGCF",
  ibcf: "IBCF",
};

async function getStatus(): Promise<AnyStatus> {
  const r = await fetch("/api/v1/status");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

// Polled for now. Live server-sent events arrive with the first page that has
// events to show.
const useStatus = () => useQuery({ queryKey: ["status"], queryFn: getStatus, refetchInterval: 5000 });

// Every counter the program keeps, folded away under the tiles.
function Rows({ rows }: { rows: [string, string | number][] }) {
  return (
    <details className="panel wide counters">
      <summary>All counters</summary>
      <dl>
      {rows.map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
      </dl>
    </details>
  );
}

const sipTotal = (s: { sip: { udp_messages: number; tcp_messages: number } }) => s.sip.udp_messages + s.sip.tcp_messages;

// The chart and neighbour row shared by every overview.
function Health({ rates, neighbours, empty }: { rates: number[]; neighbours: Neighbour[]; empty: string }) {
  return (
    <div className="row2">
      <Panel title="Traffic" wide>
        <RateChart rates={rates} label="SIP messages per second (UDP and TCP)" />
      </Panel>
      <Panel title="Neighbours">
        <Neighbours items={neighbours} empty={empty} />
      </Panel>
    </div>
  );
}

const peers = (d: { name: string; transport: string; state: string }[]): Neighbour[] =>
  d.map((x) => ({ name: `Diameter ${x.name}`, detail: x.transport, state: x.state, tone: diameterTone(x.state) }));

function ICSCFOverview({ s, rates }: { s: ICSCFStatus; rates: number[] }) {
  const rows: [string, string | number][] = [
    ["Version", s.version],
    ["Started", new Date(s.started_at).toLocaleString()],
    ["SIP address", s.sip_listen],
    ["Registrations handled", s.registrations],
    ["Requests to a user (location query)", s.terminating],
    ["Requests passed on", s.passed_on],
    ["Requests refused here", s.rejected],
    ["No S-CSCF had the capabilities", s.no_scscf],
    ["UDP messages", s.sip.udp_messages],
    ["TCP messages", s.sip.tcp_messages],
    ["Messages refused", s.sip.parse_errors],
    ["TCP connections open", s.sip.tcp_open],
    ["TCP connections refused", s.sip.tcp_refused],
    ["Registration queries (UAR)", s.cx.uars],
    ["Location queries (LIR)", s.cx.lirs],
    ["Queries the HSS did not answer", s.cx.no_answer],
    ...s.diameter.map((d): [string, string] => [`Diameter ${d.name} (${d.transport})`, d.state]),
  ];
  return (
    <>
      <PageHead title="I-CSCF overview" sub={`${s.sip_listen} · up ${since(s.started_at)}`} />
      <div className="tiles">
        <Tile label="Registrations handled" value={fmt(s.registrations)} note={`${fmt(s.cx.uars)} HSS queries (UAR)`} />
        <Tile label="Requests to a user" value={fmt(s.terminating)} note={`${fmt(s.cx.lirs)} location queries (LIR)`} />
        <Tile label="Requests passed on" value={fmt(s.passed_on)} note={`${fmt(s.rejected)} refused here`} />
        <Tile
          label="HSS did not answer"
          value={fmt(s.cx.no_answer)}
          tone={s.cx.no_answer > 0 ? "warn" : undefined}
          note={`${fmt(s.no_scscf)} with no S-CSCF for the capabilities`}
        />
      </div>
      <Health rates={rates} neighbours={peers(s.diameter)} empty="No Diameter peers." />
      <Panel title="S-CSCFs, in order of preference" wide>
      <table>
        <thead>
          <tr>
            <th>S-CSCF</th>
            <th>Capabilities</th>
          </tr>
        </thead>
        <tbody>
          {s.scscf.map((x) => (
            <tr key={x.uri}>
              <td>{x.uri}</td>
              <td>{x.capabilities.length ? x.capabilities.join(", ") : "–"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      </Panel>
      <LiveLog />
      <Rows rows={rows} />
    </>
  );
}

function SCSCFOverview({ s, rates }: { s: SCSCFStatus; rates: number[] }) {
  const rows: [string, string | number][] = [
    ["Version", s.version],
    ["Started", new Date(s.started_at).toLocaleString()],
    ["Name", s.name],
    ["SIP address", s.sip_listen],
    ["Subscribers (private identities)", s.subscribers],
    ["Registered public identities", s.registered],
    ["Unregistered users with a profile (services only)", s.unregistered],
    ["Profiles fetched for unregistered users", s.unregistered_profiles],
    ["Registrations restored from the HSS", s.restored],
    ["Reg event subscriptions", s.subscriptions],
    ["REGISTER requests", s.registers],
    ["Challenges sent (401)", s.challenges],
    ["Authentication failures", s.auth_failed],
    ["Other requests refused", s.rejected],
    ["Third-party REGISTER sent", s.third_party],
    ["Third-party REGISTER failed", s.third_party_failed],
    ["Requests sent to application servers", s.as_forwarded],
    ["Application servers that failed (default handling)", s.as_failed],
    ["Reg event SUBSCRIBE received", s.subscribes],
    ["Reg event NOTIFY sent", s.notifies],
    ["Reg event NOTIFY failed", s.notify_failed],
    ["Deregistered by the network (HSS or here)", s.deregistered],
    ["Profiles updated by the HSS", s.profile_updates],
    ["Calls held", s.calls],
    ["Sessions released", s.sessions_released],
    ["P-CSCF restoration", s.restoration],
    ["P-CSCF restorations started", s.restorations],
    ["UDP messages", s.sip.udp_messages],
    ["TCP messages", s.sip.tcp_messages],
    ["Messages refused", s.sip.parse_errors],
    ["TCP connections open", s.sip.tcp_open],
    ["TCP connections refused", s.sip.tcp_refused],
    ["Authentication queries (MAR)", s.cx.mars],
    ["Server assignments (SAR)", s.cx.sars],
    ["Queries the HSS did not answer", s.cx.no_answer],
    ["Deregistrations from the HSS (RTR)", s.cx.rtrs],
    ["Profile pushes from the HSS (PPR)", s.cx.pprs],
    ...s.diameter.map((d): [string, string] => [`Diameter ${d.name} (${d.transport})`, d.state]),
  ];
  return (
    <>
      <PageHead title="S-CSCF overview" sub={`${s.name} · ${s.sip_listen} · up ${since(s.started_at)}`} />
      <div className="tiles">
        <Tile label="Registered identities" value={fmt(s.registered)} note={`${fmt(s.subscribers)} subscribers`} />
        <Tile label="Calls held" value={fmt(s.calls)} note={`${fmt(s.sessions_released)} released by the network`} />
        <Tile
          label="Requests to application servers"
          value={fmt(s.as_forwarded)}
          note={`${fmt(s.as_failed)} failed (default handling)`}
          tone={s.as_failed > 0 ? "warn" : undefined}
        />
        <Tile
          label="Authentication failures"
          value={fmt(s.auth_failed)}
          note={`${fmt(s.challenges)} challenges sent`}
          tone={s.auth_failed > 0 ? "warn" : undefined}
        />
      </div>
      <Health rates={rates} neighbours={peers(s.diameter)} empty="No Diameter peers." />
      <LiveLog />
      <Rows rows={rows} />
    </>
  );
}

function ECSCFOverview({ s, rates }: { s: ECSCFStatus; rates: number[] }) {
  const rows: [string, string | number][] = [
    ["Version", s.version],
    ["Started", new Date(s.started_at).toLocaleString()],
    ["SIP address", s.sip_listen],
    ["Emergency requests routed", s.emergency],
    ["Emergency calls answered", s.answered],
    ["Emergency requests no PSAP accepted", s.failed],
    ["Requests refused here", s.rejected],
    ["Calls held", s.calls],
    ["Calls released here", s.released],
    ["Redirects followed", s.redirects],
    ["LRF (location retrieval)", s.lrf ? "on" : "off"],
    ["Requests sent to the LRF", s.lrf_queries],
    ["LRF redirects used", s.lrf_redirects],
    ["Sent to configured routes instead (LRF)", s.lrf_fallbacks],
    ["UDP messages", s.sip.udp_messages],
    ["TCP messages", s.sip.tcp_messages],
    ["Messages refused", s.sip.parse_errors],
    ["TCP connections open", s.sip.tcp_open],
    ["TCP connections refused", s.sip.tcp_refused],
  ];
  const beats: Neighbour[] = s.heartbeat.map((b) => ({
    name: b.uri,
    state: b.last_sent ? (b.up ? "up" : "not answering") : "not sent yet",
    tone: b.last_sent ? (b.up ? "ok" : "bad") : "idle",
  }));
  return (
    <>
      <PageHead title="E-CSCF overview" sub={`${s.sip_listen} · up ${since(s.started_at)}`} />
      <div className="tiles">
        <Tile label="Emergency calls up" value={fmt(s.calls)} note={`${fmt(s.released)} released here`} />
        <Tile label="Emergency requests routed" value={fmt(s.emergency)} note={`${fmt(s.redirects)} redirects followed`} />
        <Tile label="Answered by a PSAP" value={fmt(s.answered)} />
        <Tile
          label="No PSAP accepted"
          value={fmt(s.failed)}
          tone={s.failed > 0 ? "bad" : undefined}
          note={`${fmt(s.rejected)} refused here`}
        />
      </div>
      <Health rates={rates} neighbours={beats} empty="No heartbeat configured (emergency.heartbeat)." />
      <Panel title="PSAP routes, tried in order" wide>
      <table>
        <thead>
          <tr>
            <th>Service</th>
            <th>PSAPs</th>
          </tr>
        </thead>
        <tbody>
          {s.routes.map((r) => (
            <tr key={r.urn}>
              <td>{r.urn}</td>
              <td>
                {r.targets.map((t) => (
                  <div key={t}>{t}</div>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </Panel>
      {s.heartbeat.length > 0 && (
        <Panel title="Heartbeat (OPTIONS)" wide>
          <table>
            <thead>
              <tr>
                <th>Next hop</th>
                <th>State</th>
                <th>Answer</th>
                <th>Last answered</th>
              </tr>
            </thead>
            <tbody>
              {s.heartbeat.map((b) => (
                <tr key={b.uri}>
                  <td>{b.uri}</td>
                  <td>{b.last_sent ? (b.up ? "up" : "not answering") : "not sent yet"}</td>
                  <td>{b.code || ""}</td>
                  <td>{b.last_ok ? new Date(b.last_ok).toLocaleString() : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}
      <LiveLog />
      <Rows rows={rows} />
    </>
  );
}

// An exit's state, from its counters: the BGCF does not probe exits.
function exitState(t: BGCFTarget): { state: string; tone: Tone } {
  if (t.tried === 0) return { state: "not used yet", tone: "idle" };
  if (t.last_failure_at && t.failed > 0) {
    const ok = t.answered + t.rejected;
    return { state: `given up ${since(t.last_failure_at)} ago`, tone: ok > 0 ? "warn" : "bad" };
  }
  return { state: "answering", tone: "ok" };
}

function BGCFOverview({ s, rates }: { s: BGCFStatus; rates: number[] }) {
  const rows: [string, string | number][] = [
    ["Version", s.version],
    ["Started", new Date(s.started_at).toLocaleString()],
    ["SIP address", s.sip_listen],
    ["Requests received", s.requests],
    ["Requests sent to an exit", s.routed],
    ["Requests refused here", s.refused],
    ["Exits given up", s.given_up],
    ["Numbers in local format go to", s.local_numbers || "refused (404)"],
    ["UDP messages", s.sip.udp_messages],
    ["TCP messages", s.sip.tcp_messages],
    ["Messages refused", s.sip.parse_errors],
    ["TCP connections open", s.sip.tcp_open],
    ["TCP connections refused", s.sip.tcp_refused],
  ];
  const seen = new Set<string>();
  const exits: Neighbour[] = [];
  for (const r of s.routes)
    for (const t of r.targets) {
      if (seen.has(t.uri)) continue;
      seen.add(t.uri);
      exits.push({ name: t.uri, ...exitState(t) });
    }
  return (
    <>
      <PageHead title="BGCF overview" sub={`${s.sip_listen} · up ${since(s.started_at)}`} />
      <div className="tiles">
        <Tile label="Requests received" value={fmt(s.requests)} />
        <Tile label="Sent to an exit" value={fmt(s.routed)} note={`${s.routes.length} routes`} />
        <Tile label="Refused here" value={fmt(s.refused)} tone={s.refused > 0 ? "warn" : undefined} note="no route, untrusted sender..." />
        <Tile label="Exits given up" value={fmt(s.given_up)} tone={s.given_up > 0 ? "bad" : undefined} note="next exit tried" />
      </div>
      <Health rates={rates} neighbours={exits} empty="No routes configured (routing.routes)." />
      <LiveLog />
      <Rows rows={rows} />
    </>
  );
}

function BGCFRoutes({ s }: { s: BGCFStatus }) {
  if (s.routes.length === 0) return <p>No routes configured (routing.routes): every number is refused with 404.</p>;
  return (
    <>
      <p>
        Tried from the top; the first pattern that matches the number (or its ported-to routing number) is used, and its
        exits are tried in order. A number no route matches is refused with 404.
      </p>
      <table>
        <thead>
          <tr>
            <th>Route</th>
            <th>Routed</th>
            <th>Exit</th>
            <th>Tried</th>
            <th>Answered (2xx)</th>
            <th>Other answers</th>
            <th>Given up</th>
            <th>Last given up</th>
          </tr>
        </thead>
        <tbody>
          {s.routes.map((r) =>
            r.targets.map((t, i) => (
              <tr key={`${r.match} ${i}`}>
                {i === 0 && (
                  <>
                    <td rowSpan={r.targets.length}>
                      <code>{r.match}</code>
                    </td>
                    <td rowSpan={r.targets.length}>{fmt(r.tried)}</td>
                  </>
                )}
                <td>
                  {t.uri}
                  {t.bgcf && <> <Pill tone="idle">BGCF</Pill></>}
                </td>
                <td>{fmt(t.tried)}</td>
                <td>{fmt(t.answered)}</td>
                <td>{fmt(t.rejected)}</td>
                <td>{t.failed > 0 ? <Pill tone="bad">{fmt(t.failed)}</Pill> : 0}</td>
                <td>{t.last_failure_at ? `${new Date(t.last_failure_at).toLocaleString()}: ${t.last_failure}` : ""}</td>
              </tr>
            )),
          )}
        </tbody>
      </table>
    </>
  );
}

function IBCFOverview({ s, rates }: { s: IBCFStatus; rates: number[] }) {
  const rows: [string, string | number][] = [
    ["Version", s.version],
    ["Started", new Date(s.started_at).toLocaleString()],
    ["Inside address", s.sip_listen],
    ["Outside address", s.outside_listen],
    ["Requests received", s.requests],
    ["Requests refused here", s.refused],
    ["Calls in progress", s.calls],
    ["rtpengine", s.rtpengine.enabled ? `on, ${s.rtpengine.calls} calls` : "off: media goes end to end"],
    ["Inside UDP / TCP messages", `${s.sip.udp_messages} / ${s.sip.tcp_messages}`],
    ["Outside UDP / TCP messages", `${s.outside.udp_messages} / ${s.outside.tcp_messages}`],
    ["Messages refused (inside / outside)", `${s.sip.parse_errors} / ${s.outside.parse_errors}`],
  ];
  const pool: Neighbour[] = [...s.icscf, ...s.ecscf].map((t) => ({ name: t.uri, ...poolState(t) }));
  for (const v of s.rtpengine.servers)
    pool.push({ name: `rtpengine ${v.address}`, state: v.state, tone: v.state === "up" ? "ok" : v.state === "down" ? "bad" : "idle" });
  const failed = [...s.icscf, ...s.ecscf].reduce((n, t) => n + t.failed, 0);
  return (
    <>
      <PageHead title="IBCF overview" sub={`inside ${s.sip_listen} · outside ${s.outside_listen} · up ${since(s.started_at)}`} />
      <div className="tiles">
        <Tile label="Calls in progress" value={fmt(s.calls)} note={`${s.peers.length} peers`} />
        <Tile label="Requests received" value={fmt(s.requests)} />
        <Tile label="Refused here" value={fmt(s.refused)} tone={s.refused > 0 ? "warn" : undefined} note="unknown source, no peer..." />
        <Tile label="Inside servers given up" value={fmt(failed)} tone={failed > 0 ? "bad" : undefined} note="next one tried" />
      </div>
      <Health rates={rates} neighbours={pool} empty="No I-CSCF configured (inbound.icscf)." />
      <LiveLog />
      <Rows rows={rows} />
    </>
  );
}

// A pool entry's state, from its counters: the IBCF does not probe them.
function poolState(t: IBCFTarget): { state: string; tone: Tone } {
  if (t.tried === 0) return { state: "not used yet", tone: "idle" };
  if (t.last_failure_at && t.failed > 0) {
    const ok = t.answered + t.rejected;
    return { state: `given up ${since(t.last_failure_at)} ago`, tone: ok > 0 ? "warn" : "bad" };
  }
  return { state: "answering", tone: "ok" };
}

function IBCFPeers({ s }: { s: IBCFStatus }) {
  const pool = (title: string, list: IBCFTarget[], empty: string) => (
    <Panel title={title} wide>
      {list.length === 0 ? (
        <p>{empty}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Server</th>
              <th>Tried</th>
              <th>Answered (2xx)</th>
              <th>Other answers</th>
              <th>Given up</th>
              <th>Last given up</th>
            </tr>
          </thead>
          <tbody>
            {list.map((t) => (
              <tr key={t.uri}>
                <td>{t.uri}</td>
                <td>{fmt(t.tried)}</td>
                <td>{fmt(t.answered)}</td>
                <td>{fmt(t.rejected)}</td>
                <td>{t.failed > 0 ? <Pill tone="bad">{fmt(t.failed)}</Pill> : 0}</td>
                <td>{t.last_failure_at ? `${new Date(t.last_failure_at).toLocaleString()}: ${t.last_failure}` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  );
  return (
    <>
      <p>
        A request from one of a peer's addresses is that peer's; anything else on the outside is refused with 403. Calls
        to a peer come from a BGCF with the peer's URI under ours in the Route.
      </p>
      {s.peers.length === 0 ? (
        <p>No peers configured (peers).</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Peer</th>
              <th>URI</th>
              <th>Addresses</th>
              <th>Trust</th>
              <th>Calls in</th>
              <th>Calls out</th>
              <th>Active</th>
              <th>Refused</th>
              <th>Last refused</th>
            </tr>
          </thead>
          <tbody>
            {s.peers.map((p) => (
              <tr key={p.name}>
                <td>
                  {p.name}
                  {p.emergency && <> <Pill tone="warn">emergency</Pill></>}
                  {p.auth && <> <Pill tone="idle">auth</Pill></>}
                  {p.refer && <> <Pill tone="idle">REFER</Pill></>}
                  {p.subscribe && <> <Pill tone="idle">SUBSCRIBE</Pill></>}
                  {p.registration && (
                    <div title={p.registration.reason ?? ""}>
                      {p.registration.valid ? <Pill tone="ok">registered</Pill> : <Pill tone="warn">not registered</Pill>}{" "}
                      {p.registration.state === "failed" && p.registration.reason}
                      {p.registration.until && p.registration.valid && ` until ${new Date(p.registration.until).toLocaleTimeString()}`}
                    </div>
                  )}
                </td>
                <td>{p.uri}</td>
                <td>
                  {p.addresses.map((a) => (
                    <div key={a}>{a}</div>
                  ))}
                </td>
                <td>{p.trusted ? <Pill tone="ok">trusted</Pill> : <Pill tone="idle">screened</Pill>}</td>
                <td>{fmt(p.in)}</td>
                <td>{fmt(p.out)}</td>
                <td>{fmt(p.active)}</td>
                <td>{p.refused > 0 ? <Pill tone="warn">{fmt(p.refused)}</Pill> : 0}</td>
                <td>{p.last_refusal_at ? `${new Date(p.last_refusal_at).toLocaleString()}: ${p.last_refusal}` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {pool("Calls from peers go to (I-CSCFs, in order)", s.icscf, "None configured.")}
      {pool("Emergency calls from peers go to (E-CSCFs, in order)", s.ecscf, "None configured: emergency calls from peers are refused.")}
    </>
  );
}

async function getIBCFCalls(): Promise<IBCFCall[]> {
  const r = await fetch("/api/v1/calls");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

function IBCFCalls() {
  const { data, error, refetch } = useQuery({ queryKey: ["ibcfcalls"], queryFn: getIBCFCalls, refetchInterval: 2000 });
  const [failed, setFailed] = useState("");
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  const release = async (c: IBCFCall) => {
    if (!window.confirm(`End the call from ${c.from}? Both sides get a BYE (or the caller 480 if not answered).`)) return;
    try {
      await releaseCall(c.id);
      setFailed("");
    } catch (e) {
      setFailed(`Cannot release the call: ${(e as Error).message}`);
    }
    refetch();
  };
  if (error) return <p role="alert">Cannot read the calls: {error.message}</p>;
  if (!data) return null;
  if (data.length === 0) return <p>No calls.</p>;
  return (
    <>
      <p>{data.length === 1 ? "1 call." : `${data.length} calls.`}</p>
      {failed && <p role="alert">{failed}</p>}
      <table>
        <thead>
          <tr>
            <th>Peer</th>
            <th>Direction</th>
            <th>From</th>
            <th>To</th>
            <th>Started</th>
            <th>Talk time</th>
            <th>Call-ID</th>
            <th>Release</th>
          </tr>
        </thead>
        <tbody>
          {data.map((c) => (
            <tr key={c.id}>
              <td>{c.peer}</td>
              <td>{c.from_peer ? "in from the peer" : "out to the peer"}</td>
              <td>{c.from}</td>
              <td>{c.to}</td>
              <td>{new Date(c.started).toLocaleTimeString()}</td>
              <td>{c.answered ? duration(now - Date.parse(c.answered)) : "ringing"}</td>
              <td>
                <code>{c.call_id}</code>
              </td>
              <td>
                <button onClick={() => release(c)}>Release</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

async function getEmergencyCalls(): Promise<ECSCFCall[]> {
  const r = await fetch("/api/v1/calls");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

async function releaseCall(id: string): Promise<void> {
  const r = await fetch(`/api/v1/calls?${new URLSearchParams({ id })}`, { method: "DELETE" });
  if (!r.ok) {
    const body = await r.json().catch(() => null);
    throw new Error(body?.detail ?? `Server answered ${r.status}`);
  }
}

function EmergencyCalls({ allowRelease }: { allowRelease: boolean }) {
  const { data, error, refetch } = useQuery({ queryKey: ["ecalls"], queryFn: getEmergencyCalls, refetchInterval: 2000 });
  const [failed, setFailed] = useState("");
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  const release = async (c: ECSCFCall) => {
    if (!window.confirm(`End the emergency call from ${c.from}? Both sides get a BYE.`)) return;
    try {
      await releaseCall(c.id);
      setFailed("");
    } catch (e) {
      setFailed(`Cannot release the call: ${(e as Error).message}`);
    }
    refetch();
  };
  if (error) return <p role="alert">Cannot read the calls: {error.message}</p>;
  if (!data) return null;
  if (data.length === 0) return <p>No emergency calls.</p>;
  return (
    <>
      <p>{data.length === 1 ? "1 emergency call." : `${data.length} emergency calls.`}</p>
      {failed && <p role="alert">{failed}</p>}
      <table>
        <thead>
          <tr>
            <th>Caller</th>
            <th>Service</th>
            <th>Answered by</th>
            <th>Answered</th>
            <th>Talk time</th>
            <th>State</th>
            <th>Call-ID</th>
            {allowRelease && <th>Release</th>}
          </tr>
        </thead>
        <tbody>
          {data.map((c) => (
            <tr key={c.id}>
              <td>{c.from}</td>
              <td>{c.urn}</td>
              <td>{c.psap || "–"}</td>
              <td>{new Date(c.started).toLocaleTimeString()}</td>
              <td>{duration(now - Date.parse(c.started))}</td>
              <td>{c.released ? "Being released" : "Up"}</td>
              <td>
                <code>{c.call_id}</code>
              </td>
              {allowRelease && (
                <td>
                  <button disabled={c.released} onClick={() => release(c)}>
                    Release
                  </button>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

async function deregister(pub: string, reject: boolean): Promise<void> {
  const q = new URLSearchParams({ public: pub, reject: String(reject) });
  const r = await fetch(`/api/v1/registrations?${q}`, { method: "DELETE" });
  if (!r.ok) {
    const body = await r.json().catch(() => null);
    throw new Error(body?.detail ?? `Server answered ${r.status}`);
  }
}

async function getUsers(): Promise<SCSCFUser[]> {
  const r = await fetch("/api/v1/registrations");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

function Users({ allowDeregister }: { allowDeregister: boolean }) {
  const { data, error, refetch } = useQuery({ queryKey: ["users"], queryFn: getUsers, refetchInterval: 5000 });
  const [failed, setFailed] = useState("");
  const act = async (pub: string, reject: boolean) => {
    const what = reject
      ? `Deregister ${pub} and tell the phone not to register again?`
      : `Deregister ${pub}? The phone may register again at once.`;
    if (!window.confirm(what)) return;
    try {
      await deregister(pub, reject);
      setFailed("");
    } catch (e) {
      setFailed(`Cannot deregister ${pub}: ${(e as Error).message}`);
    }
    refetch();
  };
  if (error) return <p role="alert">Cannot read the registrations: {error.message}</p>;
  if (!data) return null;
  if (data.length === 0) return <p>No users are registered.</p>;
  const subs = new Set(data.map((u) => u.private)).size;
  return (
    <>
      <p>
        {data.length} registered public identities for {subs} {subs === 1 ? "subscriber" : "subscribers"}.
      </p>
      {failed && <p role="alert">{failed}</p>}
      <table>
        <thead>
          <tr>
            <th>Public identity</th>
            <th>Private identity</th>
            <th>Model</th>
            <th>Contact</th>
            <th>P-CSCF</th>
            <th>Expires</th>
            <th>Application servers</th>
            <th>Reg event</th>
            {allowDeregister && <th>Deregister</th>}
          </tr>
        </thead>
        <tbody>
          {data.map((u) => (
            <tr key={`${u.private} ${u.public}`}>
              <td>{u.public}</td>
              <td>{u.private}</td>
              <td>{u.user_agent || "–"}</td>
              <td>{u.contacts.length ? u.contacts.map((c) => <div key={c.uri}>{c.uri}</div>) : "–"}</td>
              <td>{u.contacts.length ? u.contacts.map((c) => <div key={c.uri}>{c.pcscf || "–"}</div>) : "–"}</td>
              <td>
                {u.contacts.length
                  ? u.contacts.map((c) => <div key={c.uri}>{new Date(c.expires).toLocaleTimeString()}</div>)
                  : "–"}
              </td>
              <td>
                {u.servers.length
                  ? u.servers.map((a) => (
                      <div key={`${a.priority} ${a.name}`}>
                        {a.priority}: {a.name}
                        {a.session_terminated ? " (terminate on failure)" : ""}
                        {a.unregistered ? " (also unregistered)" : ""}
                      </div>
                    ))
                  : "–"}
              </td>
              <td>{u.watches}</td>
              {allowDeregister && (
                <td>
                  <button onClick={() => act(u.public, false)}>Deregister</button>{" "}
                  <button onClick={() => act(u.public, true)}>Reject</button>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

// policyNote names the policy sessions open: Rx (PCRF) and N5 (PCF).
function policyNote(s: Status): string {
  const parts = [s.rx.enabled ? `${fmt(s.rx.sessions)} Rx` : "", s.n5.enabled ? `${fmt(s.n5.sessions)} N5` : ""].filter(Boolean);
  return parts.length ? `${parts.join(" · ")} sessions` : "Rx and N5 off";
}

function Overview({ s, rates }: { s: Status; rates: number[] }) {
  const rows: [string, string | number][] = [
    ["Version", s.version],
    ["Started", new Date(s.started_at).toLocaleString()],
    ["SIP address", s.sip_listen],
    ["Registered phones", s.registrations],
    ["Calls and subscriptions", s.dialogs],
    ["Requests from unregistered sources", s.discarded],
    ["UDP messages", s.sip.udp_messages],
    ["TCP messages", s.sip.tcp_messages],
    ["Messages refused", s.sip.parse_errors],
    ["TCP connections open", s.sip.tcp_open],
    ["TCP connections refused", s.sip.tcp_refused],
    ["IPsec", s.ipsec_enabled ? "on" : "off"],
    ...(s.ipsec_enabled ? ([["IPsec sessions", s.ipsec_sets]] as [string, number][]) : []),
    ["Rx", s.rx.enabled ? "on" : "off"],
    ...(s.rx.enabled
      ? ([
          ["Rx sessions", s.rx.sessions],
          ["Rx requests", s.rx.requests],
          ["Rx refused", s.rx.refused],
          ["Rx without a decision", s.rx.no_answer],
          ["Rx aborted by the PCRF", s.rx.aborts],
          ["Rx not closed at the PCRF", s.rx.terminate_failed],
        ] as [string, string | number][])
      : []),
    ["N5 (VoNR)", s.n5.enabled ? "on" : "off"],
    ...(s.n5.enabled
      ? ([
          ["N5 PCF", s.n5.pcf || "found by the SCP"],
          ["N5 SCP", s.n5.scp || "none (straight to the PCF)"],
          ["N5 sessions", s.n5.sessions],
          ["N5 requests", s.n5.requests],
          ["N5 refused", s.n5.refused],
          ["N5 without a decision", s.n5.no_answer],
          ["N5 ended by the PCF", s.n5.terminations],
          ["N5 not deleted at the PCF", s.n5.delete_failed],
        ] as [string, string | number][])
      : []),
    ["rtpengine", s.rtpengine.enabled ? "on" : "off"],
    ...(s.rtpengine.enabled
      ? ([
          ["Calls at rtpengine", s.rtpengine.calls],
          ["rtpengine failures", s.rtpengine.failed],
          ["Calls not deleted at rtpengine", s.rtpengine.delete_failed],
        ] as [string, number][])
      : []),
    ...s.rtpengine.servers.map((r): [string, string] => [`rtpengine ${r.address}`, r.state]),
    ...s.rtpengine.servers.flatMap((r) => r.codecs.map((c): [string, string] => [`rtpengine ${r.address} ${c.name}`, c.state])),
    ...s.diameter.map((d): [string, string] => [`Diameter ${d.name} (${d.transport})`, d.state]),
  ];
  const near: Neighbour[] = [
    ...s.rtpengine.servers.map(
      (r): Neighbour => ({ name: "rtpengine", detail: r.address, state: r.state, tone: r.state === "up" ? "ok" : r.state === "down" ? "bad" : "idle" }),
    ),
    ...(s.rx.enabled ? peers(s.diameter) : []),
    // HTTP/2 keeps no peer state: the PCF is shown with what its answers say.
    ...(s.n5.enabled
      ? [
          {
            name: "PCF (N5)",
            detail: s.n5.scp ? `via SCP ${s.n5.scp}` : s.n5.pcf,
            state: s.n5.requests === 0 ? "no requests yet" : s.n5.no_answer > 0 ? `${fmt(s.n5.no_answer)} without a decision` : "answering",
            tone: (s.n5.requests === 0 ? "idle" : s.n5.no_answer > 0 ? "warn" : "ok") as Tone,
          },
        ]
      : []),
  ];
  return (
    <>
      <PageHead title="P-CSCF overview" sub={`${s.sip_listen} · up ${since(s.started_at)}`} />
      <div className="tiles">
        <Tile label="Registered phones" value={fmt(s.registrations)} note={`${fmt(s.discarded)} requests from unregistered sources`} />
        <Tile label="Calls and subscriptions" value={fmt(s.dialogs)} note={policyNote(s)} />
        <Tile
          label="IPsec sessions"
          value={s.ipsec_enabled ? fmt(s.ipsec_sets) : "off"}
          note={s.ipsec_enabled ? `of ${fmt(s.registrations)} phones` : "ipsec.enabled is false"}
        />
        <Tile
          label="Flood bans"
          value={fmt(s.flood.bans)}
          tone={s.flood.bans > 0 ? "bad" : undefined}
          note={`${fmt(s.flood.dropped)} requests dropped`}
        />
      </div>
      <Health rates={rates} neighbours={near} empty="rtpengine, Rx and N5 are off." />
      <LiveLog />
      <Rows rows={rows} />
    </>
  );
}

async function getPhones(): Promise<Phone[]> {
  const r = await fetch("/api/v1/registrations");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

function Phones() {
  const { data, error } = useQuery({ queryKey: ["phones"], queryFn: getPhones, refetchInterval: 5000 });
  if (error) return <p role="alert">Cannot read the phones: {error.message}</p>;
  if (!data) return null;
  if (data.length === 0) return <p>No phones are registered.</p>;
  return (
    <>
      <p>
        {data.filter((p) => p.ipsec).length} of {data.length} phones use IPsec.
      </p>
      <table>
        <thead>
          <tr>
            <th>Number</th>
            <th>Model</th>
            <th>Address</th>
            <th>IPsec</th>
            <th>Integrity</th>
            <th>Encryption</th>
            <th>Phone ports</th>
            <th>Our ports</th>
            <th>Network</th>
            <th>Expires</th>
          </tr>
        </thead>
        <tbody>
          {data.map((p) => (
            <tr key={p.registration}>
              <td>{p.number || "–"}</td>
              <td>{p.model || "–"}</td>
              <td>{p.address}</td>
              <td>
                <Pill tone={p.ipsec ? "ok" : "idle"}>{p.ipsec ? "Yes" : "No"}</Pill>
              </td>
              <td>{p.ipsec_session?.integrity ?? "–"}</td>
              <td>{p.ipsec_session?.encryption ?? "–"}</td>
              <td>{p.ipsec_session ? `${p.ipsec_session.phone_client_port} / ${p.ipsec_session.phone_server_port}` : "–"}</td>
              <td>{p.ipsec_session ? `${p.ipsec_session.our_client_port} / ${p.ipsec_session.our_server_port}` : "–"}</td>
              <td>{p.network.toUpperCase()}</td>
              <td>{p.signed_off ? "Signed off" : new Date(p.expires).toLocaleTimeString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

async function getCalls(): Promise<{ calls: Call[]; skew: number }> {
  const r = await fetch("/api/v1/calls");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  // The browser's clock may differ from the server's.
  const server = Date.parse(r.headers.get("Date") ?? "");
  return { calls: await r.json(), skew: Number.isNaN(server) ? 0 : server - Date.now() };
}

function duration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const two = (n: number) => String(n).padStart(2, "0");
  return `${Math.floor(s / 3600)}:${two(Math.floor(s / 60) % 60)}:${two(s % 60)}`;
}

function codec(c: Call): string {
  if (!c.phone_codec) return "–";
  return c.transcoded ? `${c.phone_codec} (phone) ↔ ${c.far_codec} (other side)` : c.phone_codec;
}

function Calls() {
  const { data, error } = useQuery({ queryKey: ["calls"], queryFn: getCalls, refetchInterval: 2000 });
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  if (error) return <p role="alert">Cannot read the calls: {error.message}</p>;
  if (!data) return null;
  const { calls, skew } = data;
  if (calls.length === 0) return <p>No active calls.</p>;
  return (
    <>
      <p>{calls.length === 1 ? "1 active call." : `${calls.length} active calls.`}</p>
      <table>
        <thead>
          <tr>
            <th>Phone</th>
            <th>Direction</th>
            <th>Other side</th>
            <th>State</th>
            <th>Started</th>
            <th>Talk time</th>
            <th>Codec</th>
            <th>Transcoded</th>
            <th>rtpengine</th>
          </tr>
        </thead>
        <tbody>
          {calls.map((c) => (
            <tr key={c.id}>
              <td>{c.number || "–"}</td>
              <td>{c.direction === "outgoing" ? "Out" : "In"}</td>
              <td>{c.withheld ? "Withheld" : c.far || "–"}</td>
              <td>{c.state === "answered" ? "Answered" : "Setting up"}</td>
              <td>{new Date(c.started).toLocaleTimeString()}</td>
              <td>{c.answered ? duration(now + skew - Date.parse(c.answered)) : "–"}</td>
              <td>{codec(c)}</td>
              <td>
                <Pill tone={c.transcoded ? "warn" : "idle"}>{c.transcoded ? "Yes" : "No"}</Pill>
              </td>
              <td>
                <Pill tone={c.rtpengine ? "ok" : "idle"}>{c.rtpengine ? "Yes" : "No"}</Pill>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

async function getSCSCFCalls(): Promise<{ calls: SCSCFCall[]; skew: number }> {
  const r = await fetch("/api/v1/calls");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  const server = Date.parse(r.headers.get("Date") ?? "");
  return { calls: await r.json(), skew: Number.isNaN(server) ? 0 : server - Date.now() };
}

// A call between two of our users is listed twice: once for the caller
// (Out) and once for the callee (In), as the S-CSCF serves each of them.
function SCSCFCalls() {
  const { data, error } = useQuery({ queryKey: ["scalls"], queryFn: getSCSCFCalls, refetchInterval: 2000 });
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  if (error) return <p role="alert">Cannot read the calls: {error.message}</p>;
  if (!data) return null;
  const { calls, skew } = data;
  if (calls.length === 0) return <p>No active calls.</p>;
  return (
    <>
      <p>
        {calls.length === 1 ? "1 active call." : `${calls.length} active calls.`} Answered calls only; a call between two of
        our users shows once for each.
      </p>
      <table>
        <thead>
          <tr>
            <th>User</th>
            <th>Direction</th>
            <th>Other side</th>
            <th>Started</th>
            <th>Talk time</th>
            <th>Call-ID</th>
          </tr>
        </thead>
        <tbody>
          {calls.map((c) => (
            <tr key={c.id}>
              <td>{c.user || "–"}</td>
              <td>{c.direction === "outgoing" ? "Out" : "In"}</td>
              <td>{c.withheld ? "Withheld" : c.far || "–"}</td>
              <td>{new Date(c.started).toLocaleTimeString()}</td>
              <td>{duration(now + skew - Date.parse(c.answered))}</td>
              <td>
                {c.call_ids.map((id) => (
                  <div key={id}>
                    <code>{id}</code>
                  </div>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

async function getLogs(): Promise<LogLine[]> {
  const r = await fetch("/api/v1/logs");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

function Logs() {
  const [paused, setPaused] = useState(false);
  const { data, error } = useQuery({ queryKey: ["logs"], queryFn: getLogs, refetchInterval: paused ? false : 2000 });
  if (error) return <p role="alert">Cannot read the logs: {error.message}</p>;
  if (!data) return null;
  const lines = [...data].reverse(); // newest first
  return (
    <>
      <p>
        {paused ? "Paused." : "Updates every 2 seconds."} The {data.length} most recent records, newest first.{" "}
        <button onClick={() => setPaused(!paused)}>{paused ? "Resume" : "Pause"}</button>
      </p>
      {lines.length === 0 ? (
        <p>No records yet.</p>
      ) : (
        <table className="logs">
          <thead>
            <tr>
              <th>Time</th>
              <th>Level</th>
              <th>Message</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {lines.map((l, i) => (
              <tr key={`${l.time}-${data.length - i}`}>
                <td>{new Date(l.time).toLocaleTimeString()}</td>
                <td>
                  <span className={`level ${levelClass(l.level)}`}>{l.level}</span>
                </td>
                <td>{l.message}</td>
                <td>
                  {l.fields.map((f) => (
                    <span key={f.key} className="field">
                      {f.key}=<code>{f.value}</code>
                    </span>
                  ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

function App() {
  const { data, error, dataUpdatedAt } = useStatus();
  // Kept here, above the pages, so that the traffic history survives moving
  // between pages (it is still lost on a reload: the server keeps none).
  const rates = useRate(data ? sipTotal(data) : undefined, dataUpdatedAt);
  const role = data ? roleNames[data.role] : "IMS";
  const pages = data
    ? [
        { to: "/", label: "Overview" },
        ...(data.role === "pcscf"
          ? [
              { to: "/phones", label: "Phones" },
              { to: "/calls", label: "Calls" },
            ]
          : []),
        ...(data.role === "scscf"
          ? [
              { to: "/users", label: "Users" },
              { to: "/calls", label: "Calls" },
            ]
          : []),
        ...(data.role === "ecscf" ? [{ to: "/calls", label: "Emergency calls" }] : []),
        ...(data.role === "bgcf" ? [{ to: "/routes", label: "Routes" }] : []),
        ...(data.role === "ibcf"
          ? [
              { to: "/peers", label: "Peers" },
              { to: "/calls", label: "Calls" },
            ]
          : []),
        { to: "/settings", label: "Settings" },
        { to: "/logs", label: "Logs" },
      ]
    : [];
  const page = (title: string, el: ReactNode) => (
    <>
      <PageHead title={title} />
      {el}
    </>
  );
  return (
    <Shell
      role={role}
      host={data?.sip_listen}
      version={data ? `${data.version} · built ${data.build_date}` : undefined}
      pages={pages}
      live={error ? false : data ? true : undefined}
    >
      {error && <p role="alert">Cannot reach the server: {error.message}</p>}
      {data && (
        <Routes>
          <Route
            path="/"
            element={
              data.role === "icscf" ? (
                <ICSCFOverview s={data} rates={rates} />
              ) : data.role === "scscf" ? (
                <SCSCFOverview s={data} rates={rates} />
              ) : data.role === "ecscf" ? (
                <ECSCFOverview s={data} rates={rates} />
              ) : data.role === "bgcf" ? (
                <BGCFOverview s={data} rates={rates} />
              ) : data.role === "ibcf" ? (
                <IBCFOverview s={data} rates={rates} />
              ) : (
                <Overview s={data} rates={rates} />
              )
            }
          />
          {data.role === "scscf" && <Route path="/users" element={page("Users", <Users allowDeregister={data.admin_deregister} />)} />}
          {data.role === "scscf" && <Route path="/calls" element={page("Calls", <SCSCFCalls />)} />}
          {data.role === "pcscf" && <Route path="/phones" element={page("Phones", <Phones />)} />}
          {data.role === "pcscf" && <Route path="/calls" element={page("Calls", <Calls />)} />}
          {data.role === "ecscf" && (
            <Route path="/calls" element={page("Emergency calls", <EmergencyCalls allowRelease={data.admin_release} />)} />
          )}
          {data.role === "bgcf" && <Route path="/routes" element={page("Routes", <BGCFRoutes s={data} />)} />}
          {data.role === "ibcf" && <Route path="/peers" element={page("Peers", <IBCFPeers s={data} />)} />}
          {data.role === "ibcf" && <Route path="/calls" element={page("Calls", <IBCFCalls />)} />}
          <Route path="/settings" element={page("Settings", <Settings />)} />
          <Route path="/logs" element={page("Logs", <Logs />)} />
          <Route path="*" element={<p>Page not found.</p>} />
        </Routes>
      )}
    </Shell>
  );
}

const queryClient = new QueryClient();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
