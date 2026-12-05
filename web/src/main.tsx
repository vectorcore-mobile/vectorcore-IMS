import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, NavLink, Route, Routes } from "react-router";
import type { components } from "./api.gen";
import type { components as icscf } from "./icscf.gen";
import "./style.css";

type Status = components["schemas"]["Status"];
type ICSCFStatus = icscf["schemas"]["ICSCFStatus"];
// Each program answers /status with its own kind; role tells which.
type AnyStatus = (Status & { role: Exclude<Status["role"], "icscf"> }) | ICSCFStatus;
type Phone = components["schemas"]["Phone"];
type Call = components["schemas"]["Call"];
type LogLine = components["schemas"]["LogLine"];

const roleNames: Record<Status["role"], string> = {
  pcscf: "P-CSCF",
  icscf: "I-CSCF",
  scscf: "S-CSCF",
  ecscf: "E-CSCF",
};

async function getStatus(): Promise<AnyStatus> {
  const r = await fetch("/api/v1/status");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

// Polled for now. Live server-sent events arrive with the first page that has
// events to show.
const useStatus = () => useQuery({ queryKey: ["status"], queryFn: getStatus, refetchInterval: 5000 });

function Rows({ rows }: { rows: [string, string | number][] }) {
  return (
    <dl>
      {rows.map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function ICSCFOverview({ s }: { s: ICSCFStatus }) {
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
      <Rows rows={rows} />
      <h2>S-CSCFs, in order of preference</h2>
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
    </>
  );
}

function Overview({ s }: { s: Status }) {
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
  return <Rows rows={rows} />;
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
                <span className={p.ipsec ? "on" : "off"}>{p.ipsec ? "Yes" : "No"}</span>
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
                <span className={c.transcoded ? "on" : "off"}>{c.transcoded ? "Yes" : "No"}</span>
              </td>
              <td>
                <span className={c.rtpengine ? "on" : "off"}>{c.rtpengine ? "Yes" : "No"}</span>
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
                  <span className={`level ${l.level.toLowerCase().replace(/[^a-z].*/, "")}`}>{l.level}</span>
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
  const { data, error } = useStatus();
  return (
    <>
      <header>
        <strong>VectorCore {data ? roleNames[data.role] : "IMS"}</strong>
        {data && (
          <nav>
            <NavLink to="/">Overview</NavLink>
            {data.role === "pcscf" && <NavLink to="/phones">Phones</NavLink>}
            {data.role === "pcscf" && <NavLink to="/calls">Calls</NavLink>}
            <NavLink to="/logs">Logs</NavLink>
          </nav>
        )}
      </header>
      <main>
        {error && <p role="alert">Cannot reach the server: {error.message}</p>}
        {data && (
          <Routes>
            <Route path="/" element={data.role === "icscf" ? <ICSCFOverview s={data} /> : <Overview s={data} />} />
            {data.role === "pcscf" && <Route path="/phones" element={<Phones />} />}
            {data.role === "pcscf" && <Route path="/calls" element={<Calls />} />}
            <Route path="/logs" element={<Logs />} />
            <Route path="*" element={<p>Page not found.</p>} />
          </Routes>
        )}
      </main>
    </>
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
