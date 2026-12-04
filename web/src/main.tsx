import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, NavLink, Route, Routes } from "react-router";
import type { components } from "./api.gen";
import "./style.css";

type Status = components["schemas"]["Status"];
type Phone = components["schemas"]["Phone"];

const roleNames: Record<Status["role"], string> = {
  pcscf: "P-CSCF",
  icscf: "I-CSCF",
  scscf: "S-CSCF",
  ecscf: "E-CSCF",
};

async function getStatus(): Promise<Status> {
  const r = await fetch("/api/v1/status");
  if (!r.ok) throw new Error(`Server answered ${r.status}`);
  return r.json();
}

// Polled for now. Live server-sent events arrive with the first page that has
// events to show.
const useStatus = () => useQuery({ queryKey: ["status"], queryFn: getStatus, refetchInterval: 5000 });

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

function App() {
  const { data, error } = useStatus();
  return (
    <>
      <header>
        <strong>VectorCore {data ? roleNames[data.role] : "IMS"}</strong>
        <nav>
          <NavLink to="/">Overview</NavLink>
          <NavLink to="/phones">Phones</NavLink>
        </nav>
      </header>
      <main>
        {error && <p role="alert">Cannot reach the server: {error.message}</p>}
        {data && (
          <Routes>
            <Route path="/" element={<Overview s={data} />} />
            <Route path="/phones" element={<Phones />} />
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
