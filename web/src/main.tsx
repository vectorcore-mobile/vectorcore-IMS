import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, NavLink, Route, Routes } from "react-router";
import type { components } from "./api.gen";
import "./style.css";

type Status = components["schemas"]["Status"];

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

function App() {
  const { data, error } = useStatus();
  return (
    <>
      <header>
        <strong>VectorCore {data ? roleNames[data.role] : "IMS"}</strong>
        <nav>
          <NavLink to="/">Overview</NavLink>
        </nav>
      </header>
      <main>
        {error && <p role="alert">Cannot reach the server: {error.message}</p>}
        {data && (
          <Routes>
            <Route path="/" element={<Overview s={data} />} />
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
