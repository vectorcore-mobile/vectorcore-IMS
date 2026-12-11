package ecscf

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// noDNS fails every lookup: tests use addresses.
type noDNS struct{}

func (noDNS) LookupNAPTR(context.Context, string) ([]resolve.NAPTR, error) {
	return nil, errors.New("no")
}
func (noDNS) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("no")
}
func (noDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("no")
}

var (
	pcscf    = netip.MustParseAddrPort("198.51.100.10:5060") // trusted
	psapSide = netip.MustParseAddrPort("198.51.100.80:5060") // trusted
	outsider = netip.MustParseAddrPort("203.0.113.9:5060")
)

const (
	psap1  = "sip:198.51.100.80:5060;lr"
	psap2  = "sip:198.51.100.81:5060;lr"
	police = "sip:198.51.100.82:5060;lr"
	bgcf   = "sip:198.51.100.90:5060;lr"
	ibcf   = "sip:198.51.100.91:5060;lr"
)

func settings() Settings {
	return Settings{
		Addr:         netip.MustParseAddrPort("198.51.100.5:5060"),
		Host:         "ecscf.ims.example.net",
		Trusted:      []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		IOI:          "ims.example.net",
		Numbers:      map[string]string{"911": "urn:service:sos", "112": "urn:service:sos"},
		AnswerNumber: "911",
		Routes: map[string][]Target{
			"urn:service:sos":        {{PSAP: psap1}, {PSAP: psap2}, {Tel: "tel:+15550100911", BGCF: bgcf}},
			"urn:service:sos.police": {{PSAP: police, IBCF: ibcf}},
		},
		PSAPTimeout: 5 * time.Second,
		ForgetAfter: 12 * time.Hour,
		Timers:      txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 32 * time.Second},
		DNSTimeout:  time.Second,
	}
}

func newECSCF(t *testing.T, change ...func(*Settings)) *ECSCF {
	t.Helper()
	s := settings()
	for _, c := range change {
		c(&s)
	}
	e, err := New(s, noDNS{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func parse(t *testing.T, s string) *sip.Message {
	t.Helper()
	m, err := sip.ParseDatagram([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// invite is an emergency INVITE as the P-CSCF sends it (TS 24.229 §5.2.10.4),
// after the proxy removed our Route entry.
const invite = `INVITE urn:service:sos SIP/2.0
Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK1
Max-Forwards: 69
From: <sip:+15550001111@ims.example.net>;tag=ue
To: <urn:service:sos>
Call-ID: sos1
CSeq: 1 INVITE
Contact: <sip:192.0.2.1:5060>
Record-Route: <sip:198.51.100.10:5060;lr>
P-Asserted-Identity: <sip:+15550001111@ims.example.net;user=phone>, <tel:+15550001111>
P-Charging-Vector: icid-value=abc;orig-ioi=home.example.net
P-Charging-Function-Addresses: ccf=192.0.2.200
Content-Length: 0

`

func req(t *testing.T, src netip.AddrPort, msg string, edit ...func(*sip.Message)) *proxy.Request {
	m := parse(t, msg)
	for _, e := range edit {
		e(m)
	}
	return &proxy.Request{Src: transport.Source{Network: "udp", Remote: src}, Msg: m}
}

// sentTo applies a hop's changes to a copy of the request, as the proxy does.
func sentTo(m *sip.Message, h proxy.Hop) *sip.Message {
	out := m.Clone()
	if h.RequestURI != "" {
		out.RequestURI = h.RequestURI
	}
	out.SetList("Route", h.Route)
	if h.Edit != nil {
		h.Edit(out)
	}
	return out
}

// TS 24.229 §5.11.2 — a request without an emergency service URN or number:
// 403. A source outside ims.trusted: 403.
func TestNotEmergency(t *testing.T) {
	e := newECSCF(t)
	for name, r := range map[string]*proxy.Request{
		"not emergency": req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = "sip:+15550002222@ims.example.net" }),
		"other URN":     req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = "urn:service:counseling" }),
		"sos prefix":    req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = "urn:service:sosx" }),
		"plus 911":      req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = "tel:+911" }),
		"untrusted":     req(t, outsider, invite),
	} {
		if d := e.Route(r); d.Reject != 403 {
			t.Errorf("%s: %d", name, d.Reject)
		}
	}
	if e.Rejected.Load() != 5 {
		t.Errorf("rejected %d", e.Rejected.Load())
	}
}

// §5.11.2 step 6 a), 9 — the PSAP URI on top of the Route list, the
// Request-URI unchanged, our Record-Route; the PSAPs in order, with the
// timeout; step 6 b) the last one through the BGCF with the tel URI.
func TestRouteToPSAP(t *testing.T) {
	e := newECSCF(t)
	r := req(t, pcscf, invite)
	d := e.Route(r)
	if d.Reject != 0 || len(d.Hops) != 3 {
		t.Fatalf("%+v", d)
	}
	if d.RecordRoute != "<sip:ecscf.ims.example.net:5060;lr>" {
		t.Errorf("Record-Route %q", d.RecordRoute)
	}
	h := d.Hops[0]
	if h.Dest.Addr.String() != "198.51.100.80:5060" || h.RequestURI != "" || h.Route[0] != "<"+psap1+">" ||
		len(h.Route) != 1 || h.Wait != 5*time.Second {
		t.Errorf("first hop %+v", h)
	}
	// No Abandoned: a PSAP that answers after psap_timeout still gets the
	// call, as the proxy passes its 2xx on (RFC 3261 §16.7 step 5;
	// internal/proxy TestHopWait).
	if d.Abandoned != nil {
		t.Error("Abandoned set")
	}
	if d.Hops[1].Dest.Addr.String() != "198.51.100.81:5060" {
		t.Errorf("second hop %+v", d.Hops[1])
	}
	h = d.Hops[2]
	if h.Dest.Addr.String() != "198.51.100.90:5060" || h.RequestURI != "tel:+15550100911" || h.Route[0] != "<"+bgcf+">" {
		t.Errorf("BGCF hop %+v", h)
	}
	// §5.11.3 by analogy: 4xx-5xx tries the next PSAP; 6xx does not.
	if !d.TryNext(404) || !d.TryNext(500) || d.TryNext(603) || d.TryNext(302) {
		t.Error("TryNext")
	}
	if e.Emergency.Load() != 1 {
		t.Error("count")
	}
}

// Emergency numbers in sip and tel URIs; URNs without a route use the one
// above them; step 8 an IBCF in front of the PSAP.
func TestServiceURNs(t *testing.T) {
	e := newECSCF(t)
	for ruri, first := range map[string]string{
		"sip:911@ims.example.net;user=phone": psap1,
		"tel:9-1-1;phone-context=example":    psap1,
		"tel:112":                            psap1,
		"URN:Service:SOS.fire":               psap1,
		"urn:service:sos.police":             ibcf,
		"urn:service:sos.police.municipal":   ibcf,
	} {
		d := e.Route(req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = ruri }))
		if d.Reject != 0 || d.Hops[0].Route[0] != "<"+first+">" {
			t.Errorf("%s: %+v", ruri, d)
		}
	}
	d := e.Route(req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = "urn:service:sos.police" }))
	if r := d.Hops[0].Route; len(r) != 2 || r[1] != "<"+police+">" {
		t.Errorf("IBCF route %v", r)
	}
}

// Route entries under ours (§5.2.10.4 1A: from the S-CSCF) stay under the PSAP.
func TestRouteKept(t *testing.T) {
	d := newECSCF(t).Route(req(t, pcscf, invite, func(m *sip.Message) { m.Add("Route", "<sip:198.51.100.99;lr>") }))
	if r := d.Hops[0].Route; len(r) != 2 || r[1] != "<sip:198.51.100.99;lr>" {
		t.Errorf("%v", r)
	}
}

// §5.11.2 steps 2-4 — to the PSAP no charging headers; to a BGCF or IBCF the
// P-Charging-Vector with our type 2 orig-ioi, and the addresses kept.
func TestChargingByNextHop(t *testing.T) {
	e := newECSCF(t)
	r := req(t, pcscf, invite)
	d := e.Route(r)
	m := sentTo(r.Msg, d.Hops[0])
	if m.Get("P-Charging-Vector") != "" || m.Get("P-Charging-Function-Addresses") != "" {
		t.Errorf("to the PSAP: %s", m.Bytes())
	}
	m = sentTo(r.Msg, d.Hops[2])
	if m.Get("P-Charging-Vector") != "icid-value=abc;orig-ioi=ims.example.net" || m.Get("P-Charging-Function-Addresses") == "" {
		t.Errorf("to the BGCF: %s", m.Bytes())
	}
	if r.Msg.Get("P-Charging-Vector") != "icid-value=abc;orig-ioi=home.example.net" {
		t.Error("the request itself changed")
	}
}

// Step 1B — no P-Charging-Vector: one with a new icid-value.
func TestICIDInserted(t *testing.T) {
	r := req(t, pcscf, invite, func(m *sip.Message) { m.Del("P-Charging-Vector") })
	newECSCF(t).Route(r)
	if v := r.Msg.Get("P-Charging-Vector"); !strings.HasPrefix(v, "icid-value=") || len(v) != len("icid-value=")+32 {
		t.Errorf("%q", v)
	}
}

// Step 12 — cpc and oli on telephone numbers only.
func TestCallType(t *testing.T) {
	e := newECSCF(t, func(s *Settings) { s.CPC, s.OLI = true, "62" })
	r := req(t, pcscf, invite, func(m *sip.Message) { m.Add("P-Asserted-Identity", "<sip:alice@ims.example.net>") })
	e.Route(r)
	ids, _ := r.Msg.List("P-Asserted-Identity")
	want := []string{"<sip:+15550001111;cpc=emergency;oli=62@ims.example.net;user=phone>",
		"<tel:+15550001111;cpc=emergency;oli=62>", "<sip:alice@ims.example.net>"}
	if strings.Join(ids, "|") != strings.Join(want, "|") {
		t.Errorf("%q", ids)
	}
	r = req(t, pcscf, invite)
	newECSCF(t).Route(r)
	if strings.Contains(r.Msg.Get("P-Asserted-Identity"), "cpc") {
		t.Error("cpc without the setting")
	}
}

func response(t *testing.T, code int, extra string) *sip.Message {
	return parse(t, "SIP/2.0 "+strconv.Itoa(code)+` X
Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK1
From: <sip:+15550001111@ims.example.net>;tag=ue
To: <urn:service:sos>;tag=psap
Call-ID: sos1
CSeq: 1 INVITE
`+extra+`Content-Length: 0

`)
}

// §5.11.2 — 1xx and 2xx to the phone carry the emergency number as
// P-Asserted-Identity; the IOIs are replaced: the saved orig-ioi and our
// term-ioi.
func TestResponseToUE(t *testing.T) {
	e := newECSCF(t)
	d := e.Route(req(t, pcscf, invite))
	r := response(t, 180, "P-Asserted-Identity: <sip:psap@psap.example.net>\nP-Preferred-Identity: <sip:x@y>\nP-Charging-Vector: icid-value=abc;orig-ioi=x;term-ioi=psapnet\n")
	d.OnResponse(r, false)
	if r.Get("P-Asserted-Identity") != "<tel:911>" || r.Get("P-Preferred-Identity") != "" {
		t.Errorf("identity: %s", r.Bytes())
	}
	if v := r.Get("P-Charging-Vector"); v != "icid-value=abc;orig-ioi=home.example.net;term-ioi=ims.example.net" {
		t.Errorf("charging %q", v)
	}
	r = response(t, 486, "P-Asserted-Identity: <sip:psap@psap.example.net>\n")
	d.OnResponse(r, false)
	if r.Get("P-Asserted-Identity") != "<sip:psap@psap.example.net>" {
		t.Errorf("486: %s", r.Bytes())
	}
	// No P-Charging-Vector in the response: the saved icid-value comes back.
	r = response(t, 183, "")
	d.OnResponse(r, false)
	if v := r.Get("P-Charging-Vector"); v != "icid-value=abc;orig-ioi=home.example.net;term-ioi=ims.example.net" {
		t.Errorf("charging %q", v)
	}
}

// fakeLayer records the requests the E-CSCF sends itself.
type fakeLayer struct {
	mu   sync.Mutex
	sent []sentReq
}

type sentReq struct {
	m    *sip.Message
	dest transport.Dest
	cb   txn.Callbacks
}

func (f *fakeLayer) Via(d transport.Dest, branch string) sip.Via {
	return sip.Via{Transport: "UDP", Host: "198.51.100.5", Port: 5060, Params: sip.Params{{Name: "branch", Value: branch, HasValue: true}}}
}

func (f *fakeLayer) Send(m *sip.Message, d transport.Dest, _ txn.Timers, cb txn.Callbacks) (*txn.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sentReq{m, d, cb})
	return nil, nil
}

// answered sets up a call answered by the PSAP side.
func answered(t *testing.T, e *ECSCF, sessionExpires string) {
	t.Helper()
	d := e.Route(req(t, pcscf, invite))
	extra := "Contact: <sip:psap@198.51.100.80:5060>\nRecord-Route: <sip:198.51.100.80:5060;lr>, <sip:ecscf.ims.example.net:5060;lr>, <sip:198.51.100.10:5060;lr>\n"
	if sessionExpires != "" {
		extra += "Session-Expires: " + sessionExpires + "\n"
	}
	d.OnResponse(response(t, 200, extra), false)
	if len(e.Calls()) != 1 {
		t.Fatalf("%d calls", len(e.Calls()))
	}
}

// inCall is a request in the call; byUE: from the phone.
func inCall(t *testing.T, method string, byUE bool) *proxy.Request {
	m := parse(t, method+` sip:psap@198.51.100.80:5060 SIP/2.0
Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK2
Max-Forwards: 69
From: <sip:+15550001111@ims.example.net>;tag=ue
To: <urn:service:sos>;tag=psap
Call-ID: sos1
CSeq: 2 `+method+`
Route: <sip:198.51.100.80:5060;lr>
Content-Length: 0

`)
	src := pcscf
	if !byUE {
		m.RequestURI = "sip:192.0.2.1:5060"
		m.Set("From", "<urn:service:sos>;tag=psap")
		m.Set("To", "<sip:+15550001111@ims.example.net>;tag=ue")
		m.Set("Route", "<sip:198.51.100.10:5060;lr>")
		src = psapSide
	}
	return &proxy.Request{Src: transport.Source{Network: "udp", Remote: src}, Msg: m}
}

// Step 10 — the call is held until a BYE through us is answered.
func TestCallEndsByBYE(t *testing.T) {
	e := newECSCF(t)
	answered(t, e, "")
	c := e.Calls()[0]
	if c.URN != "urn:service:sos" || c.PSAP != "sip:psap@198.51.100.80:5060" || e.Answered.Load() != 1 {
		t.Errorf("%+v", c)
	}
	d := e.Route(inCall(t, "BYE", false))
	if d.Reject != 0 || len(d.Hops) != 1 || d.Hops[0].Dest.Addr.String() != "198.51.100.10:5060" {
		t.Fatalf("%+v", d)
	}
	d.OnResponse(parse(t, "SIP/2.0 200 OK\nVia: SIP/2.0/UDP 198.51.100.80\nFrom: <urn:service:sos>;tag=psap\nTo: <sip:a@b>;tag=ue\nCall-ID: sos1\nCSeq: 2 BYE\nContent-Length: 0\n\n"), false)
	if len(e.Calls()) != 0 {
		t.Error("call kept")
	}
}

// The phone's requests in the call get the emergency number in responses
// too; the PSAP's do not.
func TestInCallResponses(t *testing.T) {
	e := newECSCF(t)
	answered(t, e, "")
	d := e.Route(inCall(t, "UPDATE", true))
	r := response(t, 200, "P-Asserted-Identity: <sip:psap@psap.example.net>\n")
	d.OnResponse(r, false)
	if r.Get("P-Asserted-Identity") != "<tel:911>" {
		t.Errorf("to the phone: %s", r.Bytes())
	}
	d = e.Route(inCall(t, "UPDATE", false))
	r = response(t, 200, "P-Asserted-Identity: <sip:+15550001111@ims.example.net>\n")
	d.OnResponse(r, false)
	if r.Get("P-Asserted-Identity") != "<sip:+15550001111@ims.example.net>" {
		t.Errorf("to the PSAP: %s", r.Bytes())
	}
}

// RFC 4028 §8 — the session timer runs out; calls.forget_after otherwise.
func TestCallExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newECSCF(t)
		answered(t, e, "1800;refresher=uac")
		time.Sleep(1801 * time.Second)
		synctest.Wait()
		if len(e.Calls()) != 0 {
			t.Error("kept after the session timer")
		}
		answered(t, e, "")
		time.Sleep(12*time.Hour + time.Second)
		synctest.Wait()
		if len(e.Calls()) != 0 {
			t.Error("kept after forget_after")
		}
	})
}

// Release — two BYEs from the saved state; 481 meanwhile; forgotten when
// both are answered. Not allowed without calls.admin_release.
func TestRelease(t *testing.T) {
	e := newECSCF(t)
	answered(t, e, "")
	if err := e.Release(e.Calls()[0].ID); err != ErrNotAllowed {
		t.Fatalf("%v", err)
	}
	synctest.Test(t, func(t *testing.T) {
		e := newECSCF(t, func(s *Settings) { s.AdminRelease = true })
		f := &fakeLayer{}
		e.layer = f
		answered(t, e, "")
		if err := e.Release("nope"); err != ErrNoCall {
			t.Errorf("%v", err)
		}
		if err := e.Release(e.Calls()[0].ID); err != nil {
			t.Fatal(err)
		}
		if len(f.sent) != 2 {
			t.Fatalf("%d sent", len(f.sent))
		}
		toPSAP, toUE := f.sent[0], f.sent[1]
		if toPSAP.dest.Addr != psapSide || toPSAP.m.RequestURI != "sip:psap@198.51.100.80:5060" ||
			toPSAP.m.Get("Route") != "<sip:198.51.100.80:5060;lr>" || !strings.Contains(toPSAP.m.Get("From"), "tag=ue") ||
			toPSAP.m.Get("CSeq") != "2 BYE" {
			t.Errorf("to the PSAP: %s", toPSAP.m.Bytes())
		}
		if toUE.dest.Addr != pcscf || toUE.m.RequestURI != "sip:192.0.2.1:5060" ||
			toUE.m.Get("Route") != "<sip:198.51.100.10:5060;lr>" || !strings.Contains(toUE.m.Get("From"), "tag=psap") {
			t.Errorf("to the phone: %s", toUE.m.Bytes())
		}
		if d := e.Route(inCall(t, "UPDATE", true)); d.Reject != 481 {
			t.Errorf("in the call while released: %d", d.Reject)
		}
		ok := &sip.Message{StatusCode: 200}
		toPSAP.cb.Response(ok)
		toUE.cb.Failed(txn.ErrTimeout)
		synctest.Wait()
		if len(e.Calls()) != 0 || e.Released.Load() != 1 {
			t.Errorf("%d calls, %d released", len(e.Calls()), e.Released.Load())
		}
	})
}

func FuzzMatch(f *testing.F) {
	for _, s := range []string{"urn:service:sos", "URN:SERVICE:SOS.police", "tel:9-1-1", "sip:911@x;user=phone", "sips:112@x", "urn:service:sos.", "tel:;"} {
		f.Add(s)
	}
	e, _ := New(settings(), noDNS{}, slog.New(slog.DiscardHandler))
	f.Fuzz(func(t *testing.T, ruri string) {
		urn, ok := e.match(ruri)
		if ok && !isSOS(urn) {
			t.Errorf("%q gave %q", ruri, urn)
		}
		if ok {
			if len(e.targets(urn)) == 0 {
				t.Errorf("%q: no targets", urn)
			}
		}
	})
}
