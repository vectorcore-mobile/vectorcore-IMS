package icscf

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// fakeHSS answers with fixed answers and records the queries. A query with
// REGISTRATION_AND_CAPABILITIES gets uaaCaps or liaCaps, and capsErr.
type fakeHSS struct {
	uaa, lia         cx.Answer
	err              error
	uaaCaps, liaCaps cx.Answer
	capsErr          error
	uar              []cx.UserAuthorization
	lir              []string
	lirType          []*cx.Authorization
	lirOrig          []bool
}

func (f *fakeHSS) UserAuthorization(q cx.UserAuthorization) (cx.Answer, error) {
	f.uar = append(f.uar, q)
	if q.Type == cx.RegistrationAndCapabilities {
		return f.uaaCaps, f.capsErr
	}
	return f.uaa, f.err
}

func (f *fakeHSS) LocationInfo(public string, originating bool, typ *cx.Authorization) (cx.Answer, error) {
	f.lir = append(f.lir, public)
	f.lirType = append(f.lirType, typ)
	f.lirOrig = append(f.lirOrig, originating)
	if typ != nil && *typ == cx.RegistrationAndCapabilities {
		return f.liaCaps, f.capsErr
	}
	return f.lia, f.err
}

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
	pcscf      = netip.MustParseAddrPort("198.51.100.10:5060") // trusted
	outsider   = netip.MustParseAddrPort("203.0.113.9:5060")
	s1, s2, s3 = "sip:198.51.100.21:6060", "sip:198.51.100.22:6060", "sip:198.51.100.23:6060"
	firstReg   = cx.Result{Code: cx.FirstRegistration, Experimental: true}
)

func settings() Settings {
	return Settings{
		Addr:    netip.MustParseAddrPort("198.51.100.5:5060"),
		Host:    "icscf.ims.example.net",
		Trusted: []netip.Prefix{netip.PrefixFrom(pcscf.Addr(), 32)},
		SCSCF: []SCSCF{
			{URI: s1, Capabilities: []uint32{1}},
			{URI: s2, Capabilities: []uint32{1, 2, 3}},
			{URI: s3, Capabilities: []uint32{2}},
		},
		Timers:          txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 32 * time.Second},
		DNSTimeout:      time.Second,
		RegisterTimeout: 5 * time.Second,
	}
}

func newICSCF(t *testing.T, h *fakeHSS, change ...func(*Settings)) *ICSCF {
	t.Helper()
	s := settings()
	for _, c := range change {
		c(&s)
	}
	i, err := New(s, h, noDNS{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func parse(t *testing.T, s string) *sip.Message {
	t.Helper()
	m, err := sip.ParseDatagram([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

const register = `REGISTER sip:ims.example.net SIP/2.0
Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK1
Max-Forwards: 69
From: <sip:+15550001111@ims.example.net>;tag=a
To: <sip:+15550001111@ims.example.net:5060;user=phone>;foo=bar
Call-ID: reg1
CSeq: 1 REGISTER
Contact: <sip:192.0.2.1:5060>
Expires: 600
P-Visited-Network-ID: "ims.example.net"
Content-Length: 0

`

func req(t *testing.T, src netip.AddrPort, msg string, edit ...func(*sip.Message)) *proxy.Request {
	m := parse(t, msg)
	for _, e := range edit {
		e(m)
	}
	return &proxy.Request{Src: transport.Source{Network: "udp", Remote: src}, Msg: m}
}

// Settings.Trusted holds ranges: an address inside one is trusted, one just
// outside is not; IPv4-mapped IPv6 sources count as IPv4.
func TestTrustedRanges(t *testing.T) {
	i := newICSCF(t, &fakeHSS{}, func(s *Settings) {
		s.Trusted = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.2/32")}
	})
	for addr, want := range map[string]bool{
		"198.51.100.0": true, "198.51.100.255": true, "198.51.101.0": false, "198.51.99.255": false,
		"203.0.113.2": true, "203.0.113.3": false, "::ffff:198.51.100.7": true, "2001:db8::1": false,
	} {
		if got := i.isTrusted(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

func TestParseTrusted(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1": "10.0.0.1/32", "10.0.0.0/24": "10.0.0.0/24", "::ffff:10.0.0.1": "10.0.0.1/32",
		"2001:db8::/32": "2001:db8::/32", "10.0.0.1/24": "", "10.0.0.0/33": "", "host": "", "": "",
	} {
		p, err := parseTrusted(in)
		if (want == "") != (err != nil) || (err == nil && p.String() != want) {
			t.Errorf("%q: %v, %v", in, p, err)
		}
	}
}

func TestRegisterUntrusted(t *testing.T) {
	h := &fakeHSS{uaa: cx.Answer{Result: firstReg, ServerName: s1}}
	d := newICSCF(t, h).Route(req(t, outsider, register))
	if d.Reject != 403 || len(h.uar) != 0 {
		t.Errorf("%d, %d UARs", d.Reject, len(h.uar))
	}
}

// TS 24.229 §5.3.1.2 — the Request-URI becomes the Server-Name; TS 23.003 §13.4
// canonical public identity; the private identity derived from To.
func TestRegisterServerName(t *testing.T) {
	h := &fakeHSS{uaa: cx.Answer{Result: firstReg, ServerName: s2}}
	i := newICSCF(t, h)
	d := i.Route(req(t, pcscf, register))
	if d.Reject != 0 || len(d.Hops) != 1 || d.Hops[0].RequestURI != s2 || d.Hops[0].Dest.Addr.String() != "198.51.100.22:6060" ||
		d.Hops[0].Timeout != 5*time.Second { // §5.3.1.3 NOTE 2
		t.Fatalf("%+v", d)
	}
	if d.NoAnswer != 504 || !d.TryNext(480) || !d.TryNext(302) || d.TryNext(403) || d.TryNext(401) {
		t.Error("NoAnswer or TryNext")
	}
	want := cx.UserAuthorization{Public: "sip:+15550001111@ims.example.net", Private: "+15550001111@ims.example.net",
		Visited: "ims.example.net", Type: cx.Registration}
	if h.uar[0] != want {
		t.Errorf("UAR %+v", h.uar[0])
	}
	if i.Registrations.Load() != 1 {
		t.Error("count")
	}
}

func TestRegisterPrivateFromAuthorization(t *testing.T) {
	h := &fakeHSS{uaa: cx.Answer{Result: firstReg, ServerName: s1}}
	newICSCF(t, h).Route(req(t, pcscf, register, func(m *sip.Message) {
		m.Set("Authorization", `Digest username="001010000000001@ims.example.net", realm="ims.example.net", nonce="", uri="sip:ims.example.net", response="", integrity-protected="no"`)
	}))
	if h.uar[0].Private != "001010000000001@ims.example.net" {
		t.Errorf("%q", h.uar[0].Private)
	}
}

// TS 29.229 §6.3.24 — expires zero is DE_REGISTRATION.
func TestDeRegistration(t *testing.T) {
	for _, c := range []struct {
		contact, expires string
		want             cx.Authorization
	}{
		{"<sip:192.0.2.1>", "0", cx.DeRegistration},
		{"<sip:192.0.2.1>;expires=0", "600", cx.DeRegistration},
		{"<sip:192.0.2.1>;expires=600", "0", cx.Registration},
		{"*", "0", cx.DeRegistration},
		{"<sip:192.0.2.1>;expires=0, <sip:192.0.2.2>", "600", cx.Registration},
		{"", "0", cx.Registration}, // a query (RFC 3261 §10.2.3)
	} {
		h := &fakeHSS{uaa: cx.Answer{Result: firstReg, ServerName: s1}}
		newICSCF(t, h).Route(req(t, pcscf, register, func(m *sip.Message) {
			m.Del("Contact")
			if c.contact != "" {
				m.Set("Contact", c.contact)
			}
			m.Set("Expires", c.expires)
		}))
		if h.uar[0].Type != c.want {
			t.Errorf("%q %q: %d", c.contact, c.expires, h.uar[0].Type)
		}
	}
}

// TS 24.229 §5.3.1.3 — 480 when the query cannot be completed, 403 for a
// negative answer.
func TestRegisterHSSErrors(t *testing.T) {
	for _, c := range []struct {
		name string
		h    *fakeHSS
		want int
	}{
		{"no answer", &fakeHSS{err: cx.ErrNoAnswer}, 480},
		{"user unknown", &fakeHSS{uaa: cx.Answer{Result: cx.Result{Code: cx.UserUnknown, Experimental: true}}}, 403},
		{"roaming", &fakeHSS{uaa: cx.Answer{Result: cx.Result{Code: cx.RoamingNotAllowed, Experimental: true}}}, 403},
		{"rejected", &fakeHSS{uaa: cx.Answer{Result: cx.Result{Code: 5003}}}, 403},
		{"unable to deliver", &fakeHSS{uaa: cx.Answer{Result: cx.Result{Code: 3002}}}, 480},
		{"too busy", &fakeHSS{uaa: cx.Answer{Result: cx.Result{Code: 3004}}}, 480},
		{"no result", &fakeHSS{uaa: cx.Answer{}}, 480},
		{"bad name", &fakeHSS{uaa: cx.Answer{Result: firstReg, ServerName: "tel:+1"}}, 480},
	} {
		if d := newICSCF(t, c.h).Route(req(t, pcscf, register)); d.Reject != c.want {
			t.Errorf("%s: %d", c.name, d.Reject)
		}
	}
}

func TestRegisterNoVisitedNetwork(t *testing.T) {
	h := &fakeHSS{uaa: cx.Answer{Result: firstReg, ServerName: s1}}
	d := newICSCF(t, h).Route(req(t, pcscf, register, func(m *sip.Message) { m.Del("P-Visited-Network-ID") }))
	if d.Reject != 400 || len(h.uar) != 0 {
		t.Errorf("%d", d.Reject)
	}
}

func uris(d proxy.Decision) (out []string) {
	for _, h := range d.Hops {
		out = append(out, h.RequestURI)
	}
	return out
}

// TS 24.229 §5.3.1.2 step 1, TS 29.228 §6.7, §5.3.1.3 reselection.
func TestRegisterCapabilities(t *testing.T) {
	sel := func(caps *cx.Capabilities, change ...func(*sip.Message)) proxy.Decision {
		h := &fakeHSS{uaa: cx.Answer{Result: firstReg, Capabilities: caps}}
		// integrity-protected="no": reselection allowed.
		auth := func(m *sip.Message) {
			m.Set("Authorization", `Digest username="u@ims.example.net", realm="ims.example.net", nonce="", uri="sip:ims.example.net", response="", integrity-protected="no"`)
		}
		return newICSCF(t, h).Route(req(t, pcscf, register, append(change, auth)...))
	}
	re := ";scscf-reselection"
	if got := strings.Join(uris(sel(&cx.Capabilities{Mandatory: []uint32{1}, Optional: []uint32{2, 3}})), " "); got != s2+" "+s1+re {
		t.Errorf("best fit: %s", got)
	}
	if got := strings.Join(uris(sel(&cx.Capabilities{Optional: []uint32{2}})), " "); got != s2+" "+s3+re+" "+s1+re {
		t.Errorf("optional only: %s", got)
	}
	if got := strings.Join(uris(sel(nil)), " "); got != s1+" "+s2+re+" "+s3+re {
		t.Errorf("any: %s", got)
	}
	// TS 29.228 §6.7 — Server-Name inside the capabilities wins.
	if got := strings.Join(uris(sel(&cx.Capabilities{Mandatory: []uint32{9}, Names: []string{s3}})), " "); got != s3 {
		t.Errorf("steered: %s", got)
	}
}

func TestRegisterNoCapableSCSCF(t *testing.T) {
	h := &fakeHSS{uaa: cx.Answer{Result: firstReg, Capabilities: &cx.Capabilities{Mandatory: []uint32{1, 2, 3, 4}}}}
	i := newICSCF(t, h)
	if d := i.Route(req(t, pcscf, register)); d.Reject != 600 || i.NoSCSCF.Load() != 1 {
		t.Errorf("%d", d.Reject)
	}
}

// TS 24.229 §5.3.1.3 — the conditions under which another S-CSCF is tried.
func TestReselectionConditions(t *testing.T) {
	auth := func(ip string) func(*sip.Message) {
		return func(m *sip.Message) {
			v := `Digest username="u@ims.example.net", realm="ims.example.net", nonce="n", uri="sip:ims.example.net", response="r"`
			if ip != "" {
				v += ", integrity-protected=" + ip
			}
			m.Set("Authorization", v)
		}
	}
	none := func(*sip.Message) {}
	for _, c := range []struct {
		name        string
		edit        func(*sip.Message)
		restoration bool
		want        int
	}{
		{"no parameter", auth(""), false, 3},
		{"no", auth(`"no"`), false, 3},
		{"yes, no restoration", auth(`"yes"`), false, 1},
		{"yes, restoration", auth(`"yes"`), true, 3},
		{"ip-assoc-yes, no restoration", auth(`"ip-assoc-yes"`), false, 1},
		{"no Authorization, no restoration", none, false, 1},
		{"no Authorization, restoration", none, true, 3},
	} {
		h := &fakeHSS{uaa: cx.Answer{Result: firstReg}}
		i := newICSCF(t, h, func(s *Settings) { s.Restoration = c.restoration })
		if d := i.Route(req(t, pcscf, register, c.edit)); len(d.Hops) != c.want {
			t.Errorf("%s: %d hops", c.name, len(d.Hops))
		}
	}
}

const invite = `INVITE sip:+15550002222@ims.example.net;user=phone SIP/2.0
Via: SIP/2.0/UDP 198.51.100.21:6060;branch=z9hG4bK2
Max-Forwards: 69
From: <sip:+15550001111@ims.example.net>;tag=a
To: <sip:+15550002222@ims.example.net;user=phone>
Call-ID: inv1
CSeq: 1 INVITE
Contact: <sip:192.0.2.1:5060>
P-Charging-Vector: icid-value=abc;orig-ioi=home
P-Charging-Function-Addresses: ccf=192.0.2.50
P-Profile-Key: <sip:!.*!@ims.example.net>
Content-Length: 0

`

// TS 24.229 §5.3.2.1 — tel URI from a SIP URI with user=phone, the topmost
// Route to the assigned S-CSCF, charging kept from inside the trust domain.
func TestTerminatingServerName(t *testing.T) {
	h := &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: 2001}, ServerName: s2}}
	r := req(t, pcscf, invite)
	d := newICSCF(t, h).Route(r)
	if d.Reject != 0 || len(d.Hops) != 1 {
		t.Fatalf("%+v", d)
	}
	if h.lir[0] != "tel:+15550002222" || r.Msg.RequestURI != "tel:+15550002222" {
		t.Errorf("LIR %q, Request-URI %q", h.lir[0], r.Msg.RequestURI)
	}
	if got := d.Hops[0].Route; len(got) != 1 || got[0] != "<"+s2+";lr>" || d.Hops[0].RequestURI != "" || d.Hops[0].Timeout != 0 {
		t.Errorf("hop %+v", d.Hops[0])
	}
	if r.Msg.Get("P-Charging-Vector") != "icid-value=abc;orig-ioi=home" || r.Msg.Get("P-Charging-Function-Addresses") == "" {
		t.Error("charging changed")
	}
	if r.Msg.Get("P-Profile-Key") != "" {
		t.Error("P-Profile-Key kept")
	}
	resp := parse(t, "SIP/2.0 180 Ringing\nP-Profile-Key: <sip:x@y>\nContent-Length: 0\n\n")
	d.OnResponse(resp, false)
	if resp.Get("P-Profile-Key") != "" {
		t.Error("P-Profile-Key kept in response")
	}
}

// TS 24.229 §5.3.2.1 — from outside the trust domain the charging headers go,
// and a new icid-value is added.
func TestTerminatingUntrusted(t *testing.T) {
	h := &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: 2001}, ServerName: s2}}
	r := req(t, outsider, invite)
	if d := newICSCF(t, h).Route(r); d.Reject != 0 {
		t.Fatal(d.Reject)
	}
	pcv := r.Msg.Get("P-Charging-Vector")
	if !strings.HasPrefix(pcv, "icid-value=") || strings.Contains(pcv, "abc") || len(pcv) != len("icid-value=")+32 {
		t.Errorf("P-Charging-Vector %q", pcv)
	}
	if r.Msg.Get("P-Charging-Function-Addresses") != "" {
		t.Error("P-Charging-Function-Addresses kept")
	}
}

// TS 24.229 §5.3.2.2 — S-CSCFs chosen by capabilities replace one another, with
// "scscf-reselection" in the Request-URI.
func TestTerminatingCapabilities(t *testing.T) {
	h := &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: cx.UnregisteredService, Experimental: true},
		Capabilities: &cx.Capabilities{Mandatory: []uint32{2}}}}
	r := req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = "sip:alice@ims.example.net" })
	d := newICSCF(t, h).Route(r)
	if len(d.Hops) != 2 || d.Hops[0].Route[0] != "<"+s2+";lr>" || d.Hops[1].Route[0] != "<"+s3+";lr>" {
		t.Fatalf("%+v", d.Hops)
	}
	if d.Hops[0].RequestURI != "" || d.Hops[1].RequestURI != "sip:alice@ims.example.net;scscf-reselection" {
		t.Errorf("%q %q", d.Hops[0].RequestURI, d.Hops[1].RequestURI)
	}
}

func TestTerminatingGRUU(t *testing.T) {
	h := &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: 2001}, ServerName: s1}}
	g := "sip:alice@ims.example.net;gr=urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6"
	r := req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = g })
	newICSCF(t, h).Route(r)
	if h.lir[0] != "sip:alice@ims.example.net" || r.Msg.RequestURI != g {
		t.Errorf("%q %q", h.lir[0], r.Msg.RequestURI)
	}
}

func TestTerminatingHSSErrors(t *testing.T) {
	for _, c := range []struct {
		name string
		h    *fakeHSS
		want int
	}{
		{"no answer", &fakeHSS{err: cx.ErrNoAnswer}, 500},
		{"user unknown", &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: cx.UserUnknown, Experimental: true}}}, 404},
		{"not registered", &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: cx.IdentityNotRegistered, Experimental: true}}}, 480},
		// Base 5001 is DIAMETER_AVP_UNSUPPORTED, not user unknown.
		{"avp unsupported", &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: 5001}}}, 404},
		{"unable to deliver", &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: 3002}}}, 500},
		{"no capable", &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: 2001}, Capabilities: &cx.Capabilities{Mandatory: []uint32{7}}}}, 500},
		{"bad name", &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: 2001}, ServerName: "tel:+1"}}, 500},
	} {
		if d := newICSCF(t, c.h).Route(req(t, pcscf, invite)); d.Reject != c.want {
			t.Errorf("%s: %d", c.name, d.Reject)
		}
	}
}

// TS 24.229 §5.3.2.1 — with another Route left, the request follows it with no
// query.
func TestRouteLeft(t *testing.T) {
	h := &fakeHSS{}
	r := req(t, pcscf, invite, func(m *sip.Message) { m.Set("Route", "<sip:198.51.100.40:5070;lr>") })
	r.OwnRoute = "sip:icscf.ims.example.net;lr"
	d := newICSCF(t, h).Route(r)
	if len(h.lir) != 0 || len(d.Hops) != 1 || d.Hops[0].Dest.Addr.String() != "198.51.100.40:5070" || d.Hops[0].Route != nil {
		t.Errorf("%+v", d)
	}
}

// TS 24.229 §5.3.2.1A.
func TestOrig(t *testing.T) {
	for _, c := range []struct {
		src  netip.AddrPort
		want int
	}{{outsider, 403}} {
		r := req(t, c.src, invite)
		r.OwnRoute = "sip:icscf.ims.example.net;lr;orig"
		if d := newICSCF(t, &fakeHSS{}).Route(r); d.Reject != c.want {
			t.Errorf("%v: %d", c.src, d.Reject)
		}
	}
}

func TestInDialog(t *testing.T) {
	bye := func(m *sip.Message) {
		m.Method, m.RequestURI = "BYE", "sip:198.51.100.41:5060"
		m.Set("To", "<sip:+15550002222@ims.example.net>;tag=b")
		m.Set("CSeq", "2 BYE")
	}
	h := &fakeHSS{}
	if d := newICSCF(t, h).Route(req(t, outsider, invite, bye)); d.Reject != 403 {
		t.Errorf("untrusted: %d", d.Reject)
	}
	r := req(t, pcscf, invite, bye)
	d := newICSCF(t, h).Route(r)
	if len(h.lir) != 0 || len(d.Hops) != 1 || d.Hops[0].Dest.Addr.String() != "198.51.100.41:5060" {
		t.Errorf("trusted: %+v", d)
	}
	// TS 24.229 §5.3.5 removes only P-Charging-Vector, and only from outside.
	if r.Msg.Get("P-Charging-Vector") == "" || r.Msg.Get("P-Charging-Function-Addresses") == "" {
		t.Error("charging removed inside the trust domain")
	}
}

func TestLocal(t *testing.T) {
	i := newICSCF(t, &fakeHSS{})
	for s, want := range map[string]bool{
		"sip:icscf.ims.example.net":      true,
		"sip:ICSCF.ims.example.net:5060": true,
		"sip:icscf.ims.example.net:5070": false,
		"sip:198.51.100.5;lr":            true,
		"sip:198.51.100.6":               false,
		"sip:ims.example.net":            false,
	} {
		u, _ := sip.ParseURI(s)
		if i.Local(u) != want {
			t.Errorf("%s", s)
		}
	}
}

func TestSettingsValidate(t *testing.T) {
	for name, change := range map[string]func(*Settings){
		"host":    func(s *Settings) { s.Host = "" },
		"trusted": func(s *Settings) { s.Trusted = nil },
		"scscf":   func(s *Settings) { s.SCSCF = nil },
		"tel":     func(s *Settings) { s.SCSCF = []SCSCF{{URI: "tel:+1"}} },
		"timers":  func(s *Settings) { s.Timers = txn.Timers{} },
		"dns":     func(s *Settings) { s.DNSTimeout = 0 },
	} {
		s := settings()
		change(&s)
		if _, err := New(s, &fakeHSS{}, noDNS{}, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New(settings(), nil, noDNS{}, nil); err == nil {
		t.Error("no HSS accepted")
	}
}

// TS 24.229 §5.3.2.1 — a tel URI the HSS does not know goes to the transit
// route when one is configured, with the Request-URI unchanged; a SIP URI, or
// no transit route, gets 404.
func TestTransit(t *testing.T) {
	unknown := cx.Answer{Result: cx.Result{Code: cx.UserUnknown, Experimental: true}}
	bgcf := func(s *Settings) { s.Transit = "sip:198.51.100.30:5060" }
	r := req(t, pcscf, invite)
	d := newICSCF(t, &fakeHSS{lia: unknown}, bgcf).Route(r)
	if d.Reject != 0 || len(d.Hops) != 1 || d.Hops[0].Dest.Addr.String() != "198.51.100.30:5060" ||
		len(d.Hops[0].Route) != 1 || d.Hops[0].Route[0] != "<sip:198.51.100.30:5060;lr>" {
		t.Fatalf("%+v", d)
	}
	if r.Msg.RequestURI != "tel:+15550002222" {
		t.Errorf("Request-URI %q", r.Msg.RequestURI)
	}
	sipURI := func(m *sip.Message) { m.RequestURI = "sip:bob@ims.example.net" }
	if d := newICSCF(t, &fakeHSS{lia: unknown}, bgcf).Route(req(t, pcscf, invite, sipURI)); d.Reject != 404 {
		t.Errorf("SIP URI: %d", d.Reject)
	}
	if d := newICSCF(t, &fakeHSS{lia: unknown}).Route(req(t, pcscf, invite)); d.Reject != 404 {
		t.Errorf("no transit route: %d", d.Reject)
	}
	// Not registered is not "does not exist": still 480.
	notReg := cx.Answer{Result: cx.Result{Code: cx.IdentityNotRegistered, Experimental: true}}
	if d := newICSCF(t, &fakeHSS{lia: notReg}, bgcf).Route(req(t, pcscf, invite)); d.Reject != 480 {
		t.Errorf("not registered: %d", d.Reject)
	}
	s := settings()
	s.Transit = "tel:+1"
	if s.Validate() == nil {
		t.Error("tel transit route accepted")
	}
}

// hostDNS resolves the names in it (A records only, no NAPTR or SRV).
type hostDNS map[string]string

func (hostDNS) LookupNAPTR(context.Context, string) ([]resolve.NAPTR, error) {
	return nil, nil // no NAPTR records: SRV, then A (RFC 3263 §4.1)
}
func (hostDNS) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("no")
}
func (d hostDNS) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	if a, ok := d[strings.ToLower(strings.TrimSuffix(host, "."))]; ok {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, errors.New("no")
}

func newICSCFWith(t *testing.T, h *fakeHSS, dns resolve.DNS, change ...func(*Settings)) *ICSCF {
	t.Helper()
	s := settings()
	for _, c := range change {
		c(&s)
	}
	i, err := New(s, h, dns, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// TS 24.229 §5.3.2.1 step 3 — a Request-URI in a PSI subdomain is resolved by
// our DNS and sent straight to the AS, with no HSS query; icid kept, our type
// 3 orig-ioi in place of the received IOIs.
func TestPSISubdomain(t *testing.T) {
	psi := func(s *Settings) { s.PSISubdomains = []string{"conf.ims.example.net"}; s.IOI = "ims.example.net" }
	dns := hostDNS{"conf.ims.example.net": "198.51.100.60"}
	h := &fakeHSS{}
	r := req(t, pcscf, invite, func(m *sip.Message) {
		m.RequestURI = "sip:factory@CONF.ims.example.net"
		m.Set("P-Charging-Vector", `icid-value=abc;orig-ioi=other.example;term-ioi=x;transit-ioi=t`)
	})
	d := newICSCFWith(t, h, dns, psi).Route(r)
	if d.Reject != 0 || len(d.Hops) != 1 || d.Hops[0].Dest.Addr.String() != "198.51.100.60:5060" || d.Hops[0].Route != nil {
		t.Fatalf("%+v", d)
	}
	if len(h.lir) != 0 {
		t.Errorf("HSS asked: %v", h.lir)
	}
	if got := r.Msg.Get("P-Charging-Vector"); got != `icid-value=abc;transit-ioi=t;orig-ioi="Type 3ims.example.net"` {
		t.Errorf("P-Charging-Vector %q", got)
	}
	if r.Msg.RequestURI != "sip:factory@CONF.ims.example.net" {
		t.Errorf("Request-URI %q", r.Msg.RequestURI)
	}

	// No P-Charging-Vector and no ioi: an icid is added, nothing else.
	r = req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = "sip:factory@conf.ims.example.net"; m.Del("P-Charging-Vector") })
	newICSCFWith(t, &fakeHSS{}, dns, func(s *Settings) { s.PSISubdomains = []string{"conf.ims.example.net"} }).Route(r)
	if got := r.Msg.Get("P-Charging-Vector"); !strings.HasPrefix(got, "icid-value=") || strings.Contains(got, "ioi") {
		t.Errorf("P-Charging-Vector %q", got)
	}

	// A name below the subdomain, or another domain, is looked up as before.
	for _, ruri := range []string{"sip:factory@a.conf.ims.example.net", "sip:bob@ims.example.net"} {
		h := &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: 2001}, ServerName: s1}}
		newICSCFWith(t, h, dns, psi).Route(req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = ruri }))
		if len(h.lir) != 1 {
			t.Errorf("%s: HSS not asked", ruri)
		}
	}

	// Not resolvable, or resolving to ourselves: 500, not a loop.
	for _, dns := range []hostDNS{{}, {"conf.ims.example.net": "198.51.100.5"}} {
		r := req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = "sip:factory@conf.ims.example.net" })
		if d := newICSCFWith(t, &fakeHSS{}, dns, psi).Route(r); d.Reject != 500 {
			t.Errorf("%v: %+v", dns, d)
		}
	}

	s := settings()
	s.PSISubdomains = []string{"sip:conf.ims.example.net"}
	s.IOI = "a b"
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "psi_subdomains") || !strings.Contains(err.Error(), "ims.ioi") {
		t.Errorf("Validate: %v", err)
	}
}
