package bgcf

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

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

var scscf = netip.MustParseAddrPort("198.51.100.5:5060")

func route(match string, targets ...Target) Route {
	return Route{Match: match, re: regexp.MustCompilePOSIX(match), Targets: targets}
}

func settings() Settings {
	return Settings{
		Addr:          netip.MustParseAddrPort("198.51.100.60:5060"),
		Host:          "bgcf.ims.example.net",
		Trusted:       []netip.Prefix{netip.MustParsePrefix("198.51.100.5/32")},
		TargetTimeout: 4 * time.Second,
		Routes: []Route{
			route(`^\+1555202`, Target{URI: "sip:198.51.100.80:5060;lr"}, Target{URI: "sip:198.51.100.81:5070;transport=tcp;lr"}),
			route(`^\+44`, Target{URI: "sip:198.51.100.90;lr", BGCF: true}),
			route(`^\+1`, Target{URI: "sip:198.51.100.85;lr"}),
		},
		Timers:     txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 32 * time.Second},
		DNSTimeout: time.Second,
	}
}

func newBGCF(t *testing.T, change ...func(*Settings)) *BGCF {
	t.Helper()
	s := settings()
	for _, c := range change {
		c(&s)
	}
	b, err := New(s, noDNS{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// request is an INVITE as the S-CSCF sends it to its default route, after
// the proxy removed our Route entry.
func request(t *testing.T, ruri, extra string) *proxy.Request {
	t.Helper()
	m, err := sip.ParseDatagram([]byte("INVITE " + ruri + " SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 198.51.100.5:5060;branch=z9hG4bK1\r\nMax-Forwards: 68\r\n" +
		"Record-Route: <sip:scscf.ims.example.net;lr>\r\n" +
		"From: <sip:+15552011111@ims.example.net>;tag=a\r\nTo: <" + ruri + ">\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\n" +
		"P-Served-User: <sip:+15552011111@ims.example.net>;sescase=orig;regstate=reg\r\n" +
		"P-Charging-Vector: icid-value=abc;orig-ioi=ims.example.net\r\n" +
		extra + "Content-Length: 0\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	return &proxy.Request{Src: transport.Source{Network: "udp", Remote: scscf}, Msg: m}
}

// sent is the request as the proxy sends it to a hop.
func sent(req *proxy.Request, h proxy.Hop) *sip.Message {
	m := req.Msg.Clone()
	if h.Route != nil {
		m.SetList("Route", h.Route)
	}
	if h.RequestURI != "" {
		m.RequestURI = h.RequestURI
	}
	if h.Edit != nil {
		h.Edit(m)
	}
	return m
}

func TestRoutes(t *testing.T) {
	for _, c := range []struct {
		name, ruri, extra string
		hops              []string // Dest of each hop
		route             string   // top Route of the first hop
		served            bool     // P-Served-User kept
	}{
		{"tel, two exits", "tel:+1-555-202-1234", "", []string{"udp 198.51.100.80:5060", "tcp 198.51.100.81:5070"}, "<sip:198.51.100.80:5060;lr>", false},
		{"user=phone", "sip:+15552021234@ims.example.net;user=phone", "", []string{"udp 198.51.100.80:5060", "tcp 198.51.100.81:5070"}, "<sip:198.51.100.80:5060;lr>", false},
		{"first match wins", "tel:+15551234567", "", []string{"udp 198.51.100.85:5060"}, "<sip:198.51.100.85;lr>", false},
		{"another network's BGCF keeps P-Served-User", "tel:+442071234567", "", []string{"udp 198.51.100.90:5060"}, "<sip:198.51.100.90;lr>", true},
		// RFC 4694 — the routing number of a ported number picks the route.
		{"rn", "tel:+15551234567;npdi;rn=+1-555-202-0000", "", []string{"udp 198.51.100.80:5060", "tcp 198.51.100.81:5070"}, "<sip:198.51.100.80:5060;lr>", false},
		{"rn in user=phone", "sip:+15551234567;npdi;rn=+15552020000@ims.example.net;user=phone", "", []string{"udp 198.51.100.80:5060", "tcp 198.51.100.81:5070"}, "<sip:198.51.100.80:5060;lr>", false},
		{"local rn not used", "tel:+15552021234;rn=1234;rn-context=+1", "", []string{"udp 198.51.100.80:5060", "tcp 198.51.100.81:5070"}, "<sip:198.51.100.80:5060;lr>", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBGCF(t)
			req := request(t, c.ruri, "Route: <sip:after.example.net;lr>\r\n")
			d := b.Route(req)
			if d.Reject != 0 || d.RecordRoute != "" {
				t.Fatalf("%+v", d)
			}
			var got []string
			for _, h := range d.Hops {
				got = append(got, h.Dest.Network+" "+h.Dest.Addr.String())
				if h.Wait != 4*time.Second || h.RequestURI != "" {
					t.Errorf("%+v", h)
				}
			}
			if strings.Join(got, ",") != strings.Join(c.hops, ",") {
				t.Fatalf("%v", got)
			}
			m := sent(req, d.Hops[0])
			r, _ := m.List("Route")
			if m.RequestURI != c.ruri || len(r) != 2 || r[0] != c.route || r[1] != "<sip:after.example.net;lr>" {
				t.Errorf("%s %v", m.RequestURI, r)
			}
			if (m.Get("P-Served-User") != "") != c.served || m.Get("P-Charging-Vector") != "icid-value=abc;orig-ioi=ims.example.net" {
				t.Errorf("%s", m.Bytes())
			}
		})
	}
}

func TestRefused(t *testing.T) {
	for _, c := range []struct {
		name, ruri, extra string
		code              int
		from              string
		change            func(*Settings)
	}{
		{"untrusted", "tel:+15552021234", "", 403, "192.0.2.1:5060", nil},
		{"no route", "tel:+33123456789", "", 404, "", nil},
		{"not a number", "sip:alice@ims.example.net", "", 404, "", nil},
		{"user=phone without user", "sip:ims.example.net;user=phone", "", 404, "", nil},
		{"bad digits", "tel:+1555x202", "", 404, "", nil},
		{"too long", "tel:+1234567890123456", "", 404, "", nil},
		// TS 24.229 §5.6.2 — a local number does not leave our network.
		{"local number refused", "tel:5552021234;phone-context=+1", "", 404, "", nil},
		{"local user=phone refused", "sip:5552021234@ims.example.net;user=phone", "", 404, "", nil},
		{"in dialog", "tel:+15552021234", "", 481, "", nil},
		{"no exit address", "tel:+15552021234", "", 500, "", func(s *Settings) {
			s.Routes = []Route{route(`^\+1`, Target{URI: "sip:nowhere.example.net;lr"})}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var change []func(*Settings)
			if c.change != nil {
				change = append(change, c.change)
			}
			b := newBGCF(t, change...)
			req := request(t, c.ruri, c.extra)
			if c.name == "in dialog" {
				req.Msg.Set("To", "<tel:+15552021234>;tag=x")
			}
			if c.from != "" {
				req.Src.Remote = netip.MustParseAddrPort(c.from)
			}
			if d := b.Route(req); d.Reject != c.code || len(d.Hops) != 0 {
				t.Fatalf("%+v", d)
			}
			if b.Refused.Load() != 1 {
				t.Error(b.Refused.Load())
			}
		})
	}
}

func TestLocalNumbers(t *testing.T) {
	b := newBGCF(t, func(s *Settings) { s.LocalNumbers = "sip:198.51.100.99;lr" })
	req := request(t, "tel:5552021234;phone-context=+1", "")
	d := b.Route(req)
	if d.Reject != 0 || len(d.Hops) != 1 || d.Hops[0].Dest.Addr.String() != "198.51.100.99:5060" {
		t.Fatalf("%+v", d)
	}
	if m := sent(req, d.Hops[0]); m.Get("Route") != "<sip:198.51.100.99;lr>" || m.Get("P-Served-User") != "" {
		t.Errorf("%s", m.Bytes())
	}
	if r := b.Routes(); len(r) != 4 || r[3].Match != "local numbers" || r[3].Tried != 1 || r[3].Targets[0].Tried != 1 {
		t.Errorf("%+v", r)
	}
}

// Operator decision 2026-12-12: the next exit on 408, 500 and 504 (503 the
// proxy always tries further); anything else goes back.
func TestTryNext(t *testing.T) {
	d := newBGCF(t).Route(request(t, "tel:+15552021234", ""))
	for code, want := range map[int]bool{408: true, 500: true, 504: true, 404: false, 486: false, 480: false, 403: false, 603: false, 302: false, 502: false} {
		if d.TryNext(code) != want {
			t.Errorf("%d", code)
		}
	}
}

// The counters follow a request through its exits.
func TestCounters(t *testing.T) {
	b := newBGCF(t)
	ok := func(code int) *sip.Message { return &sip.Message{StatusCode: code} }

	// First exit silent (given up by Wait), second answers 200.
	req := request(t, "tel:+15552021234", "")
	d := b.Route(req)
	sent(req, d.Hops[0])
	sent(req, d.Hops[1])
	d.OnResponse(ok(180), false)
	d.OnResponse(ok(200), false)
	d.OnResponse(ok(200), false) // repeated 2xx: counted once

	// First exit 504, second busy.
	d = b.Route(req)
	sent(req, d.Hops[0])
	d.TryNext(504)
	sent(req, d.Hops[1])
	d.OnResponse(ok(486), false)

	// Both given up: the proxy answers 408 itself.
	d = b.Route(req)
	sent(req, d.Hops[0])
	sent(req, d.Hops[1])
	d.OnResponse(ok(408), true)

	// Cancelled by the caller: no failure.
	d = b.Route(req)
	sent(req, d.Hops[0])
	d.OnResponse(ok(487), true)

	r := b.Routes()
	if r[0].Tried != 4 {
		t.Fatalf("%+v", r[0])
	}
	first, second := r[0].Targets[0], r[0].Targets[1]
	if first.Tried != 4 || first.Failed != 3 || first.Answered != 0 || first.Rejected != 0 {
		t.Errorf("first %+v", first)
	}
	if second.Tried != 3 || second.Answered != 1 || second.Rejected != 1 || second.Failed != 1 ||
		second.LastFailure != "no response, transport error or 503" || second.LastFailureAt.IsZero() {
		t.Errorf("second %+v", second)
	}
	if b.Requests.Load() != 4 || b.Routed.Load() != 4 || b.GivenUp.Load() != 4 || b.Refused.Load() != 0 {
		t.Errorf("%d %d %d %d", b.Requests.Load(), b.Routed.Load(), b.GivenUp.Load(), b.Refused.Load())
	}
	if r[1].Tried != 0 || r[1].Targets[0].Tried != 0 {
		t.Errorf("%+v", r[1])
	}
}

func TestLoadExample(t *testing.T) {
	if err := config.CheckPaths(&Config{}, RestartPaths); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"../../config/bgcf.example.yaml", os.Getenv("LABCFG")} {
		if p == "" {
			continue
		}
		var c Config
		if err := config.Load(p, &c); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if p != os.Getenv("LABCFG") {
			s, _ := c.Settings()
			if len(s.Routes) != 2 || len(s.Routes[0].Targets) != 2 || !s.Routes[1].Targets[0].BGCF || s.LocalNumbers != "" ||
				s.TargetTimeout != 4*time.Second || !s.Routes[0].re.MatchString("+15551234") {
				t.Errorf("%+v", s)
			}
		}
	}
}

func TestSettingsValidate(t *testing.T) {
	if err := settings().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Settings){
		"no host":           func(s *Settings) { s.Host = "" },
		"no trusted":        func(s *Settings) { s.Trusted = nil },
		"timeout zero":      func(s *Settings) { s.TargetTimeout = 0 },
		"timeout too long":  func(s *Settings) { s.TargetTimeout = 32 * time.Second },
		"local without lr":  func(s *Settings) { s.LocalNumbers = "sip:198.51.100.99" },
		"target without lr": func(s *Settings) { s.Routes[0].Targets[0].URI = "sip:198.51.100.80" },
		"target tel":        func(s *Settings) { s.Routes[0].Targets[0].URI = "tel:+1555;lr" },
		"target headers":    func(s *Settings) { s.Routes[0].Targets[0].URI = "sip:198.51.100.80;lr?X=1" },
		"no targets":        func(s *Settings) { s.Routes[0].Targets = nil },
		"too many targets": func(s *Settings) {
			for len(s.Routes[0].Targets) <= maxTargets {
				s.Routes[0].Targets = append(s.Routes[0].Targets, Target{URI: "sip:198.51.100.80;lr"})
			}
		},
		"no dns timeout": func(s *Settings) { s.DNSTimeout = 0 },
	} {
		s := settings()
		change(&s)
		if s.Validate() == nil {
			t.Error(name)
		}
	}
}

func FuzzNumber(f *testing.F) {
	for _, s := range []string{"tel:+1-555-202-1234", "tel:+15551234567;npdi;rn=+1-555-202-0000", "sip:+1555;rn=+1@h;user=phone",
		"tel:5552021234;phone-context=+1", "tel:+", "tel:;rn=+1", "sip:a@b;user=phone"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := sip.ParseURI(s)
		if err != nil {
			return
		}
		n, ok := numberOf(u)
		if !ok {
			return
		}
		if n.global != strings.HasPrefix(n.digits, "+") || n.global && !allDigits(n.digits[1:], maxE164) ||
			n.rn != "" && !allDigits(n.rn[1:], maxE164) || !n.global && !localDigits(n.digits) {
			t.Fatalf("%q: %+v", s, n)
		}
	})
}

// §5.6.2 — an exit through an IBCF of ours: the IBCF is the next hop, the
// exit the Route entry under it.
func TestThroughIBCF(t *testing.T) {
	b := newBGCF(t, func(s *Settings) {
		s.Routes = []Route{route(`^\+1`, Target{URI: "sip:198.51.100.80:5060;lr", IBCF: "sip:198.51.100.70;lr"})}
	})
	req := request(t, "tel:+15552021234", "Route: <sip:after.example.net;lr>\r\n")
	d := b.Route(req)
	if len(d.Hops) != 1 || d.Hops[0].Dest.Addr.String() != "198.51.100.70:5060" {
		t.Fatalf("%+v", d)
	}
	r, _ := sent(req, d.Hops[0]).List("Route")
	if strings.Join(r, ", ") != "<sip:198.51.100.70;lr>, <sip:198.51.100.80:5060;lr>, <sip:after.example.net;lr>" {
		t.Errorf("Route %v", r)
	}
	s := settings()
	s.Routes = []Route{route(`^\+1`, Target{URI: "sip:198.51.100.80;lr", IBCF: "sip:198.51.100.70"})}
	if s.Validate() == nil {
		t.Error("ibcf without lr accepted")
	}
}
