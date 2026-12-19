package mgcf

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/b2bua"
	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

var timers = txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 33 * time.Second}

var (
	inAddr  = netip.MustParseAddrPort("10.0.0.1:5060")
	outAddr = netip.MustParseAddrPort("10.0.0.2:5060")
)

// network joins the MGCF's two layers and test user agents over "TCP".
type network struct {
	t      *testing.T
	mu     sync.Mutex
	layers map[netip.AddrPort]*txn.Layer
	uas    map[netip.Addr]*ua
}

type wire struct {
	n    *network
	from netip.AddrPort
}

func (w wire) Send(d transport.Dest, b []byte, fail func(error)) {
	m, err := sip.ParseDatagram(b)
	if err != nil {
		w.n.t.Errorf("bad message sent: %v\n%s", err, b)
		return
	}
	w.n.mu.Lock()
	u, l := w.n.uas[d.Addr.Addr()], w.n.layers[d.Addr]
	w.n.mu.Unlock()
	switch {
	case u != nil:
		u.mu.Lock()
		u.inbox = append(u.inbox, m)
		u.mu.Unlock()
	case l != nil:
		go l.HandleSIP(transport.Source{Network: "tcp", Remote: w.from, Local: d.Addr}, m)
	default:
		go fail(fmt.Errorf("no one at %v", d.Addr))
	}
}

type ua struct {
	n     *network
	t     *testing.T
	name  string
	addr  netip.AddrPort
	mu    sync.Mutex
	inbox []*sip.Message
	fork  string // another To tag
}

func (u *ua) send(to netip.AddrPort, s string) {
	u.t.Helper()
	m, err := sip.ParseDatagram([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
	if err != nil {
		u.t.Fatalf("%s: %v\n%s", u.name, err, s)
	}
	u.sendMsg(to, m)
}

func (u *ua) sendMsg(to netip.AddrPort, m *sip.Message) {
	u.n.mu.Lock()
	l := u.n.layers[to]
	u.n.mu.Unlock()
	l.HandleSIP(transport.Source{Network: "tcp", Remote: u.addr, Local: to}, m)
	synctest.Wait()
}

func (u *ua) expect(what string) *sip.Message {
	u.t.Helper()
	synctest.Wait()
	u.mu.Lock()
	defer u.mu.Unlock()
	for len(u.inbox) > 0 {
		m := u.inbox[0]
		u.inbox = u.inbox[1:]
		if m.StatusCode == 100 {
			continue
		}
		got := m.Method
		if !m.IsRequest() {
			_, method, _ := m.CSeq()
			got = fmt.Sprintf("%d %s", m.StatusCode, method)
		}
		if got != what {
			u.t.Fatalf("%s: got %s, want %s\n%s", u.name, got, what, m.Bytes())
		}
		return m
	}
	u.t.Fatalf("%s: nothing received, want %s", u.name, what)
	return nil
}

func (u *ua) none() {
	u.t.Helper()
	synctest.Wait()
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, m := range u.inbox {
		if m.StatusCode != 100 {
			u.t.Fatalf("%s: unexpected\n%s", u.name, m.Bytes())
		}
	}
	u.inbox = nil
}

func (u *ua) reply(to netip.AddrPort, req *sip.Message, code int, extra, body string) {
	tag := u.name + "tag"
	if u.fork != "" {
		tag = u.fork
	}
	r := sip.NewResponse(req, code, tag)
	if code > 100 && code < 300 {
		r.Add("Contact", "<sip:"+u.name+"@"+u.addr.String()+";transport=tcp>")
	}
	for _, line := range strings.Split(extra, "\n") {
		if name, v, ok := strings.Cut(line, ": "); ok {
			r.Add(name, v)
		}
	}
	if body != "" {
		if r.Get("Content-Type") == "" {
			r.Add("Content-Type", "application/sdp")
		}
		r.Body = []byte(body)
	}
	u.sendMsg(to, r)
}

// engine answers like an rtpengine: each description comes back with its
// address.
type engine struct {
	mu       sync.Mutex
	commands []string
	raw      []string // the commands as sent
}

var cmdRE = regexp.MustCompile(`7:command\d+:(offer|answer|delete|ping)`)
var connRE = regexp.MustCompile(`IN IP4 [0-9.]+`) // c= and, as with "replace origin", o=

func (e *engine) Exchange(_ context.Context, _ netip.AddrPort, b []byte) ([]byte, error) {
	s := string(b)
	cmd := cmdRE.FindStringSubmatch(s)[1]
	if cmd == "ping" {
		return []byte("d6:result4:ponge"), nil
	}
	e.mu.Lock()
	e.commands = append(e.commands, cmd)
	e.raw = append(e.raw, s)
	e.mu.Unlock()
	if cmd == "delete" {
		return []byte("d6:result2:oke"), nil
	}
	body := s[strings.Index(s, "v=0"):]
	body = body[:strings.LastIndex(body, "\r\n")+2]
	body = connRE.ReplaceAllString(body, "IN IP4 10.9.9.9")
	return []byte(fmt.Sprintf("d6:result2:ok3:sdp%d:%se", len(body), body)), nil
}

func (e *engine) took() string {
	synctest.Wait()
	e.mu.Lock()
	defer e.mu.Unlock()
	out := strings.Join(e.commands, " ")
	e.commands = nil
	return out
}

// dns knows host names only (no NAPTR or SRV records).
type dns map[string]string

func (d dns) LookupNAPTR(context.Context, string) ([]resolve.NAPTR, error) { return nil, nil }
func (d dns) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}
func (d dns) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := d[host]; ok {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

type rig struct {
	t                           *testing.T
	x                           *MGCF
	e                           *b2bua.Engine
	rtp                         *engine
	bgcf, trunk, us, icscf1, i2 *ua
}

func settings() Settings {
	p := func(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }
	return Settings{Inside: inAddr, Outside: outAddr, Host: "mgcf.ims.example", IOI: "ims.example", Trusted: p("10.0.0.30/32"),
		ICSCF: []string{"sip:10.0.0.40:5060;transport=tcp;lr", "sip:10.0.0.41:5060;transport=tcp;lr"}, TargetTimeout: 2 * time.Second,
		CountryCode: "1", Answer: 3 * time.Minute, AddressComplete: 4 * time.Second,
		Trunks: []Trunk{
			{Name: "itu", Addresses: p("10.0.0.20/32"), URI: "sip:10.0.0.20:5060;transport=tcp", Variant: isup.ITU, Prefixes: []string{""}},
			{Name: "ansi", Addresses: p("10.0.0.21/32"), URI: "sip:10.0.0.21:5060;transport=tcp", Variant: isup.ANSI, Prefixes: []string{"1555"}},
		},
		Media: true, Timers: timers, DNSTimeout: time.Second}
}

func newRig(t *testing.T, set Settings) *rig {
	n := &network{t: t, layers: map[netip.AddrPort]*txn.Layer{}, uas: map[netip.Addr]*ua{}}
	r := &rig{t: t, rtp: &engine{}}
	log := slog.New(slog.DiscardHandler)
	var rc *rtpengine.Client
	if set.Media {
		var err error
		rc, err = rtpengine.New(rtpengine.Config{Servers: []netip.AddrPort{netip.MustParseAddrPort("10.9.9.9:2223")},
			Timeout: time.Second, Retransmit: 100 * time.Millisecond, PingInterval: time.Hour}, r.rtp, log)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		rc.Start(ctx)
	}
	x, err := New(set, dns{}, rc, log)
	if err != nil {
		t.Fatal(err)
	}
	r.x = x
	r.e = b2bua.New(b2bua.Config{Resolve: x.Resolve}, x, log)
	side := func(name string, a netip.AddrPort) *b2bua.Side {
		s := &b2bua.Side{Name: name, Wire: wire{n, a}, Contact: "sip:" + a.String() + ";transport=tcp", Timers: timers}
		l, err := txn.New(txn.Config{SentBy: a, MaxTransactions: 100, ServerTimers: func(transport.Source) txn.Timers { return timers }},
			wire{n, a}, r.e.Core(s), log)
		if err != nil {
			t.Fatal(err)
		}
		s.Layer = l
		n.layers[a] = l
		return s
	}
	x.Attach(r.e, side("inside", inAddr), side("outside", outAddr))
	mk := func(name, addr string) *ua {
		u := &ua{n: n, t: t, name: name, addr: netip.MustParseAddrPort(addr)}
		n.uas[u.addr.Addr()] = u
		return u
	}
	r.bgcf, r.trunk, r.us = mk("bgcf", "10.0.0.30:5060"), mk("trunk", "10.0.0.20:5060"), mk("us", "10.0.0.21:5060")
	r.icscf1, r.i2 = mk("icscf1", "10.0.0.40:5060"), mk("icscf2", "10.0.0.41:5060")
	synctest.Wait()
	return r
}
