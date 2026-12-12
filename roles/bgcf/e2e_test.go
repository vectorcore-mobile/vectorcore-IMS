package bgcf_test

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
	"vectorcore-ims/roles/bgcf"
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

var timers = txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 32 * time.Second}

// listen opens a SIP transport on a free loopback port (UDP and TCP).
func listen(t *testing.T) *transport.Server {
	t.Helper()
	srv, err := transport.Listen(netip.MustParseAddrPort("127.0.0.1:0"), transport.Limits{MaxMessageBytes: 65535,
		MaxTCPConnections: 10, TCPIdleTimeout: 5 * time.Second, TCPConnectTimeout: time.Second, TCPWriteTimeout: time.Second, TCPQueue: 10},
		slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Close(c)
	})
	return srv
}

// run puts a router behind the proxy and transaction layers, as cmd/* do.
func run(t *testing.T, srv *transport.Server, r proxy.Router) *txn.Layer {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	px, err := proxy.New(proxy.Config{TimerC: 181 * time.Second, Schemes: []string{"sip", "sips", "tel"}}, r, log)
	if err != nil {
		t.Fatal(err)
	}
	layer, err := txn.New(txn.Config{SentBy: srv.Addr(), MaxTransactions: 100,
		ServerTimers: func(transport.Source) txn.Timers { return timers }}, srv, px, log)
	if err != nil {
		t.Fatal(err)
	}
	px.Attach(layer, srv)
	srv.Start(layer)
	return layer
}

// An INVITE from the S-CSCF to the BGCF over real sockets: the first exit
// never answers and is given up after target_timeout, the second answers
// busy, which goes back unchanged (operator decision 2026-12-12).
func TestFailoverOverSockets(t *testing.T) {
	scscf := udp(t)
	silent := udp(t)
	exit := udp(t)
	srv := listen(t)
	b, err := bgcf.New(bgcf.Settings{Addr: srv.Addr(), Host: "bgcf.test",
		Trusted:       []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		TargetTimeout: time.Second,
		Routes:        []bgcf.Route{route(t, `^\+1555202`, "sip:"+silent.LocalAddr().String()+";lr", "sip:"+exit.LocalAddr().String()+";lr")},
		Timers:        timers, DNSTimeout: time.Second}, noDNS{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	run(t, srv, b)

	invite := "INVITE tel:+15552021234 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP " + scscf.LocalAddr().String() + ";branch=z9hG4bK" + strconv.FormatInt(time.Now().UnixNano(), 36) + "\r\n" +
		"Max-Forwards: 69\r\nRoute: <sip:" + srv.Addr().String() + ";lr>\r\n" +
		"Record-Route: <sip:" + scscf.LocalAddr().String() + ";lr>\r\n" +
		"From: <sip:+15552011111@ims.test>;tag=a\r\nTo: <tel:+15552021234>\r\nCall-ID: bgcf-e2e\r\nCSeq: 1 INVITE\r\n" +
		"P-Served-User: <sip:+15552011111@ims.test>;sescase=orig\r\nContact: <sip:" + scscf.LocalAddr().String() + ">\r\nContent-Length: 0\r\n\r\n"
	start := time.Now()
	if _, err := scscf.WriteTo([]byte(invite), net.UDPAddrFromAddrPort(srv.Addr())); err != nil {
		t.Fatal(err)
	}
	if m := read(t, silent, 3*time.Second); m == nil || m.Method != "INVITE" {
		t.Fatal("no INVITE at the first exit")
	}
	m := read(t, exit, 5*time.Second)
	if m == nil || m.Method != "INVITE" {
		t.Fatal("no INVITE at the second exit")
	}
	if time.Since(start) < time.Second {
		t.Errorf("second exit tried after %v", time.Since(start))
	}
	if r, _ := m.List("Route"); m.RequestURI != "tel:+15552021234" || len(r) != 1 || !strings.Contains(r[0], exit.LocalAddr().String()) ||
		m.Get("P-Served-User") != "" || strings.Contains(recordRoute(m), srv.Addr().String()) {
		t.Fatalf("%s", m.Bytes())
	}
	_, _ = exit.WriteTo(sip.NewResponse(m, 486, "x").Bytes(), net.UDPAddrFromAddrPort(srv.Addr()))
	for {
		r := read(t, scscf, 5*time.Second)
		if r == nil {
			t.Fatal("no final response at the S-CSCF")
		}
		if r.StatusCode < 200 {
			continue
		}
		if r.StatusCode != 486 {
			t.Fatalf("%d", r.StatusCode)
		}
		break
	}
	routes := b.Routes()
	if t1, t2 := routes[0].Targets[0], routes[0].Targets[1]; t1.Failed != 1 || t2.Rejected != 1 || b.GivenUp.Load() != 1 {
		t.Errorf("%+v %+v", t1, t2)
	}
}

func recordRoute(m *sip.Message) string {
	rr, _ := m.List("Record-Route")
	return strings.Join(rr, ",")
}

func udp(t *testing.T) net.PacketConn {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// read returns the next SIP message, or nil after wait.
func read(t *testing.T, c net.PacketConn, wait time.Duration) *sip.Message {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 65535)
	n, _, err := c.ReadFrom(buf)
	if err != nil {
		return nil
	}
	m, err := sip.ParseDatagram(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func route(t *testing.T, match string, uris ...string) bgcf.Route {
	t.Helper()
	var c bgcf.Config
	c.Routing.Routes = []bgcf.RouteConfig{{Match: match}}
	for _, u := range uris {
		c.Routing.Routes[0].Targets = append(c.Routing.Routes[0].Targets, bgcf.TargetConfig{URI: u})
	}
	r, err := bgcf.CompileRoutes(c.Routing.Routes)
	if err != nil {
		t.Fatal(err)
	}
	return r[0]
}
