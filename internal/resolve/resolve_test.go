package resolve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"vectorcore-ims/internal/sip"
)

type fake struct{}

func (fake) LookupSRV(_ context.Context, _, proto, name string) (string, []*net.SRV, error) {
	if name == "srv.example" && proto == "udp" {
		return "", []*net.SRV{{Target: "a.example.", Port: 5070}}, nil
	}
	if name == "tcp.srv" {
		return "", []*net.SRV{{Target: "a.example.", Port: 5080}, {Target: "b.example.", Port: 5081}}, nil
	}
	return "", nil, errors.New("none")
}

func (fake) LookupNAPTR(_ context.Context, name string) ([]NAPTR, error) {
	switch name {
	case "naptr.example":
		return []NAPTR{
			{50, 50, "s", "SIPS+D2T", "", "_sips._tcp.x"},
			{90, 20, "s", "SIP+D2U", "", "broken"},
			{90, 10, "S", "sip+d2t", "", "tcp.srv"},
			{100, 1, "s", "SIP+D2U", "", "udp.srv"},
		}, nil
	case "dead.example":
		return []NAPTR{{1, 1, "s", "SIP+D2U", "", "broken"}, {2, 1, "s", "SIP+D2T", "", "tcp.srv"}}, nil
	case "tls.example", "a.example":
		return []NAPTR{{1, 1, "s", "SIPS+D2T", "", "tcp.srv"}, {1, 1, "a", "SIP+D2U", "", "tcp.srv"}}, nil
	case "fail.example":
		return nil, errors.New("no answer")
	}
	return nil, nil
}

func (fake) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "missing.example" {
		return nil, errors.New("none")
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.9")}, nil
}

func TestURI(t *testing.T) {
	for in, want := range map[string]string{
		"sip:192.0.2.1":                   "[{udp 192.0.2.1:5060}]",
		"sip:[2001:db8::1]:5070":          "[{udp [2001:db8::1]:5070}]",
		"sip:192.0.2.1;transport=TCP":     "[{tcp 192.0.2.1:5060}]",
		"sip:h.example:5080":              "[{udp 192.0.2.9:5080}]",
		"sip:srv.example":                 "[{udp 192.0.2.9:5070}]",
		"sip:naptr.example":               "[{tcp 192.0.2.9:5080} {tcp 192.0.2.9:5081}]",
		"sip:naptr.example;transport=udp": "[{udp 192.0.2.9:5060}]",
		"sip:naptr.example:5060":          "[{udp 192.0.2.9:5060}]",
		"sip:tls.example":                 "[{udp 192.0.2.9:5060}]",
		"sip:srv.example:5060":            "[{udp 192.0.2.9:5060}]",
		"sip:h.example":                   "[{udp 192.0.2.9:5060}]",
		"sip:h.example;maddr=10.0.0.1":    "[{udp 10.0.0.1:5060}]",
	} {
		u, err := sip.ParseURI(in)
		if err != nil {
			t.Fatal(err)
		}
		got, err := URI(context.Background(), fake{}, u)
		if err != nil || fmt.Sprint(got) != want {
			t.Errorf("%s: %v %v, want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"sip:missing.example", "sip:dead.example", "sip:fail.example", "tel:+1", "sip:h;transport=sctp", "sips:h"} {
		u, _ := sip.ParseURI(in)
		if _, err := URI(context.Background(), fake{}, u); err == nil {
			t.Errorf("%s: accepted", in)
		}
	}
}

// A real DNS server on loopback, with a truncated UDP answer.
func TestClient(t *testing.T) {
	// The same free port for UDP and TCP; the TCP one may be taken, then a
	// new port is tried.
	var pc net.PacketConn
	var ln net.Listener
	for i := 0; ln == nil; i++ {
		p, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if l, err := net.Listen("tcp", p.LocalAddr().String()); err == nil {
			pc, ln = p, l
		} else if _ = p.Close(); i == 19 {
			t.Fatal(err)
		}
	}
	rr, _ := dns.NewRR(`big.example. 60 IN NAPTR 10 20 "s" "SIP+D2U" "" _sip._udp.big.example.`)
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		switch q.Question[0].Name {
		case "big.example.":
			if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
				m.Truncated = true
			} else {
				m.Answer = []dns.RR{rr}
			}
		case "none.example.":
			m.Rcode = dns.RcodeNameError
		default:
			m.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(m)
	})
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: ln, Handler: h}} {
		go func() { _ = s.ActivateAndServe() }()
		defer func() { _ = s.Shutdown() }()
	}
	c := NewClient(pc.LocalAddr().String(), time.Second)
	got, err := c.LookupNAPTR(context.Background(), "big.example")
	if want := (NAPTR{10, 20, "s", "SIP+D2U", "", "_sip._udp.big.example"}); err != nil || len(got) != 1 || got[0] != want {
		t.Errorf("%v %v", got, err)
	}
	if got, err := c.LookupNAPTR(context.Background(), "none.example"); err != nil || len(got) != 0 {
		t.Errorf("no such name: %v %v", got, err)
	}
	if _, err := c.LookupNAPTR(context.Background(), "x.example"); err == nil {
		t.Error("server failure accepted")
	}
}
