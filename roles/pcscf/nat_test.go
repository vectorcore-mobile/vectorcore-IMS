package pcscf

import (
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

// natPublic is the NAT between the PGW and us; phones behind it have their own
// addresses in 172.16.0.0/24.
var natPublic = netip.MustParseAddr("198.18.40.1")

// natRegister registers a phone behind the NAT and returns the 200 it got.
func natRegister(r *rig, port uint16, own, user string, extraVia string) *sip.Message {
	r.t.Helper()
	from := netip.AddrPortFrom(natPublic, port)
	m := registerRequest("Contact", "<sip:"+user+"@"+own+":5060>", "To", "<sip:"+user+"@"+home+">",
		"Authorization", `Digest username="`+user+`@`+home+`", realm="x", nonce="", response=""`)
	m.Set("Via", "SIP/2.0/UDP "+own+":5060;rport"+extraVia+";branch="+sip.NewBranch())
	m.Set("From", "<sip:"+user+"@"+home+">;tag="+sip.NewTag())
	fwd := r.to(r.in(from, "udp", m), icscf1)
	ok := answer(fwd, 200, "Contact", "<sip:"+user+"@"+own+":5060>;expires=600", "Service-Route", "<"+scscf+">",
		"P-Associated-URI", "<sip:"+user+"@"+home+">")
	return r.to(r.in(icscf1, "udp", ok), from)
}

// Two phones behind one NAT both stay registered, and each gets its own calls
// at the NAT port its REGISTER came from (TS 24.229 F.4.2, F.4.3.3).
func TestNATTwoPhones(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(s *Settings) { s.KeepUDP, s.KeepTCP = 29*time.Second, 120*time.Second })
		natRegister(r, 40001, "172.16.0.11", "a", "")
		natRegister(r, 40002, "172.16.0.12", "b", "")
		if n, _ := r.p.Counts(); n != 2 {
			t.Fatalf("%d registrations, want 2", n)
		}
		for _, c := range []struct {
			own  string
			port uint16
		}{{"172.16.0.11", 40001}, {"172.16.0.12", 40002}} {
			reg := r.p.store.source(place{natPublic, c.own})
			if reg == nil {
				t.Fatalf("%s not found", c.own)
			}
			inv := request("INVITE", sAddr.String(), "Route", "<sip:"+reg.token+"@"+self.String()+";lr>",
				"Contact", "<sip:far@198.18.25.105>")
			inv.RequestURI = "sip:x@" + c.own + ":5060"
			out := r.in(sAddr, "udp", inv)
			var got *sent
			for i := range out {
				if out[i].m.Method == "INVITE" {
					got = &out[i]
				}
			}
			if got == nil || got.d.Addr != netip.AddrPortFrom(natPublic, c.port) || got.d.Network != "udp" || !got.d.NoDial {
				t.Errorf("INVITE for %s went to %+v", c.own, got)
			}
		}
		// A request from a phone is known by its own address in Via.
		opt := request("OPTIONS", "172.16.0.12:5060")
		if len(r.in(netip.AddrPortFrom(natPublic, 40002), "udp", opt)) == 0 {
			t.Error("request from a registered phone behind the NAT discarded")
		}
		stranger := request("OPTIONS", "172.16.0.99:5060")
		if len(r.in(netip.AddrPortFrom(natPublic, 40009), "udp", stranger)) != 0 {
			t.Error("request from an unregistered phone behind the NAT answered")
		}
	})
}

// RFC 6223 — a phone behind the NAT that offers keep-alives is told how often.
func TestNATKeepAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(s *Settings) { s.KeepUDP, s.KeepTCP = 29*time.Second, 120*time.Second })
		ok := natRegister(r, 40001, "172.16.0.11", "a", ";keep")
		if v, _ := ok.TopVia(); !strings.Contains(ok.Get("Via"), ";keep=29") || v.Host != "172.16.0.11" {
			t.Errorf("Via: %s", ok.Get("Via"))
		}
		plain := natRegister(r, 40002, "172.16.0.12", "b", "")
		if strings.Contains(plain.Get("Via"), "keep") {
			t.Error("keep offered to a phone that did not ask")
		}
		// Not behind a NAT: the S-CSCF and the phone see each other's Via as before.
		m := r.to(r.in(phone, "udp", registerRequest("Via", "SIP/2.0/UDP "+phone.String()+";keep;branch="+sip.NewBranch())), icscf1)
		out := r.to(r.in(icscf1, "udp", answer(m, 200, "Contact", "<sip:198.18.3.50:5060>;expires=600", "Service-Route", "<"+scscf+">",
			"P-Associated-URI", "<sip:a@"+home+">")), phone)
		if strings.Contains(out.Get("Via"), "keep=") {
			t.Error("keep offered to a phone that is not behind a NAT")
		}
	})
}

// TS 29.214 §4.4.1 NOTE 6 — the PCRF gets the phone's own address, not the NAT's.
func TestNATRxAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &pcrf{code: 2001}
		r, f := rxRig(t, func(s *Settings) { s.RxNoAnswer, s.RxRegistration = rxReject, true }, f)
		natRegister(r, 40001, "172.16.0.11", "a", "")
		synctest.Wait()
		f.mu.Lock()
		defer f.mu.Unlock()
		last := f.got[len(f.got)-1]
		if a, ok := netip.AddrFromSlice(last.FindAVP(8, 0).Data); !ok || a != netip.MustParseAddr("172.16.0.11") {
			t.Errorf("Framed-IP-Address %v", last.FindAVP(8, 0).Data)
		}
	})
}

// TS 24.229 F.2.2.2 2) a) — with IPsec on, a phone behind a NAT that offers
// IPsec gets no answer, and nothing goes to the I-CSCF.
func TestNATDropsIPsec(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		m := r.reg(false, "Security-Client", client("7002"))
		m.Set("Via", "SIP/2.0/UDP 172.16.0.11:5060;rport;branch="+sip.NewBranch())
		if out := r.at(netip.AddrPortFrom(natPublic, 40001), 5060, "udp", m); len(out) != 0 {
			t.Errorf("%d messages sent", len(out))
		}
		if r.p.Discarded.Load() != 1 {
			t.Error("not counted")
		}
	})
}

func TestEndReason(t *testing.T) {
	for code, want := range map[int]string{487: "cancelled", 486: "refused 486", 603: "refused 603"} {
		if got := endReason(code); got != want {
			t.Errorf("%d: %q, want %q", code, got, want)
		}
	}
}
