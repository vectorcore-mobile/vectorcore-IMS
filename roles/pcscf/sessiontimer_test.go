package pcscf

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

// RFC 4028 §8.1 on requests.
func TestAskRefresh(t *testing.T) {
	p := &PCSCF{}
	p.cur.Store(&live{set: Settings{SessionInterval: 600 * time.Second}})
	for _, c := range []struct {
		name, se, minSE, supported string
		method                     string
		want                       string // Session-Expires passed on; "-" unchanged and not asked
		uacTimer                   bool
	}{
		{"inserted", "", "", "100rel, timer", "INVITE", "600", true},
		{"lowered, refresher kept", "1800;refresher=uac", "90", "timer", "INVITE", "600;refresher=uac", true},
		{"shorter kept", "300", "", "", "UPDATE", "300", false},
		{"not below Min-SE", "1800", "1200", "timer", "INVITE", "1200", true},
		{"raised to Min-SE", "100", "200", "timer", "INVITE", "200", true},
		{"inserted at Min-SE", "", "900", "", "INVITE", "900", false},
		{"unreadable", "soon", "", "timer", "INVITE", "-", false},
		{"unreadable Min-SE", "1800", "x", "timer", "INVITE", "-", false},
		{"not a refresh", "", "", "timer", "MESSAGE", "-", false},
	} {
		m := request(c.method, phone.String())
		for h, v := range map[string]string{"Session-Expires": c.se, "Min-SE": c.minSE, "Supported": c.supported} {
			if v != "" {
				m.Set(h, v)
			}
		}
		ask := p.askRefresh(m)
		switch {
		case c.want == "-":
			if ask != nil || m.Get("Session-Expires") != c.se {
				t.Errorf("%s: changed to %q", c.name, m.Get("Session-Expires"))
			}
		case ask == nil || m.Get("Session-Expires") != c.want || ask.uacTimer != c.uacTimer:
			t.Errorf("%s: %q %+v", c.name, m.Get("Session-Expires"), ask)
		}
	}
	off := &PCSCF{}
	off.cur.Store(&live{})
	m := request("INVITE", phone.String())
	if off.askRefresh(m) != nil || m.Count("Session-Expires") != 0 {
		t.Error("asked with session timers off")
	}
}

func sessionsOn(s *Settings) {
	s.SessionInterval = 1800 * time.Second
	s.RxNoAnswer, s.RxReleaseWait = rxContinue, time.Second
}

// An outgoing call whose far side does not support session timers, and whose
// BYE never comes: the phone is told to refresh, and the call ends when it
// does not. TS 24.229 §5.2.8.3, RFC 4028 §8.2, §8.3.
// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frame 20 (Supported: timer, no Session-Expires)
func TestSessionExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := rxRig(t, sessionsOn, &pcrf{code: 2001})
		inv := outgoing(r)
		if inv.Get("Session-Expires") != "1800" {
			t.Errorf("Session-Expires passed on: %q", inv.Get("Session-Expires"))
		}
		out := r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		if out.Get("Session-Expires") != "1800;refresher=uac" || !hasTag(out, "Require", "timer") {
			t.Errorf("200 to the phone: %s", out.Bytes())
		}
		f.expect(t, 1, 0)
		time.Sleep(1800*time.Second - time.Millisecond)
		if _, d := r.p.Counts(); d != 1 {
			t.Fatal("ended too early")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if _, d := r.p.Counts(); d != 0 {
			t.Error("call held after its session expired")
		}
		f.expect(t, 1, 1)
		for _, s := range callOnly(r.take()) {
			t.Errorf("sent on expiry: %s", s.m.Bytes()) // RFC 4028 §8.3: no BYE
		}
	})
}

// A refresh moves the expiration on; one the far side refused does not.
func TestSessionRefreshed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := rxRig(t, sessionsOn, &pcrf{code: 2001})
		inv := outgoing(r)
		ok := okFor(inv)
		ok.Set("Session-Expires", "600;refresher=uas")
		ok.Set("Require", "timer")
		out := r.to(r.in(sAddr, "tcp", ok), phone)
		if out.Get("Session-Expires") != "600;refresher=uas" {
			t.Errorf("Session-Expires changed in the 2xx: %q", out.Get("Session-Expires"))
		}
		rr, _ := uris(out, "Record-Route")
		update := func(cseq string) *sip.Message {
			msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
			m := msgs[29].Clone()
			m.Method = "UPDATE"
			m.Set("CSeq", cseq+" UPDATE")
			m.Set("Via", "SIP/2.0/UDP "+sAddr.String()+";branch="+sip.NewBranch())
			m.SetList("Route", bracket(rr[len(rr)-1:]))
			m.Set("From", out.Get("To"))
			m.Set("Session-Expires", "600;refresher=uac")
			m.Set("Supported", "timer")
			return m
		}
		time.Sleep(300 * time.Second)
		up := r.to(r.in(sAddr, "udp", update("10")), phone)
		if up.Get("Session-Expires") != "600;refresher=uac" {
			t.Errorf("refresh to the phone: %q", up.Get("Session-Expires"))
		}
		answered := sip.NewResponse(up, 200, "x")
		answered.Set("Session-Expires", "600;refresher=uac")
		r.in(phone, "udp", answered)
		// Refused: the expiration stays where the first refresh put it.
		time.Sleep(300 * time.Second)
		up = r.to(r.in(sAddr, "udp", update("11")), phone)
		r.in(phone, "udp", sip.NewResponse(up, 500, "x"))
		time.Sleep(300*time.Second - time.Millisecond)
		if _, d := r.p.Counts(); d != 1 {
			t.Fatal("the refresh did not count")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if _, d := r.p.Counts(); d != 0 {
			t.Error("a refused refresh moved the expiration")
		}
		f.expect(t, 1, 1)
	})
}

// An incoming call: the S-CSCF's Session-Expires is lowered to ours, and the
// phone's 2xx sets the expiration.
// pcap: testdata/pcaps/volte-iphone-nokia-calls.pcap frame 28 (Session-Expires: 1800, Min-SE: 90)
func TestSessionIncoming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := rxRig(t, func(s *Settings) { sessionsOn(s); s.SessionInterval = 600 * time.Second }, &pcrf{code: 2001})
		msgs, _, _ := load(t, "volte-iphone-nokia-calls.pcap")
		inv := withSDP(msgs[27].Clone(), farSDP)
		inv.Set("Route", r.path())
		to := r.to(r.in(sAddr, "udp", inv), phone)
		if !strings.HasPrefix(to.Get("Session-Expires"), "600") {
			t.Errorf("to the phone: %q", to.Get("Session-Expires"))
		}
		ok := withSDP(answer(to, 200, "Contact", "<sip:198.18.3.50:5060>", "Session-Expires", "600;refresher=uac", "Require", "timer"), farSDP)
		ok.Set("To", to.Get("To")+";tag=ue")
		r.to(r.in(phone, "udp", ok), sAddr)
		f.expect(t, 1, 0)
		time.Sleep(600 * time.Second)
		synctest.Wait()
		if _, d := r.p.Counts(); d != 0 {
			t.Error("call held after its session expired")
		}
		f.expect(t, 1, 1)
	})
}

// When neither side supports session timers nothing expires
// (TS 24.229 §5.2.7.2 NOTE 1), and the 2xx is passed on unchanged.
func TestSessionUnsupported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := rxRig(t, sessionsOn, &pcrf{code: 2001})
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		m := msgs[19].Clone()
		m.Set("Supported", "100rel")
		inv := r.to(r.in(phone, "tcp", m), sAddr)
		out := r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		if out.Count("Session-Expires") != 0 || hasTag(out, "Require", "timer") {
			t.Errorf("200 to the phone: %s", out.Bytes())
		}
		time.Sleep(1800*time.Second + time.Minute) // past the interval; the registration lasts longer
		if _, d := r.p.Counts(); d != 1 {
			t.Error("a call without session timers ended")
		}
	})
}
