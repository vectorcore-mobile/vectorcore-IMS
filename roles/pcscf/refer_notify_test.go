package pcscf

import (
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

// inCall makes requests in a dialog, from the phone and from the core side.
type inCall struct {
	r                   *rig
	f                   *pcrf
	callID              string
	ue, far             string // From or To of each side, with tag
	ueRoutes, farRoutes []string
	cseq                int
}

// send passes a request through the P-CSCF and answers it with code. It returns
// the request as passed on, nil if it was not.
func (c *inCall) send(fromUE bool, method string, code int, extra ...string) *sip.Message {
	src, dst, from, to, routes := sAddr, phone, c.far, c.ue, c.farRoutes
	if fromUE {
		src, dst, from, to, routes = phone, sAddr, c.ue, c.far, c.ueRoutes
	}
	c.cseq++
	m := request(method, src.String(), append([]string{"From", from, "To", to, "Call-ID", c.callID,
		"CSeq", strconv.Itoa(100+c.cseq) + " " + method}, extra...)...)
	m.SetList("Route", bracket(routes))
	for _, s := range c.r.in(src, "udp", m) {
		switch {
		case s.d.Addr == dst && s.m.Method == method:
			ok := answer(s.m, code)
			ok.Set("To", s.m.Get("To"))
			if v := s.m.Get("Expires"); v != "" {
				ok.Set("Expires", v)
			}
			c.r.in(dst, "udp", ok)
			return s.m
		case s.d.Addr == src && s.m.StatusCode >= 300:
			c.r.t.Logf("%s refused: %d", method, s.m.StatusCode)
		}
	}
	return nil
}

// madeCall is an answered call made by the phone.
// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap
func madeCall(t *testing.T) *inCall {
	r, f := newRxRig(t, rxContinue)
	msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
	inv := outgoing(r)
	toCore, _ := uris(inv, "Record-Route")
	ok := r.to(r.in(sAddr, "udp", okFor(inv)), phone)
	rr, _ := uris(ok, "Record-Route")
	return &inCall{r: r, f: f, callID: inv.Get("Call-ID"), ue: msgs[19].Get("From"), far: ok.Get("To"),
		ueRoutes: reverse(rr), farRoutes: toCore}
}

// receivedCall is an answered call to the phone.
// pcap: testdata/pcaps/volte-iphone-nokia-calls.pcap frame 28
func receivedCall(t *testing.T) *inCall {
	r, f := newRxRig(t, rxContinue)
	msgs, _, _ := load(t, "volte-iphone-nokia-calls.pcap")
	inv := withSDP(msgs[27].Clone(), farSDP)
	inv.Set("Route", r.path())
	to := r.to(r.in(sAddr, "udp", inv), phone)
	rr, _ := uris(to, "Record-Route")
	ok := withSDP(answer(to, 200, "Contact", "<sip:198.18.3.50:5060>"), strings.NewReplacer("198.18.25.105", "198.18.3.50", "11760", "49120").Replace(farSDP))
	ok.Set("To", to.Get("To")+";tag=ue")
	back := r.to(r.in(phone, "udp", ok), sAddr)
	own, _ := uris(back, "Record-Route")
	return &inCall{r: r, f: f, callID: inv.Get("Call-ID"), ue: ok.Get("To"), far: inv.Get("From"),
		ueRoutes: rr, farRoutes: own[:1]}
}

// alive checks that the call and its Rx session are still there, then that
// the phone's BYE reaches the core and ends both.
func (c *inCall) alive(t *testing.T) {
	t.Helper()
	if _, str := c.f.count(); str != 0 {
		t.Errorf("the Rx session of the call was closed (%d STR)", str)
	}
	if n := len(c.r.p.Calls()); n != 1 {
		t.Errorf("%d calls, want 1", n)
	}
	if c.send(true, "BYE", 200) == nil {
		t.Error("the phone's BYE was not passed to the core")
	}
	if _, str := c.f.count(); str != 1 {
		t.Errorf("%d STR after the BYE, want 1", str)
	}
	if _, d := c.r.p.Counts(); d != 0 {
		t.Errorf("%d dialogs left after the BYE", d)
	}
}

// RFC 3515 §2.4.6, §2.4.7, RFC 6665 §4.5.2 — the subscription a REFER makes
// shares the dialog of the call; its last NOTIFY does not end the call.
func TestReferNotifyLeavesCall(t *testing.T) {
	for name, call := range map[string]func(*testing.T) *inCall{"made": madeCall, "received": receivedCall} {
		for _, byUE := range []bool{true, false} {
			who := " REFER from core"
			if byUE {
				who = " REFER from phone"
			}
			t.Run(name+who, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c := call(t)
					if c.send(byUE, "REFER", 202, "Refer-To", "<sip:c@x>") == nil {
						t.Fatal("REFER not passed on")
					}
					for _, state := range []string{"active;expires=120", "terminated;reason=noresource"} {
						if c.send(!byUE, "NOTIFY", 200, "Event", "refer", "Subscription-State", state) == nil {
							t.Fatalf("NOTIFY %s not passed on", state)
						}
					}
					c.alive(t)
				})
			})
		}
	}
}

// RFC 6665 §4.5.2 — a subscription made inside a call runs out on its own.
func TestSubscriptionInCallExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := madeCall(t)
		if c.send(true, "SUBSCRIBE", 200, "Event", "conference", "Expires", "60") == nil {
			t.Fatal("SUBSCRIBE not passed on")
		}
		time.Sleep(60*time.Second + 65*c.r.p.cfg().Timers.T1)
		synctest.Wait()
		c.alive(t)
	})
}

// RFC 6665 §4.4.1 — the last NOTIFY still ends a dialog made by the phone's
// own SUBSCRIBE.
// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frame 13
func TestLastNotifyEndsSubscription(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		_, before := r.p.Counts()
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		sub := msgs[12]
		fwd := r.to(r.in(phone, "udp", sub), sAddr)
		rr, _ := uris(fwd, "Record-Route")
		r.in(sAddr, "udp", answer(fwd, 200, "Expires", "3600"))
		c := &inCall{r: r, callID: sub.Get("Call-ID"), ue: sub.Get("From"), far: sub.Get("To") + ";tag=far", farRoutes: rr}
		for _, s := range []struct {
			state string
			left  int
		}{{"active;expires=3600", 1}, {"terminated;reason=noresource", 0}} {
			if c.send(false, "NOTIFY", 200, "Event", "reg", "Subscription-State", s.state) == nil {
				t.Fatalf("NOTIFY %s not passed on", s.state)
			}
			if _, d := r.p.Counts(); d-before != s.left {
				t.Errorf("after %s: %d dialogs, want %d", s.state, d-before, s.left)
			}
		}
	})
}
