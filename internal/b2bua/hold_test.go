package b2bua

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

// RFC 3261 §12.2.1.1 — the CSeq of a BYE is above that of an earlier PRACK.
func TestCSeqAfterPrack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("Supported: 100rel\r\n", sdp))
		inv := r.bob.expect("INVITE")
		r.bob.reply(outAddr, inv, 183, "bob1", "Require: 100rel\r\nRSeq: 7", "")
		p := r.alice.expect("183 INVITE")
		tag := tagOf(p.Get("To"))
		r.alice.send(inAddr, inDialogReq("PRACK", 11, tag, "RAck: "+p.Get("RSeq")+" 10 INVITE\r\n", ""))
		prack := r.bob.expect("PRACK")
		r.bob.reply(outAddr, prack, 200, "bob1", "", "")
		r.alice.expect("200 PRACK")
		r.bob.reply(outAddr, inv, 200, "bob1", "", "")
		r.alice.expect("200 INVITE")
		r.alice.send(inAddr, inDialogReq("ACK", 10, tag, "", ""))
		r.bob.expect("ACK")
		r.alice.send(inAddr, inDialogReq("BYE", 12, tag, "", ""))
		bye := r.bob.expect("BYE")
		a, _, _ := prack.CSeq()
		b, _, _ := bye.CSeq()
		if b <= a {
			t.Errorf("CSeq of the BYE %d, of the PRACK before it %d", b, a)
		}
	})
}

type maker struct {
	*handler
	seen []string
}

func (m *maker) Made(_ *Call, in, out *sip.Message, toward *Leg) {
	s := toward.Side.Name + " "
	if out.IsRequest() {
		s += out.Method
	} else {
		s += itoa(out.StatusCode)
	}
	if in != nil {
		s += " for " + in.Method
	}
	m.mu.Lock()
	m.seen = append(m.seen, s)
	m.mu.Unlock()
}

func (m *maker) took() string {
	synctest.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	s := strings.Join(m.seen, ", ")
	m.seen = nil
	return s
}

func TestMade(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		m := &maker{handler: r.h}
		r.e.h = m
		_, ok := r.answered()
		r.alice.send(inAddr, inDialogReq("BYE", 11, tagOf(ok.Get("To")), "", ""))
		if got := m.took(); got != "inside 200 for BYE, outside BYE for BYE" {
			t.Error(got)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		m := &maker{handler: r.h}
		r.e.h = m
		r.alice.send(inAddr, invite("", sdp))
		r.bob.reply(outAddr, r.bob.expect("INVITE"), 180, "bob1", "", "")
		r.alice.expect("180 INVITE")
		r.alice.send(inAddr, strings.Replace(strings.Replace(invite("", ""), "INVITE sip", "CANCEL sip", 1), "10 INVITE", "10 CANCEL", 1))
		if got := m.took(); got != "inside 487 for CANCEL, outside CANCEL for CANCEL" {
			t.Error(got)
		}
	})
}

// A caller without 100rel gets an unreliable 1xx, and the PRACK is ours.
func TestReliableEndsHere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("", sdp))
		inv := r.bob.expect("INVITE")
		r.bob.reply(outAddr, inv, 180, "bob1", "Require: 100rel\r\nRSeq: 7", "")
		p := r.alice.expect("180 INVITE")
		if p.Get("Require") != "" || p.Get("RSeq") != "" {
			t.Errorf("reliable to a caller that cannot:\n%s", p.Bytes())
		}
		prack := r.bob.expect("PRACK")
		if !strings.HasPrefix(prack.Get("RAck"), "7 ") {
			t.Errorf("RAck %q", prack.Get("RAck"))
		}
		r.bob.reply(outAddr, prack, 200, "bob1", "", "")
		r.alice.none()
	})
}

func TestDropAndProvisional(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.h.relay = func(c *Call, in, _ *sip.Message, _ *Leg) int {
			if in.IsRequest() {
				c.After(time.Second, func() { c.Provisional(183, func(m *sip.Message) { m.Add("X-Ours", "1") }) })
			}
			if in.StatusCode == 183 {
				return Drop
			}
			return 0
		}
		r.alice.send(inAddr, invite("", sdp))
		inv := r.bob.expect("INVITE")
		r.bob.reply(outAddr, inv, 183, "bob1", "", "")
		r.alice.none()
		time.Sleep(time.Second)
		ours := r.alice.expect("183 INVITE")
		r.bob.reply(outAddr, inv, 200, "bob1", "", "")
		ok := r.alice.expect("200 INVITE")
		if ours.Get("X-Ours") != "1" || tagOf(ours.Get("To")) != tagOf(ok.Get("To")) {
			t.Errorf("our 183:\n%s\n200:\n%s", ours.Bytes(), ok.Bytes())
		}
	})
}

// Two forks of the B side are one dialog to the A side.
func TestOneDialog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		route := r.h.route
		r.h.route = func(m *Incoming) Decision { d := route(m); d.OneDialog = true; return d }
		r.alice.send(inAddr, invite("Supported: 100rel\r\n", sdp))
		inv := r.bob.expect("INVITE")
		r.bob.reply(outAddr, inv, 180, "bob1", "Require: 100rel\r\nRSeq: 1", "")
		p1 := r.alice.expect("180 INVITE")
		r.bob.reply(outAddr, inv, 180, "bob2", "Require: 100rel\r\nRSeq: 5", "")
		p2 := r.alice.expect("180 INVITE")
		tag := tagOf(p1.Get("To"))
		if tag != tagOf(p2.Get("To")) || p1.Get("RSeq") == p2.Get("RSeq") {
			t.Fatalf("To %q and %q, RSeq %s and %s", p1.Get("To"), p2.Get("To"), p1.Get("RSeq"), p2.Get("RSeq"))
		}
		r.alice.send(inAddr, inDialogReq("PRACK", 11, tag, "RAck: "+p2.Get("RSeq")+" 10 INVITE\r\n", ""))
		prack := r.bob.expect("PRACK")
		if tagOf(prack.Get("To")) != "bob2" || !strings.HasPrefix(prack.Get("RAck"), "5 ") {
			t.Errorf("PRACK to the wrong fork:\n%s", prack.Bytes())
		}
		r.bob.reply(outAddr, prack, 200, "bob2", "", "")
		r.alice.expect("200 PRACK")
		r.bob.reply(outAddr, inv, 200, "bob2", "", "")
		r.alice.expect("200 INVITE")
		r.alice.send(inAddr, inDialogReq("ACK", 10, tag, "", ""))
		if ack := r.bob.expect("ACK"); tagOf(ack.Get("To")) != "bob2" {
			t.Errorf("ACK to %q", ack.Get("To"))
		}
		r.alice.send(inAddr, inDialogReq("BYE", 12, tag, "", ""))
		if bye := r.bob.expect("BYE"); tagOf(bye.Get("To")) != "bob2" {
			t.Errorf("BYE to %q", bye.Get("To"))
		}
	})
}

func (r *rig) holding() {
	route := r.h.route
	r.h.route = func(m *Incoming) Decision {
		d := route(m)
		d.Hold = &Hold{First: func(_ *Call, _, out *sip.Message) int { out.Add("X-Held", "1"); return 0 },
			Request: func(_ *Call, req, _ *sip.Message) (int, bool) { return 0, req.Method == "UPDATE" }}
		return d
	}
}

func TestHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.holding()
		r.alice.send(inAddr, invite("Supported: 100rel\r\n", sdp))
		p := r.alice.expect("183 INVITE")
		r.bob.none()
		if p.Get("X-Held") != "1" || p.Get("RSeq") != "1" || p.Get("Record-Route") == "" {
			t.Errorf("183:\n%s", p.Bytes())
		}
		time.Sleep(600 * time.Millisecond)
		r.alice.expect("183 INVITE") // RFC 3262 §3: again until the PRACK
		tag := tagOf(p.Get("To"))
		r.alice.send(inAddr, inDialogReq("PRACK", 11, tag, "RAck: 9 10 INVITE\r\n", ""))
		r.alice.expect("481 PRACK")
		r.alice.send(inAddr, inDialogReq("PRACK", 12, tag, "RAck: 1 10 INVITE\r\n", ""))
		r.alice.expect("200 PRACK")
		r.bob.none()
		r.alice.send(inAddr, inDialogReq("UPDATE", 13, tag, "", ""))
		r.alice.expect("200 UPDATE")
		inv := r.bob.expect("INVITE")
		r.bob.reply(outAddr, inv, 180, "bob1", "Require: 100rel\r\nRSeq: 3", "")
		p = r.alice.expect("180 INVITE")
		if p.Get("RSeq") != "2" || tagOf(p.Get("To")) != tag {
			t.Errorf("180 in another dialog or with another RSeq:\n%s", p.Bytes())
		}
		r.alice.send(inAddr, inDialogReq("PRACK", 14, tag, "RAck: 2 10 INVITE\r\n", ""))
		r.bob.reply(outAddr, r.bob.expect("PRACK"), 200, "bob1", "", "")
		r.alice.expect("200 PRACK")
		r.bob.reply(outAddr, inv, 200, "bob1", "", "")
		r.alice.expect("200 INVITE")
		r.alice.send(inAddr, inDialogReq("ACK", 10, tag, "", ""))
		r.bob.expect("ACK")
		r.alice.send(inAddr, inDialogReq("BYE", 15, tag, "", ""))
		r.alice.expect("200 BYE")
		r.bob.reply(outAddr, r.bob.expect("BYE"), 200, "bob1", "", "")
		r.alice.none()
	})
}

func TestHoldEnds(t *testing.T) {
	for name, c := range map[string]struct {
		do   func(r *rig, tag string)
		want []string
	}{
		"no PRACK": {func(*rig, string) { time.Sleep(33 * time.Second) }, []string{"504 INVITE"}},
		"BYE":      {func(r *rig, tag string) { r.alice.send(inAddr, inDialogReq("BYE", 11, tag, "", "")) }, []string{"200 BYE", "487 INVITE"}},
		"CANCEL": {func(r *rig, _ string) {
			r.alice.send(inAddr, strings.Replace(strings.Replace(invite("", ""), "INVITE sip", "CANCEL sip", 1), "10 INVITE", "10 CANCEL", 1))
		}, []string{"200 CANCEL", "487 INVITE"}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t)
				defer r.e.Close()
				r.holding()
				r.alice.send(inAddr, invite("Supported: 100rel\r\n", sdp))
				tag := tagOf(r.alice.expect("183 INVITE").Get("To"))
				c.do(r, tag)
				synctest.Wait()
				var got []string
				r.alice.mu.Lock()
				for _, m := range r.alice.inbox {
					if _, method, _ := m.CSeq(); m.StatusCode != 183 && m.StatusCode != 100 {
						got = append(got, itoa(m.StatusCode)+" "+method)
					}
				}
				r.alice.mu.Unlock()
				if len(got) < len(c.want) {
					t.Fatalf("got %v, want %v", got, c.want)
				}
				for i, w := range c.want {
					if got[i] != w {
						t.Errorf("got %v, want %v", got, c.want)
					}
				}
				r.bob.none()
				if e := r.h.endedWith(); len(e) != 1 {
					t.Errorf("ended %v", e)
				}
			})
		})
	}
}
