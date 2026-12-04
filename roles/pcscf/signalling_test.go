package pcscf

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/diameter/codec"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sip"
)

func sigRig(t *testing.T, f *pcrf) (*rig, *pcrf) {
	r, f := rxRig(t, func(s *Settings) { s.RxNoAnswer, s.RxRegistration = rxReject, true }, f)
	synctest.Wait()
	return r, f
}

// notify sends a RAR, or an ASR with a cause, about session of m.
func (p *pcrf) notify(t *testing.T, m *codec.Message, action uint32) {
	t.Helper()
	req := codec.NewRequest(258, rx.AppID).Add(m.FindAVP(codec.CodeSessionID, 0), codec.NewUint32(513, codec.Vendor3GPP, 0x40, action)).Build()
	if v, _ := p.c.Handle(req).FindAVP(codec.CodeResultCode, 0).Uint32(); v != 2001 {
		t.Error("RAR answered", v)
	}
	synctest.Wait()
}

func (p *pcrf) abortWith(m *codec.Message, cause uint32) {
	p.c.Handle(codec.NewRequest(274, rx.AppID).Add(m.FindAVP(codec.CodeSessionID, 0), codec.NewUint32(500, codec.Vendor3GPP, 0x40, cause)).Build())
	synctest.Wait()
}

// refresh registers the phone again.
func (r *rig) refresh(code int, expires string) {
	r.t.Helper()
	m := r.to(r.in(phone, "udp", registerRequest("Contact", "<sip:198.18.3.50:5060>;expires="+expires)), icscf1)
	extra := []string{"Contact", "<sip:198.18.3.50:5060>;expires=" + expires, "Service-Route", "<sip:orig@198.18.25.52;lr>", "P-Associated-URI", "<sip:a@x>"}
	r.in(icscf1, "udp", answer(m, code, extra...))
	synctest.Wait()
}

// TS 29.214 §4.4.5 — what the request holds, and that nothing else is in it.
func TestSignallingRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, f := sigRig(t, &pcrf{code: 2001})
		f.expect(t, 1, 0)
		m := f.got[0]
		var actions []uint32
		for _, a := range m.FindAVPs(513, codec.Vendor3GPP) {
			v, _ := a.Uint32()
			actions = append(actions, v)
		}
		if len(actions) != 2 || actions[0] != 2 || actions[1] != 4 {
			t.Error(actions)
		}
		mc, _ := codec.DecodeGrouped(m.FindAVP(517, codec.Vendor3GPP))
		if len(mc) != 2 || mc[0].Code != 518 || mc[1].Code != 519 {
			t.Fatalf("%v", mc)
		}
		if v, _ := mc[0].Uint32(); v != 0 {
			t.Error("number", v)
		}
		sub, _ := codec.DecodeGrouped(mc[1])
		if len(sub) != 2 || sub[0].Code != 509 || sub[1].Code != 512 {
			t.Fatalf("%v", sub)
		}
		flow, _ := sub[0].Uint32()
		usage, _ := sub[1].Uint32()
		if flow != 0 || usage != 2 {
			t.Error(flow, usage)
		}
		if a := m.FindAVP(8, 0); a == nil || m.FindAVP(527, codec.Vendor3GPP) != nil {
			t.Error("address missing, or service information present")
		}
	})
}

func TestSignallingOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, f := newRxRig(t, rxReject)
		f.expect(t, 0, 0)
	})
}

// One session for a registration, closed at sign-off and at any other end.
func TestSignallingLife(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := sigRig(t, &pcrf{code: 2001})
		r.refresh(200, "3600")
		f.expect(t, 1, 0)
		r.refresh(200, "0")
		f.expect(t, 1, 1)
		time.Sleep(time.Minute)
		f.expect(t, 1, 1) // not twice
		if r.p.rx.Open() != 0 {
			t.Error("session left")
		}
	})
	synctest.Test(t, func(t *testing.T) {
		r, f := sigRig(t, &pcrf{code: 2001})
		r.p.Close()
		f.expect(t, 1, 1)
	})
	synctest.Test(t, func(t *testing.T) { // signs off, then registers again before the rest is gone
		r, f := sigRig(t, &pcrf{code: 2001})
		r.refresh(200, "0")
		r.refresh(200, "3600")
		f.expect(t, 2, 1)
	})
}

// The registration does not depend on the PCRF; the next REGISTER asks again.
func TestSignallingRefused(t *testing.T) {
	for _, c := range []struct {
		code uint32
		err  error
		str  int
	}{{code: 5065}, {code: 3002, str: 1}, {code: 2001, err: rx.ErrNoAnswer, str: 1}} {
		synctest.Test(t, func(t *testing.T) {
			r, f := sigRig(t, &pcrf{code: c.code, err: c.err})
			if n, _ := r.p.Counts(); n != 1 {
				t.Error("not registered")
			}
			f.expect(t, 1, c.str)
			f.mu.Lock()
			f.code, f.err = 2001, nil
			f.mu.Unlock()
			r.refresh(200, "3600")
			f.expect(t, 2, c.str)
			r.refresh(200, "3600")
			f.expect(t, 2, c.str)
		})
	}
}

// TS 24.229 §5.2.6.4.3 1), §5.2.6.4.7 1), §5.2.8.1.2.
func TestSignallingLost(t *testing.T) {
	for _, how := range []string{"loss", "release", "abort 0", "abort 2"} {
		synctest.Test(t, func(t *testing.T) {
			r, f := sigRig(t, &pcrf{code: 2001})
			inv := outgoing(r)
			r.in(sAddr, "tcp", okFor(inv))
			f.expect(t, 2, 0)
			switch how {
			case "loss":
				f.notify(t, f.got[0], 2)
			case "release":
				f.notify(t, f.got[0], 4)
			case "abort 0":
				f.abortWith(f.got[0], 0)
			case "abort 2":
				f.abortWith(f.got[0], 2)
			}
			out := callOnly(r.take())
			if len(out) == 0 || out[0].m.Method != "BYE" || out[0].d.Addr != sAddr || out[0].m.Get("Reason") != "SIP;cause=503" {
				t.Fatalf("%s: call not released, %d messages", how, len(out))
			}
			r.in(sAddr, "udp", sip.NewResponse(out[0].m, 200, "x"))
			f.expect(t, 2, 2) // both sessions
			if n, _ := r.p.Counts(); n != 1 {
				t.Error("registration gone")
			}
			for _, method := range []string{"MESSAGE", "INVITE"} {
				m := request(method, sAddr.String(), "Route", r.path())
				if c := r.to(r.in(sAddr, "udp", m), sAddr).StatusCode; c != 500 {
					t.Errorf("%s: %s answered %d", how, method, c)
				}
			}
			// A refused REGISTER proves nothing; a good one brings the phone back.
			r.refresh(403, "3600")
			if c := r.to(r.in(sAddr, "udp", request("MESSAGE", sAddr.String(), "Route", r.path())), sAddr).StatusCode; c != 500 {
				t.Error(how, c)
			}
			r.refresh(200, "3600")
			f.expect(t, 3, 2)
			if m := r.to(r.in(sAddr, "udp", request("MESSAGE", sAddr.String(), "Route", r.path())), phone); m.Method != "MESSAGE" {
				t.Error(how, "still refused")
			}
		})
	}
}

// A call that still rings is cancelled; TS 24.229 §5.2.8.1.1.
func TestSignallingLostWhileRinging(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := sigRig(t, &pcrf{code: 2001})
		inv := outgoing(r)
		r.in(sAddr, "tcp", answer(inv, 180))
		f.notify(t, f.got[0], 4)
		out := callOnly(r.take())
		c := r.to(out, sAddr)
		if c.Method != "CANCEL" || c.Get("Reason") != "SIP;cause=503" || r.to(out, phone).StatusCode != 500 {
			t.Error("not cancelled")
		}
	})
}

// Other events and causes leave the phone alone.
func TestSignallingOtherEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := sigRig(t, &pcrf{code: 2001})
		f.notify(t, f.got[0], 6)
		f.expect(t, 1, 0)
		f.abortWith(f.got[0], 1)
		f.expect(t, 1, 1)
		out := r.in(sAddr, "udp", request("MESSAGE", sAddr.String(), "Route", r.path()))
		if m := r.to(out, phone); m.Method != "MESSAGE" {
			t.Error("refused")
		}
	})
}

// News about an old session changes nothing for a phone that is back.
func TestSignallingLateNews(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := sigRig(t, &pcrf{code: 2001})
		reg := r.p.store.source(at(phone))
		old := reg.signal
		r.refresh(200, "0")
		r.refresh(200, "3600")
		r.p.signallingLost(reg, old, "late")
		f.expect(t, 2, 1)
		if reg.lost || !strings.HasPrefix(reg.token, "r") {
			t.Error("lost")
		}
	})
}
