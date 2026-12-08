package scscf

import (
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

const testIOI = "home.example.net"

// TS 24.229 §7.2A.5.2.1.
func TestIOIValue(t *testing.T) {
	for typ, want := range map[int]string{ioiType1: `"Type 1h.net"`, ioiType2: "h.net", ioiType3: `"Type 3h.net"`} {
		if got := ioiValue(typ, "h.net"); got != want {
			t.Errorf("type %d: %s", typ, got)
		}
	}
	s := settings()
	s.IOI = "a b"
	if s.Validate() == nil {
		t.Error("an IOI that is not a token was accepted")
	}
}

// respond answers a forwarded request and returns the response we passed on.
func (r *rig) respond(q sent, code int, pcv string) *sip.Message {
	r.t.Helper()
	resp := sip.NewResponse(q.m, code, "far")
	if pcv != "" {
		resp.Set("P-Charging-Vector", pcv)
	}
	r.l.HandleSIP(transport.Source{Network: "udp", Remote: q.dest.Addr, Local: self}, resp)
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.out) == 0 {
		r.t.Fatal("no response passed on")
	}
	out := r.out[len(r.out)-1]
	r.out = nil
	return out
}

// TS 24.229 §5.4.1.2.2F e): a type 1 "term-ioi" in the 200 to a REGISTER.
func TestIOIRegister(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.s.cfg().IOI = testIOI
		ok := r.registered("c1", ue)
		if got := ok.Get("P-Charging-Vector"); got != `icid-value=abc;orig-ioi=visited;term-ioi="Type 1home.example.net"` {
			t.Errorf("200: %s", got)
		}
	})
}

// §5.4.1.7 h): a type 3 "orig-ioi" in a third-party REGISTER.
func TestIOIThirdParty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = ifcData
		r.s.cfg().IOI = testIOI
		r.registered("c1", ue)
		q := r.requests()
		if len(q) != 2 || q[1].m.Get("P-Charging-Vector") != `icid-value=abc;orig-ioi="Type 3home.example.net"` {
			t.Fatalf("third-party REGISTER: %v", q)
		}
	})
}

// §5.4.3.2 steps 2, 7 and the responses: no AS.
func TestIOIOriginating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.s.cfg().IOI = testIOI
		sr := r.registered("c1", ue).Get("Service-Route")
		r.requests()
		fwd, _ := r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>"))
		if len(fwd) != 1 {
			t.Fatalf("forwarded %v", fwd)
		}
		inv := fwd[0].m
		if got := pcvParam(inv.Get("P-Charging-Vector"), "orig-ioi"); got != testIOI {
			t.Errorf("type 2 orig-ioi: %s", inv.Get("P-Charging-Vector"))
		}
		icid := pcvParam(inv.Get("P-Charging-Vector"), "icid-value")
		out := r.respond(fwd[0], 180, "icid-value="+icid+";orig-ioi="+testIOI+";term-ioi=far.net")
		if got := out.Get("P-Charging-Vector"); got != "icid-value="+icid+`;orig-ioi=pcscf;term-ioi="Type 1home.example.net"` {
			t.Errorf("180 to the P-CSCF: %s", got)
		}
		// "containing a "term-ioi"": a response without one is left alone.
		if got := r.respond(fwd[0], 200, "icid-value="+icid).Get("P-Charging-Vector"); got != "icid-value="+icid {
			t.Errorf("200 without term-ioi: %s", got)
		}
	})
}

// §5.4.3.3 step 7 and the responses: no AS.
func TestIOITerminating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.s.cfg().IOI = testIOI
		r.registered("c1", ue)
		r.requests()
		fwd, _ := r.deliver(icscf, r.invite("tel:+15550100", "<sip:scscf.ims.example.net:6060;lr>", "<sip:+15550199@ims.example.net>"))
		if len(fwd) != 1 || fwd[0].dest.Addr != pcscf {
			t.Fatalf("forwarded %v", fwd)
		}
		pcv := fwd[0].m.Get("P-Charging-Vector")
		if pcvParam(pcv, "orig-ioi") != `"Type 1home.example.net"` || pcvParam(pcv, "term-ioi") != "" {
			t.Errorf("type 1 orig-ioi: %s", pcv)
		}
		icid := pcvParam(pcv, "icid-value")
		// Any response: the received "orig-ioi" and a type 2 "term-ioi"; with
		// no P-Charging-Vector, the request's icid-value.
		if got := r.respond(fwd[0], 180, "").Get("P-Charging-Vector"); got != "icid-value="+icid+";orig-ioi=pcscf;term-ioi="+testIOI {
			t.Errorf("180 to the I-CSCF: %s", got)
		}
	})
}

// §5.4.3.2 step 5 d) and the response to the AS.
func TestIOIApplicationServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = asProfile("0")
		r.s.cfg().IOI = testIOI
		sr := r.registered("c1", ue).Get("Service-Route")
		r.requests()
		fwd, _ := r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>"))
		if len(fwd) != 1 || fwd[0].dest.Addr != as1 {
			t.Fatalf("forwarded %v", fwd)
		}
		if got := pcvParam(fwd[0].m.Get("P-Charging-Vector"), "orig-ioi"); got != `"Type 3home.example.net"` {
			t.Errorf("type 3 orig-ioi: %s", fwd[0].m.Get("P-Charging-Vector"))
		}
		// Back from the AS, on to as2: a response to as1 carries a type 3 "term-ioi".
		fwd, _ = r.deliver(as1, proxied(fwd[0].m, as1, ""))
		if len(fwd) != 1 || fwd[0].dest.Addr != as2 {
			t.Fatalf("to the second AS: %v", fwd)
		}
		icid := pcvParam(fwd[0].m.Get("P-Charging-Vector"), "icid-value")
		out := r.respond(fwd[0], 180, "icid-value="+icid+";term-ioi=as2")
		if got := out.Get("P-Charging-Vector"); got != "icid-value="+icid+`;orig-ioi="Type 3home.example.net";term-ioi="Type 3home.example.net"` {
			t.Errorf("180 to the AS: %s", got)
		}
	})
}

// §5.4.2.1.1, §5.4.2.1.2: type 1 to the user, type 3 to an AS.
func TestIOIRegEvent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.s.cfg().IOI = testIOI
		r.registered("c1", ue)
		r.requests()
		ok := r.subscribe(r.subscribeReq("sip:+15550100@ims.example.net", "sip:+15550100@ims.example.net", true, 600))
		if pcvParam(ok.Get("P-Charging-Vector"), "term-ioi") != `"Type 1home.example.net"` {
			t.Errorf("200: %s", ok.Get("P-Charging-Vector"))
		}
		n := r.notifies()
		if len(n) != 1 || pcvParam(n[0].m.Get("P-Charging-Vector"), "orig-ioi") != `"Type 1home.example.net"` {
			t.Fatalf("NOTIFY: %v", n)
		}
	})
}
