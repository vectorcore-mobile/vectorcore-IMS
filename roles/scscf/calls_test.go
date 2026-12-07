package scscf

import (
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/sip"
)

// An answered call to the registered user is one incoming call, from the
// caller's asserted identity.
func TestCallsListed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		start := time.Now()
		r.established("")
		calls := r.s.Calls()
		if len(calls) != 1 {
			t.Fatalf("%d calls", len(calls))
		}
		c := calls[0]
		if c.Outgoing || c.User != "+15550100" || c.Far != "+15550199" || c.Withheld || c.ID == "" ||
			c.Started.Before(start) || c.Answered.Before(c.Started) ||
			len(c.CallIDs) != 1 || c.CallIDs[0] == "" {
			t.Fatalf("%+v", c)
		}
	})
}

// Passes through application servers (legs orig, orig2, …) are one call of
// their user, shown from the first pass; the callee's side, another of our
// users, is a second call.
func TestCallsOnePerChain(t *testing.T) {
	r := newRig(t)
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	orig := &chain{session: cx.OriginatingRegistered, served: "sip:+15550100@ims.example.net"}
	term := &chain{session: cx.TerminatingRegistered, served: "tel:+15550199"}
	r.s.dlgMu.Lock()
	r.s.dialogs["k2"] = &dialog{key: "k2", callID: "b2bua", ch: orig, pass: 2, started: t0.Add(time.Second), info: callInfo{far: "15550199"}}
	r.s.dialogs["k1"] = &dialog{key: "k1", callID: "phone", ch: orig, pass: 1, started: t0, info: callInfo{far: "+15550199"}}
	r.s.dialogs["k3"] = &dialog{key: "k3", callID: "phone", ch: term, pass: 1, started: t0.Add(2 * time.Second), info: callInfo{withheld: true}}
	r.s.dlgMu.Unlock()
	calls := r.s.Calls()
	if len(calls) != 2 {
		t.Fatalf("%d calls: %+v", len(calls), calls)
	}
	if o := calls[0]; !o.Outgoing || o.User != "+15550100" || o.Far != "+15550199" || !o.Started.Equal(t0) ||
		len(o.CallIDs) != 2 || o.CallIDs[0] != "phone" || o.CallIDs[1] != "b2bua" {
		t.Errorf("caller's call: %+v", o)
	}
	if i := calls[1]; i.Outgoing || i.User != "+15550199" || !i.Withheld || i.Far != "" {
		t.Errorf("callee's call: %+v", i)
	}
}

func TestFarSide(t *testing.T) {
	m, err := sip.ParseDatagram([]byte("INVITE tel:+15550199 SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.10;branch=z9hG4bK1\r\n" +
		"From: <sip:+15550100@ims.example.net>;tag=1\r\nTo: <tel:+15550199>\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\n" +
		"P-Asserted-Identity: <sip:+15550101@ims.example.net>\r\nContent-Length: 0\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if f := farSide(m, cx.OriginatingRegistered); f.far != "+15550199" {
		t.Errorf("originating: %+v", f)
	}
	if f := farSide(m, cx.TerminatingRegistered); f.far != "+15550101" {
		t.Errorf("terminating: %+v", f)
	}
	m.Set("Privacy", "id")
	if f := farSide(m, cx.TerminatingRegistered); !f.withheld || f.far != "" {
		t.Errorf("privacy: %+v", f)
	}
}

func TestPassOf(t *testing.T) {
	for leg, want := range map[string]int{"orig": 1, "term": 1, "orig2": 2, "term13": 13, "": 1, "x0": 1} {
		if got := passOf(leg); got != want {
			t.Errorf("%q: %d", leg, got)
		}
	}
}

// An AS acting as a B2BUA answers the originating INVITE itself: the pass to
// it is the only dialog of the caller's session here. It is an outgoing
// call, and released towards the phone and the AS on deregistration.
func TestCallsB2BUAOriginating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = asProfile("0")
		sr := r.registered("c1", ue).Get("Service-Route")
		r.requests()
		fwd, code := r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>"))
		if code != 0 || len(fwd) != 1 || fwd[0].dest.Addr != as1 {
			t.Fatalf("code %d, forwarded %v", code, fwd)
		}
		r.answerAS(fwd[0], 200, "Contact", "<sip:b2bua@203.0.113.60>", "Record-Route", fwd[0].m.Get("Record-Route"))
		if code := r.final(); code != 200 {
			t.Fatalf("caller got %d", code)
		}
		calls := r.s.Calls()
		if len(calls) != 1 || !calls[0].Outgoing || calls[0].User != "+15550100" || calls[0].Far != "+15550199" {
			t.Fatalf("%+v", calls)
		}
		if d := r.send(r.register("c1", ue, 0, prot)); d.StatusCode != 200 {
			t.Fatalf("deregistration: %d", d.StatusCode)
		}
		var toAS, toPhone int
		for _, q := range r.requests() {
			if q.m.Method != "BYE" {
				continue
			}
			switch q.m.RequestURI {
			case "sip:b2bua@203.0.113.60":
				toAS++
			case ue:
				toPhone++
			}
			r.answerAS(q, 200)
		}
		if toAS != 1 || toPhone != 1 || len(r.s.Calls()) != 0 {
			t.Fatalf("BYEs: %d to the AS, %d to the phone; %d calls left", toAS, toPhone, len(r.s.Calls()))
		}
	})
}

// One SIP dialog through two passes of a chain (an AS that proxied it back)
// is released once, from the first pass; the later pass is not marked
// released, so that the BYE passing it is not refused with 481.
func TestReleaseOncePerDialog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		ch := &chain{session: cx.OriginatingRegistered, served: "sip:+15550100@ims.example.net", private: private}
		mk := func(key string, pass int, toCallee string) *dialog {
			return &dialog{key: key, session: ch.session, private: private, served: ue, callID: "x", from: "<sip:a@h>;tag=1",
				to: "<sip:b@h>;tag=2", callerTarget: ue, calleeTarget: "sip:b@198.51.100.99", toCallee: []string{toCallee},
				callerSeq: 1, ch: ch, pass: pass}
		}
		d1, d2 := mk("k1", 1, "<sip:203.0.113.60:5060;lr>"), mk("k2", 2, "<sip:198.51.100.99;lr>")
		r.s.dlgMu.Lock()
		r.s.dialogs["k1"], r.s.dialogs["k2"] = d1, d2
		r.s.dlgMu.Unlock()
		r.s.releaseContacts(private, []string{ue}, "test")
		byes := 0
		for _, q := range r.requests() {
			if q.m.Method == "BYE" {
				byes++
				r.answerAS(q, 200)
			}
		}
		r.s.dlgMu.Lock()
		released1, released2 := d1.released, d2.released
		r.s.dlgMu.Unlock()
		if byes != 2 || !released1 || released2 {
			t.Fatalf("%d BYEs, first pass released %v, second %v", byes, released1, released2)
		}
	})
}
