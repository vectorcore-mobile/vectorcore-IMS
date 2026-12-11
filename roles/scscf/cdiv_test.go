package scscf

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// tasProfile has one terminating filter for INVITE to as1 (the TAS),
// SESSION_CONTINUED, as the TAS session's iFC (temp/tas-cdiv-handoff.md).
func tasProfile(extra string) string {
	return strings.Replace(userData, "</ServiceProfile>", `
<InitialFilterCriteria><Priority>10</Priority><TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF>
 <SPT><Group>0</Group><Method>INVITE</Method></SPT><SPT><Group>1</Group><SessionCase>1</SessionCase></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:203.0.113.60:5060;module=mmtel</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>
`+extra+`</ServiceProfile>`, 1)
}

// toTAS registers the user, calls it and returns the request the TAS got,
// after the TAS's 100 (Trying).
func (r *rig) toTAS() sent {
	r.t.Helper()
	r.registered("c1", ue)
	r.requests()
	fwd := r.callUser()
	if len(fwd) != 1 || fwd[0].dest.Addr != as1 {
		r.t.Fatalf("to the TAS: %v", fwd)
	}
	r.answerAS(fwd[0], 100)
	return fwd[0]
}

// proxyToUser is the TAS proxying the request back unchanged: the S-CSCF
// sends it to the user's contact behind the P-CSCF.
func (r *rig) proxyToUser(q sent) (back *sip.Message, toUE sent) {
	r.t.Helper()
	back = proxied(q.m, as1, "")
	fwd, code := r.deliver(as1, back)
	if code != 0 || len(fwd) != 1 || fwd[0].dest.Addr != pcscf {
		r.t.Fatalf("code %d, to the user: %v", code, fwd)
	}
	return back, fwd[0]
}

// forward is the TAS forwarding the call: a new branch of the request it
// got, to a new target, on the same original dialog identifier (TS 24.604
// §4.5.2.6.3; TS 24.229 §5.4.3.3 NOTE 2).
func (r *rig) forward(q sent, target string) sent {
	r.t.Helper()
	fwd, code := r.deliver(as1, proxied(q.m, as1, target))
	if code != 0 || len(fwd) != 1 || fwd[0].dest.Addr != icscf || fwd[0].m.RequestURI != target {
		r.t.Fatalf("code %d, forwarded: %v", code, fwd)
	}
	return fwd[0]
}

// TS 24.229 §5.4.3.3 NOTE 2, step 3: call forwarding on busy and not
// reachable by a TAS acting as a proxy. The user's final response reaches the
// TAS; it is no AS failure; the second branch on the same token is routed.
func TestCDIVSecondBranch(t *testing.T) {
	for _, code := range []int{486, 408, 500, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t)
				r.h.data = tasProfile("")
				q := r.toTAS()
				_, toUE := r.proxyToUser(q)
				want := code
				if code == 503 {
					want = 500 // RFC 3261 §16.7 step 6
				}
				if got := r.respond(toUE, code, ""); got.StatusCode != want {
					t.Fatalf("the TAS got %d, want %d", got.StatusCode, want)
				}
				out := r.forward(q, "sip:+15550199@ims.example.net")
				// Each pass adds its own entry on top; none repeats another
				// (recordRoute: the Sonim route-set merge).
				seen := map[string]bool{}
				for _, m := range []*sip.Message{q.m, toUE.m, out.m} {
					rr, _ := m.List("Record-Route")
					if len(rr) == 0 || seen[rr[0]] {
						t.Errorf("Record-Route %v", rr)
						continue
					}
					seen[rr[0]] = true
				}
				if r.s.ASFailed.Load() != 0 {
					t.Errorf("%d AS failures counted", r.s.ASFailed.Load())
				}
				// The forwarded leg answers: the TAS gets it.
				if got := r.respond(out, 200, ""); got.StatusCode != 200 {
					t.Errorf("the TAS got %d", got.StatusCode)
				}
			})
		})
	}
}

// TS 24.604 §4.5.2.6.3 item 2 (call forwarding on no reply): the TAS
// cancels its branch with a Reason; RFC 3326 §2 — the CANCEL to the user
// carries it. Then the TAS forwards the call.
func TestCDIVNoReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = tasProfile("")
		q := r.toTAS()
		back, toUE := r.proxyToUser(q)
		r.respond(toUE, 180, "")
		cancel := txn.CancelFor(back)
		cancel.Add("Reason", "SIP;cause=408;text=\"Request Timeout\"")
		r.l.HandleSIP(transport.Source{Network: "udp", Remote: as1, Local: self}, cancel)
		// Not r.requests(): a CANCEL has the Via of its INVITE (RFC 3261 §9.1).
		synctest.Wait()
		var c *sip.Message
		r.mu.Lock()
		for _, x := range r.reqs {
			if x.m.Method == "CANCEL" && x.dest.Addr == pcscf {
				c = x.m
			}
		}
		r.reqs, r.out = nil, nil
		r.mu.Unlock()
		if c == nil || c.Get("Reason") != `SIP;cause=408;text="Request Timeout"` {
			t.Fatalf("CANCEL to the user: %v", c)
		}
		if got := r.respond(toUE, 487, ""); got.StatusCode != 487 {
			t.Fatalf("the TAS got %d", got.StatusCode)
		}
		r.forward(q, "sip:+15550199@ims.example.net")
		if r.s.ASFailed.Load() != 0 {
			t.Errorf("%d AS failures counted", r.s.ASFailed.Load())
		}
	})
}

// cdivFilter is an ORIGINATING_CDIV filter (SessionCase 4) to as2.
const cdivFilter = `<InitialFilterCriteria><Priority>20</Priority><TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF>
 <SPT><Group>0</Group><Method>INVITE</Method></SPT><SPT><Group>1</Group><SessionCase>4</SessionCase></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:198.51.100.61:5060</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>
`

// TS 24.229 §5.4.3.3 step 3 b), NOTE 4; §5.4.3.2 step 5 b); RFC 8498: a call
// the TAS forwards runs the diverting user's ORIGINATING_CDIV filters, with
// P-Served-User "orig-cdiv", then is routed to the new target.
func TestCDIVOriginatingServices(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = tasProfile(cdivFilter)
		q := r.toTAS()
		fwd, code := r.deliver(as1, proxied(q.m, as1, "sip:+15550199@ims.example.net"))
		if code != 0 || len(fwd) != 1 || fwd[0].dest.Addr != as2 {
			t.Fatalf("code %d, forwarded: %v", code, fwd)
		}
		m := fwd[0].m
		token := odiOf(t, m)
		if m.Get("P-Served-User") != "<sip:+15550100@ims.example.net>;orig-cdiv" || m.RequestURI != "sip:+15550199@ims.example.net" ||
			!strings.Contains(strings.Join(must(m.List("Route")), ","), ";orig;odi="+token) || !strings.HasPrefix(m.Get("Record-Route"), "<sip:scscf.ims.example.net:6060;lr;leg=cdiv>") {
			t.Errorf("to the CDIV AS: %s", m.Bytes())
		}
		// Back from it: no filter left, routed to the new target.
		r.answerAS(fwd[0], 100)
		out, code := r.deliver(as2, proxied(m, as2, ""))
		if code != 0 || len(out) != 1 || out[0].dest.Addr != icscf || out[0].m.Get("P-Served-User") != "" ||
			!strings.HasPrefix(out[0].m.Get("Record-Route"), "<sip:scscf.ims.example.net:6060;lr;leg=cdiv2>") {
			t.Fatalf("code %d, after the CDIV AS: %v", code, out)
		}
		if got := r.respond(out[0], 180, ""); got.StatusCode != 180 {
			t.Errorf("the CDIV AS got %d", got.StatusCode)
		}
	})
}
