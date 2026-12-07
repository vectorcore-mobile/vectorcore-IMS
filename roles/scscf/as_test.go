package scscf

import (
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

var (
	// as1 is outside the trust domain: a request back from it is accepted for
	// its original dialog identifier alone (§5.4.3.2, §5.4.3.3).
	as1 = netip.MustParseAddrPort("203.0.113.60:5060")
	as2 = netip.MustParseAddrPort("198.51.100.61:5060")
)

// asProfile has two originating filters for INVITE (as1, then as2 with the
// given DefaultHandling) and one terminating filter that, as in our lab,
// leaves out requests the TAS has already handled.
func asProfile(handling2 string) string {
	return strings.Replace(userData, "</ServiceProfile>", `
<InitialFilterCriteria><Priority>20</Priority><TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF>
 <SPT><Group>0</Group><Method>INVITE</Method></SPT><SPT><Group>1</Group><SessionCase>0</SessionCase></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:198.51.100.61:5060</ServerName><DefaultHandling>`+handling2+`</DefaultHandling></ApplicationServer></InitialFilterCriteria>
<InitialFilterCriteria><Priority>10</Priority><TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF>
 <SPT><Group>0</Group><Method>INVITE</Method></SPT><SPT><Group>1</Group><SessionCase>0</SessionCase></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:203.0.113.60:5060</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>
<InitialFilterCriteria><Priority>30</Priority><TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF>
 <SPT><Group>0</Group><Method>INVITE</Method></SPT><SPT><Group>1</Group><SessionCase>1</SessionCase></SPT>
 <SPT><ConditionNegated>1</ConditionNegated><Group>2</Group><SIPHeader><Header>X-TAS-Processed</Header></SIPHeader></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:203.0.113.60:5060</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>
</ServiceProfile>`, 1)
}

// proxied is what an AS acting as a proxy sends back: the request it got,
// its own Route entry taken off, its Via on top.
func proxied(m *sip.Message, from netip.AddrPort, ruri string) *sip.Message {
	out := m.Clone()
	routes, _ := out.List("Route")
	out.SetList("Route", routes[1:])
	if len(routes) == 1 {
		out.Del("Route")
	}
	out.Prepend("Via", "SIP/2.0/UDP "+from.String()+";branch="+sip.NewBranch())
	if ruri != "" {
		out.RequestURI = ruri
	}
	return out
}

// odiOf returns the token of our Route entry in a request sent to an AS.
func odiOf(t *testing.T, m *sip.Message) string {
	t.Helper()
	routes, _ := m.List("Route")
	if len(routes) < 2 {
		t.Fatalf("Route: %v", routes)
	}
	n, _ := sip.ParseNameAddr(routes[1])
	u, _ := sip.ParseURI(n.URI)
	v, ok := u.Params.Get(odiParam)
	if !ok || v == "" {
		t.Fatalf("no original dialog identifier in %s", routes[1])
	}
	return v
}

// TS 24.229 §5.4.3.2 steps 3, 4, 5, 13; §5.4.3.4: the request goes to each
// AS in priority order and comes back with its token; when the last AS
// does not answer, SESSION_CONTINUED routes it on.
func TestASOriginating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = asProfile("0")
		sr := r.registered("c1", ue).Get("Service-Route")
		r.requests()
		fwd, code := r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>"))
		if code != 0 || len(fwd) != 1 || fwd[0].dest.Addr != as1 {
			t.Fatalf("code %d, forwarded %v", code, fwd)
		}
		m := fwd[0].m
		token := odiOf(t, m)
		if want := "<sip:203.0.113.60:5060;lr>, <sip:scscf.ims.example.net:6060;lr;orig;odi=" + token + ">"; strings.Join(must(m.List("Route")), ", ") != want ||
			m.Get("P-Served-User") != "<sip:+15550100@ims.example.net>;sescase=orig;regstate=reg" || m.RequestURI != "tel:+15550199" ||
			m.Get("Record-Route") != "<sip:scscf.ims.example.net:6060;lr;leg=orig>" ||
			!strings.Contains(m.Get("P-Charging-Vector"), "access-network-charging-info") {
			t.Errorf("to the first AS: %s", m.Bytes())
		}

		// The AS proxies it back: the next filter (as2), with a token of its own.
		fwd, _ = r.deliver(as1, proxied(m, as1, ""))
		if len(fwd) != 1 || fwd[0].dest.Addr != as2 || odiOf(t, fwd[0].m) == token ||
			strings.Join(must(fwd[0].m.List("Record-Route")), ", ") != "<sip:scscf.ims.example.net:6060;lr;leg=orig2>, <sip:scscf.ims.example.net:6060;lr;leg=orig>" {
			t.Fatalf("to the second AS: %v", fwd)
		}

		// as2 stays silent: SESSION_CONTINUED — no more filters, so routed.
		time.Sleep(2*time.Second + time.Millisecond)
		fwd = r.requests()
		var out *sip.Message
		for _, q := range fwd {
			if q.dest.Addr == icscf {
				out = q.m
			}
		}
		if len(fwd) != 1 || out == nil || out.RequestURI != "sip:+15550199@ims.example.net" || out.Get("P-Served-User") != "" ||
			!strings.HasPrefix(out.Get("Record-Route"), "<sip:scscf.ims.example.net:6060;lr;leg=orig3>") {
			t.Fatalf("after the silent AS: %v", fwd)
		}
		if r.s.ASForwarded.Load() != 2 || r.s.ASFailed.Load() != 1 {
			t.Errorf("counters: %d forwarded, %d failed", r.s.ASForwarded.Load(), r.s.ASFailed.Load())
		}
	})
}

// §5.4.3.2, AS failure: SESSION_TERMINATED ends the request; a 5xx after a
// provisional response, or after the request came back, is passed on.
func TestASFailure(t *testing.T) {
	for name, c := range map[string]struct {
		handling string
		answer   []int // from as1: the first AS
		want     int   // final response to the P-CSCF
		routed   bool  // sent to the I-CSCF
	}{
		"500, continued":          {"0", []int{500}, 0, true},
		"100 then 500, forwarded": {"0", []int{100, 500}, 500, false},
		"486 forwarded":           {"0", []int{486}, 486, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t)
				// Only the as1 filter matches: as2's is for MESSAGE here.
				r.h.data = strings.Replace(asProfile(c.handling), "<Method>INVITE</Method></SPT><SPT><Group>1</Group><SessionCase>0</SessionCase></SPT></TriggerPoint>\n <ApplicationServer><ServerName>sip:198.51.100.61",
					"<Method>MESSAGE</Method></SPT><SPT><Group>1</Group><SessionCase>0</SessionCase></SPT></TriggerPoint>\n <ApplicationServer><ServerName>sip:198.51.100.61", 1)
				sr := r.registered("c1", ue).Get("Service-Route")
				r.requests()
				fwd, _ := r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>"))
				if len(fwd) != 1 || fwd[0].dest.Addr != as1 {
					t.Fatalf("forwarded %v", fwd)
				}
				for _, code := range c.answer {
					r.answerAS(fwd[0], code)
				}
				routed := false
				for _, q := range r.requests() {
					routed = routed || q.dest.Addr == icscf && q.m.Method == "INVITE"
				}
				final := 0
				r.mu.Lock()
				for _, x := range r.out {
					if x.StatusCode >= 200 {
						final = x.StatusCode
					}
				}
				r.mu.Unlock()
				if final != c.want || routed != c.routed {
					t.Errorf("final %d, routed %v", final, routed)
				}
			})
		})
	}
	synctest.Test(t, func(t *testing.T) { // SESSION_TERMINATED, no answer: 408
		r := newRig(t)
		r.h.data = strings.Replace(asProfile("1"), "<ServerName>sip:203.0.113.60:5060</ServerName><DefaultHandling>0", "<ServerName>sip:203.0.113.60:5060</ServerName><DefaultHandling>1", 1)
		sr := r.registered("c1", ue).Get("Service-Route")
		r.requests()
		r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>"))
		time.Sleep(2*time.Second + time.Millisecond)
		synctest.Wait()
		final := 0
		r.mu.Lock()
		for _, x := range r.out {
			if x.StatusCode >= 200 {
				final = x.StatusCode
			}
		}
		r.mu.Unlock()
		for _, q := range r.requests() {
			if q.dest.Addr == icscf {
				t.Error("routed after SESSION_TERMINATED")
			}
		}
		if final != 408 {
			t.Errorf("final %d", final)
		}
	})
}

// TS 24.229 §5.4.3.3 steps 1 to 4, 10: a terminating request goes to the AS
// first; back with the same Request-URI it reaches the phone; retargeted it
// is routed on; one the TAS marked (a new request from a B2BUA) goes
// straight to the phone.
func TestASTerminating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = asProfile("0")
		r.registered("c1", ue)
		r.requests()
		in := func(extra ...string) *sip.Message {
			return r.invite("tel:+15550100", "<sip:scscf.ims.example.net:6060;lr>", "<sip:+15550199@ims.example.net>", extra...)
		}
		fwd, _ := r.deliver(icscf, in())
		if len(fwd) != 1 || fwd[0].dest.Addr != as1 {
			t.Fatalf("forwarded %v", fwd)
		}
		m := fwd[0].m
		token := odiOf(t, m)
		if want := "<sip:203.0.113.60:5060;lr>, <sip:scscf.ims.example.net:6060;lr;odi=" + token + ">"; strings.Join(must(m.List("Route")), ", ") != want ||
			m.Get("P-Served-User") != "<tel:+15550100>;sescase=term;regstate=reg" || m.Get("P-Called-Party-ID") != "" ||
			m.Get("Record-Route") != "<sip:scscf.ims.example.net:6060;lr;leg=term>" {
			t.Errorf("to the AS: %s", m.Bytes())
		}
		// Back unchanged: to the phone, through its P-CSCF.
		fwd, _ = r.deliver(as1, proxied(m, as1, ""))
		if len(fwd) != 1 || fwd[0].dest.Addr != pcscf || fwd[0].m.RequestURI != ue ||
			fwd[0].m.Get("P-Called-Party-ID") != "<tel:+15550100>" || fwd[0].m.Get("P-Served-User") != "" ||
			!strings.HasPrefix(fwd[0].m.Get("Record-Route"), "<sip:scscf.ims.example.net:6060;lr;leg=term2>") {
			t.Errorf("back from the AS: %v", fwd)
		}

		// Retargeted by the AS (call forwarding): routed as a number.
		fwd, _ = r.deliver(icscf, in())
		fwd, code := r.deliver(as1, proxied(fwd[0].m, as1, "tel:+15550177"))
		if len(fwd) != 1 || fwd[0].dest.Addr != icscf || fwd[0].m.RequestURI != "sip:+15550177@ims.example.net" {
			t.Errorf("retargeted: %d %v", code, fwd)
		}

		// A new request from the TAS (a B2BUA), marked: no filter matches.
		fwd, _ = r.deliver(icscf, in("X-TAS-Processed", "yes"))
		if len(fwd) != 1 || fwd[0].dest.Addr != pcscf {
			t.Errorf("marked request: %v", fwd)
		}

		// Nothing is kept once the requests are over.
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		r.s.chainMu.Lock()
		n := len(r.s.visits)
		r.s.chainMu.Unlock()
		if n != 0 {
			t.Errorf("%d visits left", n)
		}
	})
}

// A token we never gave, or one forgotten, is no original dialog identifier:
// such a request is judged as any other.
func TestASUnknownToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registered("c1", ue)
		r.requests()
		m := r.invite("tel:+15550100", "<sip:scscf.ims.example.net:6060;lr;odi=nosuch>", "<sip:+15550199@ims.example.net>")
		if _, code := r.deliver(as1, m); code != 403 {
			t.Errorf("from outside the trust domain: %d", code)
		}
	})
}

func must(v []string, _ error) []string { return v }

// isc.record_route and isc.served_user_params off: no Record-Route toward
// the AS and a bare P-Served-User (TS 24.229 §5.4.3.2 steps 5 b), 13 b)).
func TestASPolicyOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.s.cfg().RecordRouteAS, r.s.cfg().ServedUserParams = false, false
		r.h.data = asProfile("0")
		sr := r.registered("c1", ue).Get("Service-Route")
		r.requests()
		fwd, _ := r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>"))
		if len(fwd) != 1 || fwd[0].dest.Addr != as1 {
			t.Fatalf("forwarded %v", fwd)
		}
		m := fwd[0].m
		if m.Get("P-Served-User") != "<sip:+15550100@ims.example.net>" || strings.Contains(m.Get("Record-Route"), "scscf.ims.example.net") {
			t.Errorf("to the AS: %s", m.Bytes())
		}
	})
}
