package scscf

import (
	"strings"
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/cx"
)

// asRoute is what an AS (or the I-CSCF, TS 24.229 §5.3.2.1A) puts on a
// request it starts for a user: our name with a bare "orig".
const asRoute = "<sip:scscf.ims.example.net:6060;lr;orig>"

// TS 24.229 §5.4.3.2 for a registered user, step 1 b): the originating
// filters run as for the user's own request; responses to the AS get type 3
// IOIs.
func TestFromASRegistered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.s.cfg().IOI = testIOI
		r.h.data = asProfile("0")
		r.registered("c1", ue)
		r.requests()
		fwd, code := r.deliver(as2, r.invite("tel:+15550199", asRoute, "<sip:+15550100@ims.example.net>"))
		if code != 0 || len(fwd) != 1 || fwd[0].dest.Addr != as1 {
			t.Fatalf("code %d, forwarded %v", code, fwd)
		}
		m := fwd[0].m
		if m.Get("P-Served-User") != "<sip:+15550100@ims.example.net>;sescase=orig;regstate=reg" ||
			pcvParam(m.Get("P-Charging-Vector"), "orig-ioi") != `"Type 3home.example.net"` {
			t.Errorf("to the AS: %s", m.Bytes())
		}
		// Step 9 a) — the tel alias added, as for a request from the phone.
		if pai := strings.Join(must(m.List("P-Asserted-Identity")), ", "); !strings.Contains(pai, "tel:+15550100") {
			t.Errorf("P-Asserted-Identity %s", pai)
		}
		icid := pcvParam(m.Get("P-Charging-Vector"), "icid-value")
		out := r.respond(fwd[0], 180, "icid-value="+icid+";orig-ioi=x;term-ioi=y")
		if got := out.Get("P-Charging-Vector"); got != "icid-value="+icid+`;orig-ioi=pcscf;term-ioi="Type 3home.example.net"` {
			t.Errorf("180 to the AS: %s", got)
		}
		if r.s.FromAS.Load() != 1 {
			t.Error("count")
		}
	})
}

// Step 1 a) — P-Served-User names the user, whatever P-Asserted-Identity
// says; an unregistered user's profile comes from the HSS and the
// ORIGINATING_UNREGISTERED filters (unregistered part) run.
func TestFromASUnregistered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		unregHSS(r)
		// The unregistered-part filter is for ORIGINATING_UNREGISTERED (3).
		r.h.data = strings.Replace(unregProfile(), "<SessionCase>2</SessionCase>", "<SessionCase>3</SessionCase>", 1)
		fwd, code := r.deliver(as2, r.invite("tel:+15550199", asRoute, "<sip:someone@as.example.net>",
			"P-Served-User", "<sip:+15550100@ims.example.net>;sescase=orig;regstate=unreg"))
		if code != 0 || len(fwd) != 1 || fwd[0].dest.Addr != as1 {
			t.Fatalf("code %d, forwarded %v", code, fwd)
		}
		if q := r.lastSAR(); q.Type != cx.UnregisteredUser || len(q.Public) != 1 || q.Public[0] != "sip:+15550100@ims.example.net" {
			t.Errorf("SAR %+v", q)
		}
		m := fwd[0].m
		if m.Get("P-Served-User") != "<sip:+15550100@ims.example.net>;sescase=orig;regstate=unreg" ||
			m.Get("Record-Route") != "<sip:scscf.ims.example.net:6060;lr;leg=orig>" {
			t.Errorf("to the AS: %s", m.Bytes())
		}
		// Back from the AS: no more filters; routed on as any originating
		// request (steps 10 to 15), P-Served-User removed (step 14A).
		r.answerAS(fwd[0], 100)
		fwd, _ = r.deliver(as1, proxied(m, as1, ""))
		if len(fwd) != 1 || fwd[0].dest.Addr != icscf || fwd[0].m.Get("P-Served-User") != "" {
			t.Fatalf("routed on: %v", fwd)
		}
	})
}

// No filter matches: routed straight on. Untrusted senders, barred and
// unknown users are refused.
func TestFromASAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		unregHSS(r)
		r.h.data = unregProfile() // no originating filters
		fwd, code := r.deliver(as2, r.invite("tel:+15550199", asRoute, "<sip:+15550100@ims.example.net>"))
		if code != 0 || len(fwd) != 1 || fwd[0].dest.Addr != icscf {
			t.Fatalf("no filters: code %d, forwarded %v", code, fwd)
		}
		if _, code := r.deliver(as1, r.invite("tel:+15550199", asRoute, "<sip:+15550100@ims.example.net>")); code != 403 {
			t.Errorf("untrusted AS: %d", code)
		}
		if _, code := r.deliver(as2, r.invite("tel:+15550199", asRoute, "")); code != 403 {
			t.Errorf("no identity: %d", code)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.assign = func(q cx.AssignRequest) (cx.AssignAnswer, error, bool) {
			return cx.AssignAnswer{Result: cx.Result{Code: cx.UserUnknown, Experimental: true}}, nil, true
		}
		if _, code := r.deliver(as2, r.invite("tel:+15550199", asRoute, "<sip:+15550777@ims.example.net>")); code != 404 {
			t.Errorf("unknown user: %d", code)
		}
	})
}

// A request from the P-CSCF on our Service-Route still needs a registered
// user: its "orig" has a value.
func TestServiceRouteStillRegistered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		unregHSS(r)
		sr := r.registered("c1", ue).Get("Service-Route")
		r.requests()
		if _, code := r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550777@ims.example.net>")); code != 403 {
			t.Errorf("unregistered identity on the Service-Route: %d", code)
		}
		if r.lastSAR().Type == cx.UnregisteredUser || r.s.FromAS.Load() != 0 {
			t.Error("served as a request from an AS")
		}
	})
}
