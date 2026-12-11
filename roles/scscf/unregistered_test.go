package scscf

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/transport"
)

// unregProfile has a TERMINATING_UNREGISTERED filter to as1 (unregistered
// part of the profile) and a TERMINATING_REGISTERED one to as2 (registered
// part), so only as1 applies to an unregistered user.
func unregProfile() string {
	return strings.Replace(userData, "</ServiceProfile>", `
<InitialFilterCriteria><Priority>10</Priority><TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF>
 <SPT><Group>0</Group><Method>INVITE</Method></SPT><SPT><Group>1</Group><SessionCase>2</SessionCase></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:203.0.113.60:5060;module=mmtel</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer>
 <ProfilePartIndicator>1</ProfilePartIndicator></InitialFilterCriteria>
<InitialFilterCriteria><Priority>5</Priority><TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF>
 <SPT><Group>0</Group><Method>INVITE</Method></SPT><SPT><Group>1</Group><SessionCase>1</SessionCase></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:198.51.100.61:5060</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer>
 <ProfilePartIndicator>0</ProfilePartIndicator></InitialFilterCriteria>
</ServiceProfile>`, 1)
}

// unregHSS answers SAR UNREGISTERED_USER with the private identity, as an
// HSS does (TS 29.228 §6.1.2.1).
func unregHSS(r *rig) {
	r.h.data = unregProfile()
	r.h.assign = func(q cx.AssignRequest) (cx.AssignAnswer, error, bool) {
		if q.Type != cx.UnregisteredUser {
			return cx.AssignAnswer{}, nil, false
		}
		return cx.AssignAnswer{Result: cx.Result{Code: 2001}, HSS: "hss1", Private: private, UserData: []byte(r.h.data)}, nil, true
	}
}

// TS 24.229 §5.4.3.3, unregistered served user; TS 29.228 §6.1.2.1;
// TS 23.228 §5.12.1.
func TestUnregisteredTerminating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		unregHSS(r)
		fwd := r.callUser()
		q := r.lastSAR()
		if q.Type != cx.UnregisteredUser || len(q.Public) != 1 || q.Public[0] != "sip:+15550100@ims.example.net" || q.Private != "" ||
			q.ServerName != "sip:scscf.ims.example.net:6060" {
			t.Errorf("SAR: %+v", q)
		}
		if len(fwd) != 1 || fwd[0].dest.Addr != as1 {
			t.Fatalf("forwarded: %v", fwd)
		}
		m := fwd[0].m
		if m.Get("P-Served-User") != "<sip:+15550100@ims.example.net>;sescase=term;regstate=unreg" ||
			m.Get("Record-Route") != "<sip:scscf.ims.example.net:6060;lr;leg=term>" {
			t.Errorf("to the AS: %s", m.Bytes())
		}
		// Back unchanged: no more filters (the registered one is not for an
		// unregistered user), so 480 (item 3).
		r.answerAS(fwd[0], 100)
		if more, code := r.deliver(as1, proxied(m, as1, "")); len(more) != 0 || code != 480 {
			t.Fatalf("after the AS: %d, %v", code, more)
		}

		// The profile is kept: the next call needs no SAR.
		r.callUser()
		if q := r.lastSAR(); q.Type != 0 || q.Public != nil {
			t.Errorf("second call sent an SAR: %+v", q)
		}
		if users := r.s.UnregisteredUsers(); len(users) != 1 {
			t.Errorf("unregistered users: %v", users)
		}

		// After the keep time: SAR TIMEOUT_DEREGISTRATION (our name cleared).
		time.Sleep(time.Hour + time.Second)
		synctest.Wait()
		q = r.lastSAR()
		if q.Type != cx.TimeoutDeregistration || q.Private != private || len(q.Public) != 1 || q.Public[0] != "sip:+15550100@ims.example.net" {
			t.Errorf("SAR at the end: %+v", q)
		}
		if users := r.s.UnregisteredUsers(); len(users) != 0 {
			t.Errorf("unregistered users after the end: %v", users)
		}
	})
}

// §5.4.3.3 step 3 a): the TAS forwards the call (CFNL); it is routed on.
func TestUnregisteredForwarded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		unregHSS(r)
		fwd := r.callUser()
		if len(fwd) != 1 || fwd[0].dest.Addr != as1 {
			t.Fatalf("forwarded: %v", fwd)
		}
		r.answerAS(fwd[0], 100)
		out := r.forward(fwd[0], "sip:+15550199@ims.example.net")
		if out.m.Get("P-Served-User") != "" {
			t.Errorf("P-Served-User towards the I-CSCF: %s", out.m.Get("P-Served-User"))
		}
	})
}

// The SAA decides: §5.4.3.3 (305 for another S-CSCF), 404 for an unknown
// user, 480 without an answer or without any filter for the request.
func TestUnregisteredAnswers(t *testing.T) {
	for name, c := range map[string]struct {
		a       cx.AssignAnswer
		err     error
		data    string
		code    int
		contact string
	}{
		"another S-CSCF": {a: cx.AssignAnswer{Result: cx.Result{Code: cx.IdentityAlreadyRegistered, Experimental: true}, ServerName: "sip:scscf2.ims.example.net"},
			code: 305, contact: "<sip:scscf2.ims.example.net>"},
		"unknown":    {a: cx.AssignAnswer{Result: cx.Result{Code: cx.UserUnknown, Experimental: true}}, code: 404},
		"no answer":  {err: cx.ErrNoAnswer, code: 480},
		"no filters": {a: cx.AssignAnswer{Result: cx.Result{Code: 2001}, Private: private}, data: userData, code: 480},
		"barred": {a: cx.AssignAnswer{Result: cx.Result{Code: 2001}, Private: private},
			data: strings.Replace(unregProfile(), "<Identity>sip:+15550100@", "<BarringIndication>1</BarringIndication><Identity>sip:+15550100@", 1), code: 404},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t)
				r.h.assign = func(q cx.AssignRequest) (cx.AssignAnswer, error, bool) {
					a := c.a
					a.UserData = []byte(c.data)
					return a, c.err, true
				}
				r.l.HandleSIP(transport.Source{Network: "udp", Remote: icscf, Local: self}, r.invite("sip:+15550100@ims.example.net", "<sip:scscf.ims.example.net:6060;lr>", "<sip:+15550199@ims.example.net>"))
				synctest.Wait()
				r.mu.Lock()
				defer r.mu.Unlock()
				var got int
				var contact string
				for _, x := range r.out {
					if x.StatusCode >= 200 {
						got, contact = x.StatusCode, x.Get("Contact")
					}
				}
				if got != c.code || contact != c.contact {
					t.Errorf("answer %d, Contact %q", got, contact)
				}
				if len(r.reqs) != 0 {
					t.Errorf("%d requests sent", len(r.reqs))
				}
			})
		})
	}
}

// A REGISTER ends the kept profile without a deregistration SAR (the HSS
// holds the registration); an RTR REMOVE_S-CSCF too.
func TestUnregisteredEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		unregHSS(r)
		r.callUser()
		r.registered("c1", ue)
		r.requests()
		r.lastSAR()
		if users := r.s.UnregisteredUsers(); len(users) != 0 {
			t.Errorf("after REGISTER: %v", users)
		}
		time.Sleep(time.Hour + time.Second)
		synctest.Wait()
		// The registration's own expiry may send one; the kept profile none.
		n := 0
		for _, x := range r.h.sars() {
			if x == cx.TimeoutDeregistration {
				n++
			}
		}
		if n > 1 {
			t.Errorf("%d deregistration SARs after the user registered", n)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		unregHSS(r)
		r.callUser()
		r.lastSAR()
		r.s.Terminate(cx.Termination{Private: private, Reason: cx.RemoveSCSCF})
		if users := r.s.UnregisteredUsers(); len(users) != 0 {
			t.Errorf("after the RTR: %v", users)
		}
		time.Sleep(time.Hour + time.Second)
		synctest.Wait()
		if s := r.h.sars(); len(s) != 0 {
			t.Errorf("SARs after the RTR: %v", s)
		}
	})
}

// Operator decision 2026-12-11: calls through the kept profile stay up; the
// profile ends once they are over.
func TestUnregisteredKeptInCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		unregHSS(r)
		fwd := r.callUser()
		r.answerAS(fwd[0], 100)
		out := r.forward(fwd[0], "sip:+15550199@ims.example.net")
		r.respond(out, 200, "")
		if r.dialogCount() == 0 {
			t.Fatal("no dialog recorded")
		}
		r.lastSAR()
		time.Sleep(time.Hour + time.Second)
		synctest.Wait()
		if s := r.h.sars(); len(s) != 0 {
			t.Errorf("SARs while the call is up: %v", s)
		}
		// The call ends.
		r.s.dlgMu.Lock()
		clear(r.s.dialogs)
		r.s.dlgMu.Unlock()
		time.Sleep(time.Hour + time.Second)
		synctest.Wait()
		if s := r.h.sars(); len(s) != 1 || s[0] != cx.TimeoutDeregistration {
			t.Errorf("SARs after the call: %v", s)
		}
	})
}
