package scscf

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/sip"
)

// A second user (another SIM) sharing the public identities of the first.
const (
	private2 = "001010000000002@ims.example.net"
	ue2      = "sip:198.51.100.78:5060"
	number   = "sip:+15550100@ims.example.net"
)

// registeredAs runs a full initial registration of a private identity and
// returns the 200.
func (r *rig) registeredAs(priv, callID, contact string) *sip.Message {
	r.t.Helper()
	m := r.register(callID, contact, 600000, strings.ReplaceAll(unprotected(), private, priv))
	c := r.send(m)
	if c.StatusCode != 401 {
		r.t.Fatalf("challenge: %d", c.StatusCode)
	}
	w := c.Get("WWW-Authenticate")
	uri := "sip:" + realm
	resp := sip.DigestMD5(priv, realm, []byte(xres), "REGISTER", uri, sip.DigestGet(w, "nonce"), "00000001", "c1", "auth")
	auth := fmt.Sprintf(`Digest username="%s", realm="%s", uri="%s", nonce="%s", algorithm=AKAv1-MD5, qop=auth, nc=00000001, cnonce="c1", response="%s", integrity-protected="yes"`,
		priv, realm, uri, sip.DigestGet(w, "nonce"), resp)
	ok := r.send(r.register(callID, contact, 600000, auth))
	if ok.StatusCode != 200 {
		r.t.Fatalf("challenge response: %d", ok.StatusCode)
	}
	return ok
}

// deregisterAs removes the contact of a private identity (expires 0).
func (r *rig) deregisterAs(priv, callID, contact string) {
	r.t.Helper()
	if c := r.send(r.register(callID, contact, 0, strings.ReplaceAll(prot, private, priv))); c.StatusCode != 200 {
		r.t.Fatalf("deregistration: %d", c.StatusCode)
	}
}

func (r *rig) callNumber() []sent {
	r.t.Helper()
	fwd, code := r.deliver(icscf, r.invite(number+";user=phone", "<sip:scscf.ims.example.net:6060;lr>", "<sip:+15550199@ims.example.net>"))
	if code != 0 {
		r.t.Fatalf("INVITE answered %d", code)
	}
	return fwd
}

// TS 23.228 §5.2.1 items 10, 12; TS 24.229 §5.4.3.3 step 8 — a call to an
// identity two users registered forks to both; when one leaves, the other
// stays.
func TestSharedIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registeredAs(private, "c1", ue)
		r.registeredAs(private2, "c2", ue2)
		if l := r.s.privatesOf(number); len(l) != 2 || l[0] != private || l[1] != private2 {
			t.Fatalf("users of %s: %v", number, l)
		}
		r.requests()
		fwd := r.callNumber()
		if len(fwd) != 2 || fwd[0].m.RequestURI != ue || fwd[1].m.RequestURI != ue2 {
			t.Fatalf("forwarded: %v", fwd)
		}
		// The second answers: the session is its user's (dialogs.go).
		r.answerAS(fwd[1], 200, "Contact", "<"+ue2+">")
		r.s.dlgMu.Lock()
		for _, d := range r.s.dialogs {
			if d.private != private2 {
				t.Errorf("dialog of %s", d.private)
			}
		}
		r.s.dlgMu.Unlock()
		r.mu.Lock()
		r.out = nil // the 200 passed to the caller
		r.mu.Unlock()

		// The second leaves: its session is released (§5.4.5.1.2A), the
		// first's registration stays.
		r.deregisterAs(private2, "c2", ue2)
		synctest.Wait()
		toSecond := false
		for _, q := range r.requests() {
			if q.m.Method == "BYE" {
				toSecond = toSecond || q.m.RequestURI == ue2
				r.answerAS(q, 200)
			}
		}
		if !toSecond {
			t.Error("no BYE to the second user")
		}
		if l := r.s.privatesOf(number); len(l) != 1 || l[0] != private {
			t.Fatalf("users after one left: %v", l)
		}
		r.requests()
		if fwd := r.callNumber(); len(fwd) != 1 || fwd[0].m.RequestURI != ue {
			t.Fatalf("forwarded: %v", fwd)
		}
		// Operator deregistration of the identity: every user.
		r.registeredAs(private2, "c3", ue2)
		if err := r.s.Deregister(number, true); err != nil {
			t.Fatal(err)
		}
		if l := r.s.privatesOf(number); len(l) != 0 {
			t.Errorf("users after the operator's deregistration: %v", l)
		}
	})
}

// TS 24.229 §5.4.2.1.1 4), §5.4.2.1.2 3) — each user's subscription lists the
// other user's contacts, and hears when they come and go.
func TestSharedRegEvent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		sr := r.registeredAs(private, "c1", ue).Get("Service-Route")
		r.requests()
		// The first user's phone subscribes through its Service-Route.
		if ok := r.subscribe(r.subscribeReq(number, number, true, 600000, "Route", sr)); ok.StatusCode != 200 {
			t.Fatalf("SUBSCRIBE: %d", ok.StatusCode)
		}
		r.notifies()
		sr2 := r.registeredAs(private2, "c2", ue2).Get("Service-Route")
		contacts := func(n []sent) map[string]string {
			t.Helper()
			if len(n) != 1 {
				t.Fatalf("%d NOTIFYs", len(n))
			}
			out := map[string]string{}
			for _, c := range doc(t, n[0].m).find(number).Contacts {
				out[c.URI] = c.State
			}
			return out
		}
		if got := contacts(r.notifies()); got[ue] != "active" || got[ue2] != "active" {
			t.Errorf("after the second user registered: %v", got)
		}
		// The second user's own subscription is its user's (step 4 a)) and
		// lists the first's contact.
		if ok := r.subscribe(r.subscribeReq(number, number, true, 600000, "Route", sr2)); ok.StatusCode != 200 {
			t.Fatalf("SUBSCRIBE: %d", ok.StatusCode)
		}
		n := r.notifies()
		if got := contacts(n); got[ue] != "active" || got[ue2] != "active" {
			t.Errorf("second user's first NOTIFY: %v", got)
		}
		sub2 := r.s.subscriber(private2)
		mine := len(sub2.watches) == 1
		r.s.release(sub2)
		if !mine {
			t.Error("the subscription is not the second user's")
		}
		// The second leaves: the first's subscription hears it.
		r.deregisterAs(private2, "c2", ue2)
		var first []sent
		for _, x := range r.notifies() {
			if !strings.Contains(string(x.m.Body), `state="terminated"`) || strings.Contains(x.m.Get("Subscription-State"), "terminated") {
				first = append(first, x)
			}
		}
		if got := contacts(first); got[ue] != "active" || got[ue2] != "terminated" {
			t.Errorf("after the second user left: %v", got)
		}
	})
}

// TS 23.380 §5.4.2.1 step 4 — restoration of one of two users sharing the
// identity deregisters only that pair.
func TestSharedRestoration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.s.cfg().Restoration.Method = RestoreHSS
		r.registeredAs(private, "c1", ue)
		r.registeredAs(private2, "c2", ue2)
		r.h.mu.Lock()
		r.h.sar = nil
		r.h.mu.Unlock()
		r.s.restore(private2, number, pcscfKey([]string{"<sip:term@pcscf.ims.example.net;lr>"}))
		r.h.mu.Lock()
		sars := r.h.sar
		r.h.mu.Unlock()
		if len(sars) != 1 || sars[0].Type != cx.AdministrativeDereg || !sars[0].Restoration || sars[0].Private != private2 {
			t.Fatalf("SARs: %+v", sars)
		}
		if l := r.s.privatesOf(number); len(l) != 1 || l[0] != private {
			t.Errorf("users: %v", l)
		}
		r.requests()
		if fwd := r.callNumber(); len(fwd) != 1 || fwd[0].m.RequestURI != ue {
			t.Errorf("forwarded: %v", fwd)
		}
	})
}
