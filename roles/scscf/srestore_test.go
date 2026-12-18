package scscf

import (
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// storingHSS makes the rig's HSS keep the S-CSCF restoration information
// (TS 29.228 §6.1.2.1). other: the HSS has another S-CSCF for everyone.
type storingHSS struct {
	info  map[string]cx.RestorationInfo // by private identity
	other bool
}

func (h *storingHSS) use(r *rig) {
	r.h.assign = func(q cx.AssignRequest) (cx.AssignAnswer, error, bool) {
		a := cx.AssignAnswer{Result: cx.Result{Code: 2001}, HSS: "hss1", Private: q.Private, UserData: []byte(r.h.profile())}
		switch q.Type {
		case cx.AssignRegistration, cx.AssignReRegistration:
			if q.Info != nil {
				h.info[q.Info.Private] = *q.Info
			}
			return a, nil, true
		case cx.NoAssignment, cx.UnregisteredUser:
			if h.other {
				a = cx.AssignAnswer{Result: cx.Result{Code: cx.IdentityAlreadyRegistered, Experimental: true}, ServerName: "sip:scscf2.ims.example.net"}
				if q.Type == cx.NoAssignment {
					a = cx.AssignAnswer{Result: cx.Result{Code: 5012}}
				}
				return a, nil, true
			}
			if q.IMSRestoration && len(h.info) > 0 {
				for _, i := range h.info {
					a.Info = append(a.Info, i)
				}
				if q.Type == cx.UnregisteredUser {
					a.Result = cx.Result{Code: cx.InAssignmentType, Experimental: true}
				}
			} else {
				a.Private = private
			}
			return a, nil, true
		case cx.TimeoutDeregistration, cx.UserDeregistration, cx.AdministrativeDereg:
			delete(h.info, q.Private)
		}
		return a, nil, true
	}
}

// profile is the User-Data of the answers. Caller holds f.mu.
func (f *fakeHSS) profile() string {
	if f.data != "" {
		return f.data
	}
	return userData
}

// restarted registers the user with subscriptions of the phone and its
// P-CSCF, and returns an S-CSCF that starts empty, with the same HSS, and the
// Service-Route entry the phone uses.
func restarted(t *testing.T, data string) (*rig, *storingHSS, string) {
	t.Helper()
	h := &storingHSS{info: map[string]cx.RestorationInfo{}}
	old := newRig(t)
	old.h.data = data
	h.use(old)
	sr := old.registered("c1", ue).Get("Service-Route")
	i := h.info[private]
	if len(i.Contacts) != 1 || i.Contacts[0].Path != "<sip:term@pcscf.ims.example.net;lr>" || !strings.HasPrefix(i.Contacts[0].Contact, "<"+ue+">;+g.3gpp.icsi-ref=") ||
		strings.Contains(i.Contacts[0].Contact, "expires") || i.Scheme != cx.AKAScheme || time.Until(i.Expires).Round(time.Second) != time.Hour || i.Contacts[0].UE != nil {
		t.Fatalf("stored at registration: %+v", i)
	}
	old.h.sars()
	for _, m := range []*sip.Message{
		old.subscribeReq("sip:+15550100@ims.example.net", "sip:+15550100@ims.example.net", true, 86400),
		old.subscribeReq("sip:+15550100@ims.example.net", "sip:term@pcscf.ims.example.net", false, 86400),
	} {
		if c := old.subscribe(m).StatusCode; c != 200 {
			t.Fatalf("SUBSCRIBE: %d", c)
		}
	}
	for _, q := range old.notifies() {
		old.answerAS(q, 200)
	}
	// TS 23.380 §4.6.3, §4.6.4 — one RE_REGISTRATION for each.
	if got := old.h.sars(); len(got) != 2 || got[0] != cx.AssignReRegistration || got[1] != cx.AssignReRegistration {
		t.Fatalf("SARs after the subscriptions: %v", got)
	}
	c := h.info[private].Contacts[0]
	if c.UE == nil || c.PCSCF == nil || c.UE.CallID != "sub1" || c.UE.RecordRoute != "<sip:rr@198.51.100.10:5060;lr>" || c.UE.Contact != "<"+ue+">" ||
		c.PCSCF.CallID != "sub2" || !strings.Contains(c.UE.To, ";tag=") {
		t.Fatalf("stored after the subscriptions: %+v, %+v", c.UE, c.PCSCF)
	}
	// The old one is dead: its timers reach this HSS no more.
	old.h.mu.Lock()
	old.h.assign = nil
	old.h.mu.Unlock()
	r := newRig(t)
	r.seq = 100
	r.h.data = data
	h.use(r)
	return r, h, sr
}

// TS 23.380 §4.3.2 — a call to a user after a restart; then the phone is asked
// to register again.
func TestRestoreTerminating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, _ := restarted(t, unregProfile())
		fwd := r.callUser()
		if q := r.lastSAR(); q.Type != cx.UnregisteredUser || !q.IMSRestoration {
			t.Errorf("SAR: %+v", q)
		}
		// The registered filter (as2) matches, not the unregistered one.
		if len(fwd) != 1 || fwd[0].dest.Addr.String() != "198.51.100.61:5060" ||
			!strings.Contains(fwd[0].m.Get("P-Served-User"), "regstate=reg") {
			t.Fatalf("forwarded: %v", fwd)
		}
		r.callUser()
		if q := r.lastSAR(); q.Public != nil {
			t.Errorf("the second call sent an SAR: %+v", q)
		}
		if n := r.s.Restored.Load(); n != 1 || len(r.s.UnregisteredUsers()) != 0 {
			t.Errorf("restored %d, unregistered %v", n, r.s.UnregisteredUsers())
		}

		before := time.Now()
		time.Sleep(64*timers.T1 + time.Second)
		n := r.notifies()
		if len(n) != 2 {
			t.Fatalf("NOTIFYs: %d", len(n))
		}
		for _, q := range n {
			seq, _, _ := q.m.CSeq()
			d := doc(t, q.m)
			tel := d.find("tel:+15550100")
			if int64(seq) < before.Unix() || int64(d.Version) < before.Unix() || tel == nil || len(tel.Contacts) != 1 ||
				tel.Contacts[0].Event != "shortened" || tel.Contacts[0].State != "active" || *tel.Contacts[0].Expires != 600 {
				t.Errorf("NOTIFY: %s", q.m.Bytes())
			}
			if q.m.Get("Call-ID") == "sub1" && (q.m.RequestURI != ue || q.m.Get("Route") != "<sip:rr@198.51.100.10:5060;lr>" || !strings.HasSuffix(q.m.Get("To"), ";tag=sub1")) {
				t.Errorf("NOTIFY to the phone: %s", q.m.Bytes())
			}
			r.answerAS(q, 200)
		}
		// The phone reregisters: held as before, under the identity it uses.
		prot := `Digest username="` + private + `", realm="` + realm + `", uri="sip:` + realm + `", nonce="", response="", integrity-protected="yes"`
		if c := r.send(r.register("c1", ue, 600000, prot)).StatusCode; c != 200 {
			t.Fatalf("reregistration: %d", c)
		}
		if u := r.s.Users(); len(u) != 1 || u[0].Public != public || len(u[0].Contacts) != 1 || time.Until(u[0].Contacts[0].Expires).Round(time.Second) != time.Hour {
			t.Errorf("users: %+v", u)
		}
	})
}

// The call reaches the phone through its Path when no filter matches.
func TestRestoreContacts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, _ := restarted(t, "")
		fwd := r.callUser()
		if len(fwd) != 1 || fwd[0].dest.Addr.Addr() != pcscf.Addr() || fwd[0].m.RequestURI != ue || fwd[0].m.Get("Route") != "<sip:term@pcscf.ims.example.net;lr>" {
			t.Fatalf("forwarded: %v", fwd)
		}
	})
}

// Calls at the same moment restore the user once.
func TestRestoreParallel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, _ := restarted(t, "")
		done := make(chan int)
		for range 8 {
			go func() {
				if _, got := r.s.loadUnreg(r.s.unregFor("sip:+15550100@ims.example.net"), "sip:+15550100@ims.example.net"); got != unregRestored {
					t.Errorf("a call: %v", got)
				}
				done <- 0
			}()
			go func() { r.s.restoreUser("tel:+15550100"); done <- 0 }()
		}
		for range 16 {
			<-done
		}
		if n := r.s.Restored.Load(); n != 1 || len(r.s.Users()) != 1 || len(r.s.watches) != 2 {
			t.Errorf("restored %d times, %d users, %d subscriptions", n, len(r.s.Users()), len(r.s.watches))
		}
	})
}

// TS 23.228 §5.3.2.1 — the stored registration ran out while we were down.
func TestRestoreExpired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, h, _ := restarted(t, unregProfile())
		time.Sleep(2 * time.Hour)
		fwd := r.callUser()
		if got := r.h.sars(); len(got) != 3 || got[0] != cx.UnregisteredUser || got[1] != cx.TimeoutDeregistration || got[2] != cx.UnregisteredUser || len(h.info) != 0 {
			t.Errorf("SARs: %v", got)
		}
		if len(fwd) != 1 || fwd[0].dest.Addr != as1 || len(r.s.Users()) != 0 {
			t.Errorf("not served as an unregistered user: %v", fwd)
		}
	})
}

// TS 23.380 §4.4.2 — a call from the phone.
func TestRestoreOriginating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, sr := restarted(t, "")
		call := func() ([]sent, int) {
			return r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>"))
		}
		fwd, code := call()
		if q := r.lastSAR(); q.Type != cx.NoAssignment || !q.IMSRestoration || q.Public[0] != "sip:+15550100@ims.example.net" {
			t.Errorf("SAR: %+v", q)
		}
		if code != 0 || len(fwd) != 1 || fwd[0].dest.Addr != icscf {
			t.Fatalf("code %d, forwarded %v", code, fwd)
		}
		// The phone's Service-Route is still its registration's.
		n, _ := sip.ParseNameAddr(sr)
		if reg := r.s.subs[private].regs["sip:+15550100@ims.example.net"]; reg == nil || !sameRoute(reg.route, n.URI) {
			t.Error("Service-Route not kept")
		}
		call()
		if q := r.lastSAR(); q.Public != nil {
			t.Errorf("the second call sent an SAR: %+v", q)
		}
	})
}

// TS 24.229 §5.4.3.2, §7.6 — another S-CSCF is assigned: 504 tells the phone
// to register again. The same when there is nothing to restore.
func TestRestoreRefused(t *testing.T) {
	for _, other := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			r, h, sr := restarted(t, "")
			h.other = other
			clear(h.info)
			r.l.HandleSIP(transport.Source{Network: "udp", Remote: pcscf, Local: self}, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>"))
			synctest.Wait()
			m := r.out[len(r.out)-1]
			if m.StatusCode != 504 || m.Get("Content-Type") != "application/3gpp-ims+xml" || m.Get("P-Asserted-Identity") != sr ||
				!strings.Contains(string(m.Body), "<type>restoration</type>") || !strings.Contains(string(m.Body), "<action>initial-registration</action>") ||
				m.Get("Content-Length") != strconv.Itoa(len(m.Body)) {
				t.Errorf("other %v: %s", other, m.Bytes())
			}
			if len(r.s.subs) != 0 {
				t.Error("a subscriber is held")
			}
		})
	}
}

// With restoration off: as before, and nothing is stored.
func TestRestoreOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, sr := restarted(t, "")
		r.s.cfg().SCSCFRestoration = false
		if _, code := r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>")); code != 403 {
			t.Errorf("originating: %d", code)
		}
		if q := r.lastSAR(); q.Public != nil {
			t.Errorf("SAR: %+v", q)
		}
		r.registered("c9", ue)
		if q := r.lastSAR(); q.IMSRestoration || q.Info != nil {
			t.Errorf("SAR: %+v", q)
		}
	})
}

// TS 23.380 §4.5.2 — an application server calls for the user.
func TestRestoreFromAS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, _ := restarted(t, "")
		fwd, code := r.deliver(pcscf, r.invite("tel:+15550199", "<sip:scscf.ims.example.net:6060;lr;orig>", "", "P-Served-User", "<sip:+15550100@ims.example.net>"))
		if q := r.lastSAR(); q.Type != cx.UnregisteredUser || code != 0 || len(fwd) != 1 || r.s.Restored.Load() != 1 {
			t.Errorf("SAR %+v, code %d, forwarded %v", q, code, fwd)
		}
	})
}

// TS 24.229 §5.4.1.2.3A; TS 29.228 §6.1.2.1 NOTE 6 — the phone reregisters or
// deregisters after a restart.
func TestRestoreRegister(t *testing.T) {
	prot := `Digest username="` + private + `", realm="` + realm + `", uri="sip:` + realm + `", nonce="", response="", integrity-protected="yes"`
	synctest.Test(t, func(t *testing.T) {
		r, _, _ := restarted(t, "")
		if c := r.send(r.register("c1", ue, 600000, prot)).StatusCode; c != 200 {
			t.Fatalf("reregistration: %d", c)
		}
		if got := r.h.sars(); len(got) != 2 || got[0] != cx.NoAssignment || got[1] != cx.AssignReRegistration {
			t.Errorf("SARs: %v", got)
		}
		if n := r.notifies(); len(n) != 2 {
			t.Errorf("NOTIFYs: %d", len(n))
		}
		if u := r.s.Users(); len(u) != 1 || u[0].Public != public {
			t.Errorf("users: %+v", u)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		r, h, _ := restarted(t, "")
		if c := r.send(r.register("c1", ue, 0, prot)).StatusCode; c != 200 || len(h.info) != 0 || len(r.s.Users()) != 0 {
			t.Errorf("deregistration: %d, %d stored", c, len(h.info))
		}
	})
	synctest.Test(t, func(t *testing.T) { // nothing stored: as before
		r, h, _ := restarted(t, "")
		clear(h.info)
		if c := r.send(r.register("c1", ue, 600000, prot)).StatusCode; c != 500 {
			t.Errorf("nothing stored: %d", c)
		}
	})
}

// A phone or P-CSCF refreshes its subscription after a restart: the dialog is
// found though our Contact changed; a new SUBSCRIBE works too.
func TestRestoreSubscribe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, h, _ := restarted(t, "")
		to, _ := sip.ParseNameAddr(h.info[private].Contacts[0].PCSCF.To)
		m := r.subscribeReq("sip:oldtoken@scscf.ims.example.net:6060", "sip:term@pcscf.ims.example.net", false, 600)
		m.Set("To", "<sip:+15550100@ims.example.net>;tag="+to.Tag())
		m.Set("From", "<sip:term@pcscf.ims.example.net>;tag=sub2")
		m.Set("Call-ID", "sub2")
		m.Set("CSeq", "2 SUBSCRIBE")
		if c := r.subscribe(m).StatusCode; c != 200 {
			t.Fatalf("refresh: %d", c)
		}
		if n := r.notifies(); len(n) != 1 || n[0].m.Get("Call-ID") != "sub2" {
			t.Errorf("NOTIFY: %v", n)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		r, _, _ := restarted(t, "")
		r.nsub = 10
		if c := r.subscribe(r.subscribeReq("sip:+15550100@ims.example.net", "sip:+15550100@ims.example.net", true, 600)).StatusCode; c != 200 {
			t.Fatalf("new SUBSCRIBE: %d", c)
		}
	})
}

// TS 23.380 §4.3.2 — "all of the S-CSCF restoration information": two users
// with the number are both rung.
func TestRestoreShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, h, _ := restarted(t, "")
		i := h.info[private]
		i.Private = "001010000000002@ims.example.net"
		c := i.Contacts[0]
		c.Contact, c.UE, c.PCSCF = "<sip:198.51.100.88:5060>", nil, nil
		i.Contacts = []cx.RestoredContact{c}
		h.info[i.Private] = i
		if fwd := r.callUser(); len(fwd) != 2 || len(r.s.Users()) != 2 {
			t.Errorf("rung %d, users %d", len(fwd), len(r.s.Users()))
		}
	})
}

// Information another S-CSCF stored badly restores nothing, and no crash.
func TestRestoreUnusable(t *testing.T) {
	for _, contact := range []string{"", "*", "<tel:+1>", "<sip:a@b", "\r\n"} {
		synctest.Test(t, func(t *testing.T) {
			r, h, _ := restarted(t, "")
			i := h.info[private]
			i.Contacts = []cx.RestoredContact{{Contact: contact, Path: "<"}}
			h.info[private] = i
			if fwd := r.callUser(); len(fwd) != 0 || len(r.s.Users()) != 0 || len(r.s.subs) != 0 {
				t.Errorf("%q: forwarded %d", contact, len(fwd))
			}
		})
	}
}

func TestRestoreSettings(t *testing.T) {
	s := settings()
	s.ReregistrationSAR = false
	if s.Validate() == nil {
		t.Error("restoration without the reregistration SAR accepted")
	}
	s = settings()
	s.RestoredExpires = time.Second
	if s.Validate() == nil {
		t.Error("restored_expires under min_expires accepted")
	}
}
