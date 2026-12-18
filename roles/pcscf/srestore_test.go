package pcscf

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

func srestoreOn(s *Settings) {
	s.SCSCFRestoration = SCSCFRestoration{Enabled: true, Wait: 4 * time.Second, Reason: "S-CSCF <down>"}
}

func finalTo(list []sent) (final *sip.Message) {
	for _, s := range list {
		if s.d.Addr == phone && s.m.StatusCode >= 200 {
			final = s.m
		}
	}
	return
}

func (r *rig) checkRegisterAgain(m *sip.Message) {
	r.t.Helper()
	if m == nil || m.StatusCode != 504 || m.Get("Content-Type") != "application/3gpp-ims+xml" ||
		m.Get("P-Asserted-Identity") != "<"+r.p.pathURI(r.p.store.source(at(phone)).token)+">" ||
		!strings.Contains(string(m.Body), `<ims-3gpp version="1"><alternative-service><type>restoration</type><reason>S-CSCF &lt;down&gt;</reason><action>initial-registration</action>`) {
		r.t.Fatalf("answer: %v", m)
	}
}

func fromPhone(method string) *sip.Message {
	return request(method, phone.String(), "Route", "<"+scscf+">", "Contact", "<sip:198.18.3.50>")
}

// TS 24.229 §5.2.6.3.2A — a silent S-CSCF: 504 with the restoration body, for
// a call after scscf_timeout, for the rest after timer F.
func TestSCSCFSilent(t *testing.T) {
	for method, wait := range map[string]time.Duration{"INVITE": 4 * time.Second, "MESSAGE": 64 * timers.T1, "SUBSCRIBE": 64 * timers.T1} {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t, srestoreOn)
			r.register()
			r.to(r.in(phone, "udp", fromPhone(method)), sAddr)
			time.Sleep(wait - 10*time.Millisecond)
			if m := finalTo(r.take()); m != nil {
				t.Fatalf("%s: %d too early", method, m.StatusCode)
			}
			time.Sleep(20 * time.Millisecond)
			synctest.Wait()
			r.checkRegisterAgain(finalTo(r.take()))
			if n, d := r.p.Counts(); n != 1 || d != 0 {
				t.Errorf("%s: %d registrations, %d dialogs", method, n, d)
			}
		})
	}
}

// An S-CSCF that sent 100 works: whatever fails later, no restoration.
func TestSCSCFHeard(t *testing.T) {
	for _, method := range []string{"INVITE", "MESSAGE"} {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t, srestoreOn)
			r.register()
			f := r.to(r.in(phone, "udp", fromPhone(method)), sAddr)
			r.in(sAddr, "udp", answer(f, 100))
			time.Sleep(10 * time.Second)
			if m := finalTo(r.take()); m != nil {
				t.Fatalf("%s: %d after a 100", method, m.StatusCode)
			}
			time.Sleep(5 * time.Minute)
			synctest.Wait()
			if m := finalTo(r.take()); m != nil && len(m.Body) != 0 {
				t.Errorf("%s: %s", method, m.Bytes())
			}
		})
	}
}

// An error the S-CSCF sent is passed on as it is.
func TestSCSCFAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, srestoreOn)
		r.register()
		f := r.to(r.in(phone, "udp", fromPhone("INVITE")), sAddr)
		if m := r.to(r.in(sAddr, "udp", answer(f, 504)), phone); m.StatusCode != 504 || m.Get("P-Asserted-Identity") != "" || len(m.Body) != 0 {
			t.Errorf("%s", m.Bytes())
		}
	})
}

// The caller hangs up first: 487, as for any call.
func TestSCSCFSilentCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, srestoreOn)
		r.register()
		inv := fromPhone("INVITE")
		r.in(phone, "udp", inv)
		c := inv.Clone()
		c.Method = "CANCEL"
		c.Set("CSeq", "1 CANCEL")
		time.Sleep(time.Second)
		r.in(phone, "udp", c)
		time.Sleep(time.Minute)
		synctest.Wait()
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, s := range r.out {
			if s.d.Addr == phone && s.m.StatusCode == 504 {
				t.Error("504 after a CANCEL")
			}
		}
	})
}

// Off: as before.
func TestSCSCFRestorationOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		r.in(phone, "udp", fromPhone("INVITE"))
		time.Sleep(time.Minute)
		synctest.Wait()
		if m := finalTo(r.take()); m == nil || m.StatusCode != 408 || len(m.Body) != 0 {
			t.Errorf("%v", m)
		}
	})
}

// A request within a call gets it too; an emergency call does not.
func TestSCSCFSilentInDialog(t *testing.T) {
	for _, sos := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t, func(s *Settings) { emergencyOn(s); srestoreOn(s) })
			r.register()
			inv, next := fromPhone("INVITE"), sAddr
			if sos {
				inv.RequestURI, next = "urn:service:sos", ecscf1
			}
			f := r.to(r.in(phone, "udp", inv), next)
			a := answer(f, 200, "Contact", "<sip:b@198.18.9.9>")
			a.Prepend("Record-Route", "<sip:"+next.String()+";lr>")
			ok := r.to(r.in(next, "udp", a), phone)
			list, _ := uris(ok, "Record-Route")
			bye := request("BYE", phone.String(), "To", ok.Get("To"), "From", inv.Get("From"), "Call-ID", inv.Get("Call-ID"), "CSeq", "2 BYE")
			bye.SetList("Route", bracket(reverse(list)))
			r.to(r.in(phone, "udp", bye), next)
			time.Sleep(time.Minute)
			synctest.Wait()
			var m *sip.Message
			for _, s := range r.take() {
				if _, method, _ := s.m.CSeq(); s.d.Addr == phone && method == "BYE" && s.m.StatusCode >= 200 {
					m = s.m
				}
			}
			if !sos {
				r.checkRegisterAgain(m)
			} else if m != nil && len(m.Body) != 0 {
				t.Errorf("emergency call: %s", m.Bytes())
			}
		})
	}
}
