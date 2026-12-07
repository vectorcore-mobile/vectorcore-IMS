package scscf

import (
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/cx"
)

var altPCSCF = netip.MustParseAddrPort("198.51.100.11:5060")

// final returns the final response sent to the caller since the last call.
func (r *rig) final() int {
	r.t.Helper()
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	code := 0
	for _, x := range r.out {
		if x.StatusCode >= 200 {
			code = x.StatusCode
		}
	}
	r.out = nil
	return code
}

// lastSAR returns the last SAR sent and forgets the others.
func (r *rig) lastSAR() cx.AssignRequest {
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	var q cx.AssignRequest
	if n := len(r.h.sar); n > 0 {
		q = r.h.sar[n-1]
	}
	r.h.sar = nil
	return q
}

func (r *rig) callUser() []sent {
	r.t.Helper()
	fwd, _ := r.deliver(icscf, r.invite("sip:+15550100@ims.example.net", "<sip:scscf.ims.example.net:6060;lr>", "<sip:+15550199@ims.example.net>"))
	return fwd
}

// TS 24.229 §5.4.3.3 step 13E and after step 14; TS 23.380 §5.4.2.
func TestRestorationHSS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.s.cfg().Restoration = Restoration{Method: RestoreHSS, Wait: 2 * time.Second}
		key := "pcscf.ims.example.net:0"

		// a) 404 from the P-CSCF: 480, SAR UNREGISTERED_USER with the
		// restoration indication, registration gone; the P-CSCF stays reachable.
		r.registered("c1", ue)
		r.requests()
		r.lastSAR()
		fwd := r.callUser()
		if len(fwd) != 1 || fwd[0].dest.Addr != pcscf {
			t.Fatalf("forwarded %v", fwd)
		}
		r.answerAS(fwd[0], 404)
		if code := r.final(); code != 480 {
			t.Errorf("404: caller got %d", code)
		}
		if q := r.lastSAR(); q.Type != cx.UnregisteredUser || !q.Restoration || len(q.Public) != 1 {
			t.Errorf("SAR %+v", q)
		}
		if len(r.s.subs) != 0 || r.s.isDown(key) || r.s.Restorations.Load() != 1 {
			t.Errorf("after 404: %d subscribers, down %v", len(r.s.subs), r.s.isDown(key))
		}

		// b) no response within restoration.pcscf_timeout: 480, P-CSCF down.
		r.registered("c2", ue)
		r.requests()
		r.lastSAR()
		if fwd = r.callUser(); len(fwd) != 1 {
			t.Fatalf("forwarded %v", fwd)
		}
		time.Sleep(2*time.Second + time.Millisecond)
		if code := r.final(); code != 480 {
			t.Errorf("no response: caller got %d", code)
		}
		if !r.s.isDown(key) || !r.lastSAR().Restoration {
			t.Error("P-CSCF not down, or no restoration SAR")
		}

		// 13E — a P-CSCF not reachable is not contacted: 480 at once.
		r.registered("c3", ue)
		r.requests()
		r.lastSAR()
		fwd, code := r.deliver(icscf, r.invite("sip:+15550100@ims.example.net", "<sip:scscf.ims.example.net:6060;lr>", "<sip:+15550199@ims.example.net>"))
		if len(fwd) != 0 || code != 480 {
			t.Fatalf("13E: forwarded %v, caller got %d", fwd, code)
		}
		synctest.Wait()
		if !r.lastSAR().Restoration {
			t.Error("13E: no restoration SAR")
		}

		// A request from the P-CSCF makes it reachable again.
		r.s.heardFrom(pcscf.Addr())
		r.registered("c4", ue)
		r.requests()
		if fwd = r.callUser(); len(fwd) != 1 || r.s.isDown(key) {
			t.Errorf("after the P-CSCF came back: %v", fwd)
		}
	})
}

// TS 24.229 §5.4.3.3 steps 13F, 13G and after step 14; TS 23.380 §5.5.2
// option a).
func TestRestorationPCRF(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.s.cfg().Restoration = Restoration{Method: RestorePCRF, Alternative: "sip:198.51.100.11:5060"}
		r.h.data = strings.Replace(userData, "</IMSSubscription>", "<Extension><IMSI>001010000000001</IMSI></Extension></IMSSubscription>", 1)
		r.registered("c1", ue)
		r.requests()
		r.lastSAR()
		fwd := r.callUser()
		if len(fwd) != 1 || fwd[0].dest.Addr != pcscf || fwd[0].m.Get("Restoration-Info") != `IMSI="001010000000001"` {
			t.Fatalf("13F: %v", fwd)
		}
		// No answer until the INVITE transaction gives up (timer B): to the
		// alternative P-CSCF, Route set to it alone (13G).
		time.Sleep(33 * time.Second)
		synctest.Wait()
		alt := r.requests()
		if len(alt) != 1 || alt[0].dest.Addr != altPCSCF || alt[0].m.Get("Route") != "<sip:198.51.100.11:5060>" ||
			alt[0].m.Get("Restoration-Info") != `IMSI="001010000000001"` || alt[0].m.RequestURI != ue {
			t.Fatalf("to the alternative P-CSCF: %v", alt)
		}
		// It has no registration: 404. The S-CSCF answers 480 and unregisters.
		r.answerAS(alt[0], 404)
		if code := r.final(); code != 480 {
			t.Errorf("caller got %d", code)
		}
		if q := r.lastSAR(); q.Type != cx.TimeoutDeregistrationStore || q.Restoration {
			t.Errorf("SAR %+v", q)
		}
		if len(r.s.subs) != 0 {
			t.Error("registration kept")
		}
		// The P-CSCF is in a non-working state: the next call goes to the
		// alternative at once.
		r.registered("c2", ue)
		r.requests()
		if fwd = r.callUser(); len(fwd) != 1 || fwd[0].dest.Addr != altPCSCF {
			t.Errorf("13G: %v", fwd)
		}
	})
}

// With no IMSI in the profile no Restoration-Info is added.
func TestRestorationNoIMSI(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.s.cfg().Restoration = Restoration{Method: RestorePCRF, Alternative: "sip:198.51.100.11:5060"}
		r.registered("c1", ue)
		r.requests()
		if fwd := r.callUser(); len(fwd) != 1 || fwd[0].m.Get("Restoration-Info") != "" {
			t.Errorf("forwarded %v", fwd)
		}
	})
}
