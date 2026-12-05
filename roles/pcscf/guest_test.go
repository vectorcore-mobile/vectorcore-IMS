package pcscf

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func guestsOn(s *Settings) {
	emergencyOn(s)
	s.Emergency.Unregistered, s.Emergency.GuestLimit = true, 2*time.Hour
}

func guestCount(r *rig) int {
	r.p.store.mu.Lock()
	defer r.p.store.mu.Unlock()
	return len(r.p.store.guests)
}

// guestCall is an INVITE to ruri from a phone that is not registered.
func guestCall(r *rig, ruri string, extra ...string) []sent {
	inv := request("INVITE", phone.String(), append([]string{"Contact", "<sip:198.18.3.50>"}, extra...)...)
	inv.RequestURI = ruri
	return r.in(phone, "udp", inv)
}

// TS 24.229 §5.2.10.2 — an emergency call from a phone that is not registered
// goes to the E-CSCF: R-URI the URN, E-CSCF on top of Route, P-Preferred-Identity
// kept, no P-Asserted-Identity, no orig-ioi, Resource-Priority added. The
// guest stays for the call and goes with it.
func TestGuestCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, guestsOn)
		out := guestCall(r, "tel:911", "Route", "<sip:"+self.String()+";lr>, <sip:x@198.18.25.99;lr>", "P-Preferred-Identity", "<sip:anon@example.net>", "P-Asserted-Identity", "<sip:fake@example.net>")
		inv := r.to(out, ecscf1)
		// OPEN in emergencyRoute: the phone's other Route entries stay under the E-CSCF.
		if rt, _ := inv.List("Route"); inv.RequestURI != "urn:service:sos" || strings.Join(rt, ",") != "<sip:198.18.25.70:5060;lr>,<sip:x@198.18.25.99;lr>" {
			t.Errorf("Request-URI %s, Route %s", inv.RequestURI, inv.Get("Route"))
		}
		if inv.Get("P-Preferred-Identity") != "<sip:anon@example.net>" || inv.Get("P-Asserted-Identity") != "" {
			t.Errorf("PPI %q, PAI %q", inv.Get("P-Preferred-Identity"), inv.Get("P-Asserted-Identity"))
		}
		if v := inv.Get("P-Charging-Vector"); !strings.HasPrefix(v, "icid-value=") || strings.Contains(v, "orig-ioi") {
			t.Errorf("P-Charging-Vector %s", v)
		}
		if inv.Get("Resource-Priority") != "esnet.1" {
			t.Errorf("Resource-Priority %q", inv.Get("Resource-Priority"))
		}
		ok := answer(inv, 200, "Contact", "<sip:198.18.25.70:5060>")
		ok.Prepend("Record-Route", "<sip:e@198.18.25.70;lr>")
		got := r.to(r.in(ecscf1, "udp", ok), phone)
		if got.StatusCode != 200 || guestCount(r) != 1 {
			t.Fatalf("answer %d, %d guests", got.StatusCode, guestCount(r))
		}
		rr, _ := got.List("Record-Route")
		bye := request("BYE", phone.String(), "Route", strings.Join(reverse(rr), ","), "To", got.Get("To"), "From", inv.Get("From"),
			"Call-ID", inv.Get("Call-ID"), "CSeq", "2 BYE")
		b := r.to(r.in(phone, "udp", bye), ecscf1)
		r.to(r.in(ecscf1, "udp", answer(b, 200)), phone)
		if guestCount(r) != 0 {
			t.Errorf("%d guests after the call", guestCount(r))
		}
	})
}

// §5.2.10.2 — 480 or 3xx: the next E-CSCF. There is no 380 for a phone that
// is not registered: a refusal is passed on, and the guest goes.
func TestGuestFailover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, guestsOn)
		inv := r.to(guestCall(r, "tel:911"), ecscf1)
		next := r.to(r.in(ecscf1, "udp", answer(inv, 480)), ecscf2)
		got := r.to(r.in(ecscf2, "udp", answer(next, 486)), phone)
		if got.StatusCode != 486 {
			t.Errorf("phone got %d, want 486", got.StatusCode)
		}
		if guestCount(r) != 0 {
			t.Errorf("%d guests after a refused call", guestCount(r))
		}
	})
}

// Without emergency.unregistered, and for anything but an emergency request,
// a phone that is not registered gets no answer (§5.2.6.3.2A).
func TestGuestNotAllowed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for name, c := range map[string]struct {
			change func(*Settings)
			ruri   string
		}{
			"setting off":   {emergencyOn, "tel:911"},
			"not emergency": {guestsOn, "tel:5551234"},
		} {
			r := newRig(t, c.change)
			if out := guestCall(r, c.ruri); len(out) != 0 || guestCount(r) != 0 {
				t.Errorf("%s: %d messages sent, %d guests", name, len(out), guestCount(r))
			}
		}
	})
}

// A guest can only make emergency requests: a second, ordinary call while its
// emergency call goes on is refused.
func TestGuestOnlyEmergency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, guestsOn)
		r.to(guestCall(r, "tel:911"), ecscf1)
		out := guestCall(r, "tel:5551234", "Call-ID", "other", "From", "<sip:x@example.net>;tag=b")
		if got := r.to(out, phone); got.StatusCode != 403 || sentTo(out, ecscf1) || sentTo(out, sAddr) {
			t.Errorf("ordinary call from a guest: %d", got.StatusCode)
		}
	})
}

// A request outside a call (MESSAGE) holds no dialog: the guest goes when it
// is answered. §5.2.10.2: an unknown sos URN loses labels until it is known.
func TestGuestMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, guestsOn)
		msg := request("MESSAGE", phone.String())
		msg.RequestURI = "urn:service:sos.police.unknown"
		got := r.to(r.in(phone, "udp", msg), ecscf1)
		if got.RequestURI != "urn:service:sos.police" || guestCount(r) != 1 {
			t.Fatalf("Request-URI %s, %d guests", got.RequestURI, guestCount(r))
		}
		r.to(r.in(ecscf1, "udp", answer(got, 200)), phone)
		if guestCount(r) != 0 {
			t.Errorf("%d guests after the MESSAGE", guestCount(r))
		}
	})
}

// A guest's answered call is ended after Emergency.GuestLimit: BYE to the
// E-CSCF (TS 24.229 §5.2.8.1.2 steps), then the guest goes.
func TestGuestCallLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, guestsOn)
		inv := r.to(guestCall(r, "tel:911"), ecscf1)
		ok := answer(inv, 200, "Contact", "<sip:198.18.25.70:5060>")
		ok.Prepend("Record-Route", "<sip:e@198.18.25.70;lr>")
		r.to(r.in(ecscf1, "udp", ok), phone)
		time.Sleep(2*time.Hour - time.Minute)
		synctest.Wait()
		if out := r.take(); sentTo(out, ecscf1) {
			t.Fatal("released before the limit")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		bye := r.to(r.take(), ecscf1)
		if bye.Method != "BYE" {
			t.Fatalf("sent %s, want BYE", bye.Method)
		}
		r.in(ecscf1, "udp", answer(bye, 200))
		if guestCount(r) != 0 {
			t.Errorf("%d guests after the limit", guestCount(r))
		}
	})
}
