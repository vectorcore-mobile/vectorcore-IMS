package pcscf

import (
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/flood"
	"vectorcore-ims/internal/transport"
)

func floodOn(s *Settings) {
	guestsOn(s)
	s.Flood = &flood.Config{Window: 2 * time.Second, Limit: 3, Ban: time.Minute}
}

// Operator decision 2026-12-05 (pcscf.go flooded): new requests per source over
// the limit ban it; banned sources get no answer, emergency included; core
// servers and requests inside a dialog are not counted.
func TestFlood(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, floodOn)
		for i := 0; i < 3; i++ {
			if len(r.in(phone, "udp", request("REGISTER", phone.String()))) == 0 {
				t.Fatalf("REGISTER %d got nothing", i+1)
			}
		}
		if out := r.in(phone, "udp", request("REGISTER", phone.String())); len(out) != 0 || r.p.FloodBans.Load() != 1 {
			t.Fatalf("4th REGISTER: %d sent, %d bans", len(out), r.p.FloodBans.Load())
		}
		if _, ok := r.p.Banned()[phone.Addr()]; !ok {
			t.Error("not listed as banned")
		}
		if out := guestCall(r, "tel:911"); len(out) != 0 {
			t.Error("emergency call from a banned source was let through")
		}
		r.p.HandleTruncated(transport.Source{Network: "udp", Remote: phone, Local: self}, request("REGISTER", phone.String()))
		if r.p.Flooded.Load() != 3 {
			t.Errorf("dropped %d, want 3", r.p.Flooded.Load())
		}
		inDialog := request("BYE", phone.String())
		inDialog.Set("To", "<sip:b@x>;tag=99")
		r.in(phone, "udp", inDialog)
		if r.p.Flooded.Load() != 3 {
			t.Error("a request inside a dialog was counted")
		}
		for i := 0; i < 10; i++ {
			r.in(sAddr, "udp", request("OPTIONS", sAddr.String()))
		}
		if r.p.FloodBans.Load() != 1 {
			t.Error("a core server was banned")
		}
		time.Sleep(time.Minute)
		if r.to(guestCall(r, "tel:911"), ecscf1) == nil {
			t.Error("ban did not end")
		}
	})
}

func TestFloodOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, guestsOn)
		for i := 0; i < 20; i++ {
			r.in(phone, "udp", request("REGISTER", phone.String()))
		}
		if r.p.FloodBans.Load() != 0 || r.p.Banned() != nil {
			t.Error("limit applied while off")
		}
	})
}

// Settings applied while running: bans stay while the flood limits are the
// same; new limits start with none; off drops them; other settings apply.
func TestApplyKeepsBans(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, floodOn)
		for i := 0; i < 4; i++ {
			r.in(phone, "udp", request("REGISTER", phone.String()))
		}
		if len(r.p.Banned()) != 1 {
			t.Fatalf("banned %v", r.p.Banned())
		}
		set := *r.p.cfg()
		set.RouteMismatch = routeReplace
		if err := r.p.Apply(set); err != nil {
			t.Fatal(err)
		}
		if len(r.p.Banned()) != 1 || r.p.cfg().RouteMismatch != routeReplace {
			t.Error("same limits: ban lost or setting not applied")
		}
		set.Flood = &flood.Config{Window: 2 * time.Second, Limit: 5, Ban: time.Minute}
		_ = r.p.Apply(set)
		if len(r.p.Banned()) != 0 {
			t.Error("new limits kept the old bans")
		}
		set.Flood = nil
		_ = r.p.Apply(set)
		if r.p.Banned() != nil {
			t.Error("flood off still bans")
		}
		set.Host = ""
		if r.p.Apply(set) == nil || r.p.cfg().Host == "" {
			t.Error("bad settings applied")
		}
	})
}
