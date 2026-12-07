package scscf

import (
	"errors"
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/diameter/codec"
)

// registeredWatched registers the user with the TAS filter and a reg event
// subscription from the phone, and clears what was sent.
func (r *rig) registeredWatched() {
	r.t.Helper()
	r.h.data = ifcData
	r.registered("c1", ue)
	for _, q := range r.requests() {
		r.answerAS(q, 200)
	}
	if ok := r.subscribe(r.subscribeReq("tel:+15550100", "tel:+15550100", true, 3600)); ok.StatusCode != 200 {
		r.t.Fatalf("SUBSCRIBE: %d", ok.StatusCode)
	}
	for _, q := range r.requests() {
		r.answerAS(q, 200)
	}
	r.h.sars()
}

// split separates the NOTIFYs from the third-party REGISTERs.
func split(list []sent) (notify, register []sent) {
	for _, q := range list {
		switch q.m.Method {
		case "NOTIFY":
			notify = append(notify, q)
		case "REGISTER":
			register = append(register, q)
		}
	}
	return
}

// TS 29.228 §6.1.3 PERMANENT_TERMINATION; TS 24.229 §5.4.1.5: NOTIFY with
// every registration terminated and event "rejected", the subscription ends,
// the AS gets expiration zero, and no SAR (the HSS started it).
func TestRTRPermanent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registeredWatched()
		a := r.s.Terminate(cx.Termination{Private: private, Reason: cx.PermanentTermination, Info: "subscription ended"})
		synctest.Wait()
		if a.Result.Code != codec.DiameterSuccess || len(a.Deregistered) != 0 {
			t.Fatalf("answer %+v", a)
		}
		n, reg := split(r.requests())
		if len(n) != 1 || n[0].m.Get("Subscription-State") != "terminated;reason=noresource" {
			t.Fatalf("NOTIFYs: %v", n)
		}
		tel := doc(t, n[0].m).find("tel:+15550100")
		if tel == nil || tel.State != "terminated" || len(tel.Contacts) != 1 || tel.Contacts[0].State != "terminated" || tel.Contacts[0].Event != "rejected" {
			t.Errorf("tel: %+v", tel)
		}
		if len(reg) != 1 || reg[0].dest.Addr != tas || reg[0].m.Get("Expires") != "0" {
			t.Errorf("third-party REGISTERs: %v", reg)
		}
		if s := r.h.sars(); len(s) != 0 {
			t.Errorf("SAR sent: %v", s)
		}
		if len(r.s.subs) != 0 || len(r.s.watches) != 0 || len(r.s.public) != 0 || r.s.Deregistered.Load() != 1 {
			t.Errorf("held: %d subscribers, %d watches, %d identities", len(r.s.subs), len(r.s.watches), len(r.s.public))
		}
	})
}

// SERVER_CHANGE naming an implicit identity: the whole set goes, "deactivated".
// NEW_SERVER_ASSIGNED: removed without NOTIFY or third-party REGISTER
// (operator decision 2026-12-05). REMOVE_S-CSCF: nothing to remove.
// An unknown private identity: success.
func TestRTRReasons(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registeredWatched()
		r.s.Terminate(cx.Termination{Private: private, Reason: cx.RemoveSCSCF})
		if len(r.s.subs[private].regs) != 1 {
			t.Fatal("REMOVE_S-CSCF removed a registration")
		}
		if a := r.s.Terminate(cx.Termination{Private: "nobody@ims.example.net", Reason: cx.PermanentTermination}); a.Result.Code != codec.DiameterSuccess {
			t.Errorf("unknown private identity: %+v", a)
		}
		r.s.Terminate(cx.Termination{Private: private, Public: []string{"tel:+15550100"}, Reason: cx.ServerChange})
		synctest.Wait()
		n, reg := split(r.requests())
		if len(n) != 1 || len(reg) != 1 {
			t.Fatalf("SERVER_CHANGE: %d NOTIFYs, %d REGISTERs", len(n), len(reg))
		}
		if tel := doc(t, n[0].m).find("tel:+15550100"); tel == nil || tel.Contacts[0].Event != "deactivated" {
			t.Errorf("tel: %+v", tel)
		}

		r2 := newRig(t)
		r2.registeredWatched()
		r2.s.Terminate(cx.Termination{Private: private, Public: []string{"sip:+15550199@ims.example.net"}, Reason: cx.NewServerAssigned})
		if len(r2.s.subs[private].regs) != 1 {
			t.Fatal("an identity not in the set removed the registration")
		}
		r2.s.Terminate(cx.Termination{Private: private, Public: []string{"tel:+15550100"}, Reason: cx.NewServerAssigned})
		synctest.Wait()
		if q := r2.requests(); len(q) != 0 {
			t.Errorf("NEW_SERVER_ASSIGNED sent %d requests", len(q))
		}
		if len(r2.s.subs) != 0 || len(r2.s.watches) != 0 {
			t.Error("NEW_SERVER_ASSIGNED left state")
		}
		if a := r2.s.Terminate(cx.Termination{Private: private, Reason: 9}); a.Result.Code != codec.DiameterUnableToComply {
			t.Errorf("unknown reason: %+v", a)
		}
	})
}

// TS 24.229 §5.4.1.5 NOTE 1 — deregistration by the operator: the HSS gets
// ADMINISTRATIVE_DEREGISTRATION (TS 29.228 table 6.1.2.1).
func TestAdminDeregister(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registeredWatched()
		r.s.cfg().AdminDeregister = false
		if err := r.s.Deregister("tel:+15550100", true); !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("turned off: %v", err)
		}
		r.s.cfg().AdminDeregister = true
		if err := r.s.Deregister("tel:+15550199", true); !errors.Is(err, ErrNotRegistered) {
			t.Errorf("unknown identity: %v", err)
		}
		if err := r.s.Deregister("tel:+15550100", true); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if s := r.h.sars(); len(s) != 1 || s[0] != cx.AdministrativeDereg {
			t.Errorf("SAR: %v", s)
		}
		n, reg := split(r.requests())
		if len(n) != 1 || len(reg) != 1 || doc(t, n[0].m).find("tel:+15550100").Contacts[0].Event != "deactivated" {
			t.Errorf("%d NOTIFYs, %d REGISTERs", len(n), len(reg))
		}
		if err := r.s.Deregister("tel:+15550100", true); !errors.Is(err, ErrNotRegistered) {
			t.Errorf("second time: %v", err)
		}
	})
}

// TS 29.228 §6.2.2.1 and table 6.2.2.1.1: the profile is replaced; an
// unknown private identity, and a profile we cannot use, are refused and
// the profile in use is kept.
func TestPPR(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registered("c1", ue)
		r.requests()
		if res := r.s.Push(cx.Push{Private: "nobody@ims.example.net", UserData: []byte(ifcData)}); res.Code != cx.UserUnknown || !res.Experimental {
			t.Errorf("unknown: %+v", res)
		}
		if res := r.s.Push(cx.Push{Private: private, UserData: []byte("<IMSSubscription>")}); res.Code != cx.NotSupportedData || !res.Experimental {
			t.Errorf("unusable: %+v", res)
		}
		if u := r.s.Users(); len(u) != 1 || len(u[0].Servers) != 0 {
			t.Fatalf("profile changed by a refused update: %+v", u)
		}
		if res := r.s.Push(cx.Push{Private: private, Charging: true}); res.Code != codec.DiameterSuccess {
			t.Errorf("charging only: %+v", res)
		}
		if res := r.s.Push(cx.Push{Private: private, UserData: []byte(ifcData)}); res.Code != codec.DiameterSuccess || res.Experimental {
			t.Fatalf("update: %+v", res)
		}
		if u := r.s.Users(); len(u) != 1 || len(u[0].Servers) != 4 || r.s.ProfileUpdates.Load() != 1 {
			t.Errorf("after the update: %+v", u)
		}
		if q := r.requests(); len(q) != 0 {
			t.Errorf("update sent %d requests", len(q))
		}
	})
}
