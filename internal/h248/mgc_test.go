package h248

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func scReply(t *testing.T, m *Message) (*Command, *Error) {
	t.Helper()
	tr := m.Transactions[0]
	if tr.Kind != Reply {
		t.Fatalf("%+v", tr)
	}
	if tr.Error != nil {
		return nil, tr.Error
	}
	if tr.Actions[0].Error != nil {
		return nil, tr.Actions[0].Error
	}
	return tr.Actions[0].Commands[0], nil
}

func TestRegistration(t *testing.T) {
	r := newRig(t)
	gw := r.c.Gateway("mgw1")
	m := r.connect(t, mgAddr)
	r.waitEvent(t, EventUp)

	// A profile we do not have: our profile in the reply, not registered
	// (TS 29.332 §A.17.1.2). A version above ours: ours back (H.248.1 §11.3),
	// in a version 1 message.
	m.send(`!/1 [192.0.2.10]:2944 T=1{C=-{SC=ROOT{SV{MT=RS,RE="901 Cold Boot",V=3,PF=other/1}}}}`)
	rep := m.next()
	c, e := scReply(t, rep)
	if e != nil || rep.Version != 1 || c.Desc[0].Find(ProfileToken).Value != "threegimscsiw/7" || c.Desc[0].Find(VersionToken).Value != "2" {
		t.Fatalf("%+v %v", rep, e)
	}
	if gw.Status().Registered {
		t.Fatal("registered with a profile we do not have")
	}
	// Without a profile, a registration is refused the same way (TS 29.232 §14.1.4).
	m.send(`!/1 mg T=2{C=-{SC=ROOT{SV{MT=RS,RE="902",V=2}}}}`)
	if c, _ := scReply(t, m.next()); c.Desc[0].Find(ProfileToken) == nil {
		t.Fatal("no profile offered")
	}
	// Our profile, version 3: registered, version 2.
	m.send(`!/1 mg T=3{C=-{SC=ROOT{SV{MT=RS,RE="901 Cold Boot",V=3,PF=ThreeGIMSCSIW/7}}}}`)
	c, _ = scReply(t, m.next())
	if c.Desc[0].Find(ProfileToken) != nil || c.Desc[0].Find(VersionToken).Value != "2" {
		t.Fatalf("%+v", c.Desc[0])
	}
	if e := r.waitEvent(t, EventRegistered); e.Reason != ReasonColdBoot {
		t.Fatalf("%+v", e)
	}
	if st := gw.Status(); !st.Registered || !st.InService || st.Version != 2 || st.Profile != "ThreeGIMSCSIW/7" {
		t.Fatalf("%+v", st)
	}
	// Another version now: 406 (§11.3); ours works.
	m.send(`!/3 mg T=4{C=-{N=a{OE=1{g/sc}}}}`)
	if _, e := scReply(t, m.next()); e == nil || e.Code != 406 {
		t.Fatalf("%v", e)
	}
	m.send(`!/2 mg T=5{C=-{N=a{OE=1{g/sc}}}}`)
	if rep := m.next(); rep.Version != 2 || rep.Transactions[0].Error != nil {
		t.Fatalf("%+v", rep)
	}
	// Failover is not in TS 29.332 table A.8.8/2: 501.
	m.send(`!/2 mg T=6{C=-{SC=ROOT{SV{MT=FL,RE="909"}}}}`)
	if _, e := scReply(t, m.next()); e == nil || e.Code != 501 {
		t.Fatalf("%v", e)
	}
	// No reason: 442.
	m.send(`!/2 mg T=7{C=-{SC=ROOT{SV{MT=RS}}}}`)
	if _, e := scReply(t, m.next()); e == nil || e.Code != 442 {
		t.Fatalf("%v", e)
	}
}

func TestServiceStates(t *testing.T) {
	r := newRig(t)
	gw := r.c.Gateway("mgw1")
	m := r.connect(t, mgAddr)
	r.waitEvent(t, EventUp)
	m.register()
	r.waitEvent(t, EventRegistered)

	// TS 29.232 §14.1.8: terminations out of service, wildcarded.
	m.send(`!/2 mg T=10{C=-{W-SC=TDM/1/*{SV{MT=FO,RE="906 Loss of lower layer connectivity"}}}}`)
	c, e := scReply(t, m.next())
	if e != nil || !c.Wildcard || c.Terms[0] != "TDM/1/*" {
		t.Fatalf("%+v %v", c, e)
	}
	ev := r.waitEvent(t, EventTermination)
	if ev.InService || !ev.Forced || ev.Reason != 906 || !reflect.DeepEqual(ev.Terms, []string{"TDM/1/*"}) || ev.Context != NullContext {
		t.Fatalf("%+v", ev)
	}
	// §14.1.9: back in service.
	m.send(`!/2 mg T=11{C=-{SC=TDM/1/3{SV{MT=RS,RE="900"}}}}`)
	m.next()
	if ev := r.waitEvent(t, EventTermination); !ev.InService {
		t.Fatalf("%+v", ev)
	}
	// §14.1.1: the gateway goes out of service; Graceful.
	m.send(`!/2 mg T=12{C=-{SC=ROOT{SV{MT=GR,RE="908 MG Impending Failure"}}}}`)
	m.next()
	if ev := r.waitEvent(t, EventOutOfService); ev.Forced || ev.Reason != 908 {
		t.Fatalf("%+v", ev)
	}
	if st := gw.Status(); !st.Registered || st.InService {
		t.Fatalf("%+v", st)
	}
	// §14.1.3 restoration, then §14.1.2 communication up (Disconnected): no
	// profile needed for either.
	m.send(`!/2 mg T=13{C=-{SC=ROOT{SV{MT=RS,RE="900 Service Restored"}}}}`)
	m.next()
	r.waitEvent(t, EventRegistered)
	m.send(`!/2 mg T=14{C=-{SC=ROOT{SV{MT=DC,RE="900"}}}}`)
	m.next()
	if ev := r.waitEvent(t, EventRegistered); ev.Method != "Disconnected" || !gw.Status().InService {
		t.Fatalf("%+v", ev)
	}

	// §14.1.10 audit of service states, wildcarded.
	type res struct {
		s   []ServiceState
		err error
	}
	got := make(chan res, 1)
	go func() { s, err := gw.AuditServiceState(context.Background(), "TDM/1/*"); got <- res{s, err} }()
	req := m.next()
	cmd := req.Transactions[0].Actions[0].Commands[0]
	if !cmd.Type.Is("AuditValue") || !cmd.Wildcard || cmd.Desc[0].Find(MediaToken).Find(TerminationStateToken).Find(ServiceStatesToken) == nil {
		t.Fatalf("%+v", cmd)
	}
	m.send(`!/2 mg P=` + itoa(req.Transactions[0].ID) + `{C=-{AV=TDM/1/1{M{TS{SI=IV}}},AV=TDM/1/2{M{TS{SI=OS}}}}}`)
	x := <-got
	if x.err != nil || !reflect.DeepEqual(x.s, []ServiceState{{"TDM/1/1", "InService"}, {"TDM/1/2", "OutOfService"}}) {
		t.Fatalf("%+v %v", x.s, x.err)
	}
	// Periodic audit of Root (§11.6), answered with an error in the command.
	done := make(chan error, 1)
	go func() { done <- gw.AuditRoot(context.Background()) }()
	req = m.next()
	if d := req.Transactions[0].Actions[0].Commands[0].Desc[0]; !d.Is(AuditToken) || len(d.Body) != 0 {
		t.Fatalf("%+v", d)
	}
	m.send(`!/2 mg P=` + itoa(req.Transactions[0].ID) + `{C=-{AV=ROOT}}`)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// §14.1.6 ordered re-register: not registered until the gateway's HandOff.
	go func() { done <- gw.OrderReregister(context.Background()) }()
	req = m.next()
	sv := req.Transactions[0].Actions[0].Commands[0].Desc[0]
	if !HandOffToken.Is(sv.Find(MethodToken).Value) || sv.Find(ReasonToken).Value != "903 MGC Directed Change" {
		t.Fatalf("%+v", sv)
	}
	m.send(`!/2 mg P=` + itoa(req.Transactions[0].ID) + `{C=-{SC=ROOT}}`)
	if err := <-done; err != nil || gw.Status().Registered {
		t.Fatal(err, gw.Status())
	}
	m.send(`!/1 mg T=15{C=-{SC=ROOT{SV{MT=HO,RE="903",V=2,PF=threegimscsiw/7}}}}`)
	m.next()
	r.waitEvent(t, EventRegistered)
	// The association ends: not registered.
	_ = m.p.close()
	r.waitEvent(t, EventDown)
	if st := gw.Status(); st.Registered || st.InService {
		t.Fatalf("%+v", st)
	}
}

func TestRestoreWait(t *testing.T) {
	tm := fastTimers()
	tm.RestoreWait = 50 * time.Millisecond
	r := newRigTimers(t, tm)
	gw := r.c.Gateway("mgw1")
	for i, want := range []int{ReasonColdBoot, ReasonWarmBoot} {
		m := r.connect(t, mgAddr)
		r.waitEvent(t, EventUp)
		// Tw (Q.1950 §9.1.2.1) runs out: MGCF Restoration, Cold Boot the
		// first time since we started, Warm Boot after.
		req := m.next()
		sv := req.Transactions[0].Actions[0].Commands[0].Desc[0]
		if !RestartToken.Is(sv.Find(MethodToken).Value) || sv.Find(ReasonToken).Value != itoa(uint32(want))+" "+reasonText[want] {
			t.Fatalf("%d: %+v", i, sv)
		}
		m.send(`!/2 mg P=` + itoa(req.Transactions[0].ID) + `{C=-{SC=ROOT}}`)
		r.waitEvent(t, EventRegistered)
		if !gw.Status().Registered {
			t.Fatal("not registered")
		}
		_ = m.p.close()
		r.waitEvent(t, EventDown)
	}
	// A gateway that registers within Tw gets no restoration.
	m := r.connect(t, mgAddr)
	r.waitEvent(t, EventUp)
	m.register()
	m.quiet(150 * time.Millisecond)
	if _, err := gw.Request(context.Background(), nil); err == nil {
		t.Fatal("empty request accepted")
	}
	_ = m.p.close()
	r.waitEvent(t, EventDown)
	if _, err := gw.Request(context.Background(), []*Action{{Context: NullContext, Commands: []*Command{{Type: AuditValueToken, Terms: []string{"ROOT"}}}}}); !errors.Is(err, ErrNotConnected) {
		t.Fatal(err)
	}
}

func TestParseServiceChange(t *testing.T) {
	m, err := Parse([]byte(`!/2 mg T=1{C=-{SC=ROOT{SV{Method=Restart,Reason="901 Cold Boot",Version=2,Profile=p/1,MgcIdToTry=<mgc2>,AD=2944,DL=5,20261221T10000000}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ParseServiceChange(m.Transactions[0].Actions[0].Commands[0])
	want := &ServiceChange{Method: RestartToken, Reason: 901, ReasonText: "Cold Boot", Version: 2, Profile: "p/1", MgcID: "<mgc2>",
		Address: "2944", Delay: "5", TimeStamp: "20261221T10000000"}
	if err != nil || !reflect.DeepEqual(sc, want) {
		t.Fatalf("%+v %v", sc, err)
	}
	for _, bad := range []string{`SC=ROOT`, `SC=ROOT{SV{MT=XX,RE="1"}}`, `SC=ROOT{SV{MT=RS,RE="x"}}`, `SC=ROOT{SV{MT=RS,RE="1",V=100}}`} {
		m, err := Parse([]byte(`!/2 mg T=1{C=-{` + bad + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseServiceChange(m.Transactions[0].Actions[0].Commands[0]); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
