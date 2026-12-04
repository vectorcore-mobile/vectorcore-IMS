package rx

import (
	"errors"
	"log/slog"
	"testing"

	"vectorcore-ims/internal/diameter/codec"
)

// TS 29.214 §4.4.7 — the restoration request: Rx-Request-Type
// PCSCF_RESTORATION (V only), no session state, IMSI and APN, and our
// features with M clear (§5.4.1).
func TestRestore(t *testing.T) {
	s := &script{extra: []*codec.AVP{features(featureListRestoration, featureRestoration)}}
	c, _ := New(retryConfig(), slog.New(slog.DiscardHandler))
	c.Attach(s)
	if err := c.Restore("001010123456789", "ims"); err != nil {
		t.Fatal(err)
	}
	m := s.got[0]
	if m.Header.CommandCode != cmdAA {
		t.Fatalf("command %d", m.Header.CommandCode)
	}
	rt := m.FindAVP(avpRxRequestType, gpp)
	if v, _ := rt.Uint32(); rt == nil || v != 2 || rt.Flags&codec.FlagMandatory != 0 {
		t.Errorf("Rx-Request-Type %+v", rt)
	}
	if v, _ := m.FindAVP(codec.CodeAuthSessionState, 0).Uint32(); v != 1 {
		t.Errorf("Auth-Session-State %d", v)
	}
	sub, _ := codec.DecodeGrouped(m.FindAVP(avpSubscriptionID, 0))
	if len(sub) != 2 {
		t.Fatalf("Subscription-Id %v", sub)
	}
	if typ, _ := sub[0].Uint32(); typ != 1 || string(sub[1].Data) != "001010123456789" {
		t.Errorf("Subscription-Id type %d data %q", typ, sub[1].Data)
	}
	if a := m.FindAVP(avpCalledStation, 0); a == nil || string(a.Data) != "ims" {
		t.Errorf("Called-Station-Id %v", a)
	}
	sf := m.FindAVP(avpSupportedFeat, gpp)
	if sf == nil || sf.Flags&codec.FlagMandatory != 0 || supported(m, 2) != 1 {
		t.Errorf("Supported-Features %+v", sf)
	}
	if c.Open() != 0 || c.Restores.Load() != 1 {
		t.Error("restoration counted as a session, or not counted")
	}
}

// A PCRF that answers without the feature, refuses, or does not answer.
func TestRestoreFails(t *testing.T) {
	for name, c := range map[string]struct {
		s    *script
		want func(error) bool
	}{
		"no feature": {&script{}, func(e error) bool { return errors.Is(e, ErrNotSupported) }},
		"other list": {&script{extra: []*codec.AVP{features(1, 1)}}, func(e error) bool { return errors.Is(e, ErrNotSupported) }},
		"refused":    {&script{results: []uint32{5030}}, func(e error) bool { var r *Refused; return errors.As(e, &r) && r.Code == 5030 }},
		"no answer":  {&script{results: []uint32{0}}, func(e error) bool { return errors.Is(e, ErrNoAnswer) }},
	} {
		cl, _ := New(retryConfig(), slog.New(slog.DiscardHandler))
		cl.Attach(c.s)
		if err := cl.Restore("1", "ims"); !c.want(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
