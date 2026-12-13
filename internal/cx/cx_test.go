package cx

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"vectorcore-ims/internal/diameter/codec"
)

type fake struct {
	got    *codec.Message
	answer func(req *codec.Message) *codec.Message
}

func (f *fake) Request(_ context.Context, m *codec.Message) (*codec.Message, error) {
	f.got = m
	if f.answer == nil {
		return nil, errors.New("down")
	}
	return f.answer(m), nil
}

func client(t *testing.T, f *fake) *Client {
	c, err := New(Config{LocalFQDN: "icscf.ims.example.net", LocalRealm: "ims.example.net", DestinationRealm: "epc.example.net",
		AnswerTimeout: time.Second}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	c.Attach(f)
	return c
}

func experimental(code uint32) *codec.AVP {
	g, _ := codec.NewGrouped(codec.CodeExperimentalResult, 0, codec.FlagMandatory, []*codec.AVP{
		u32(codec.CodeVendorID, 0, gpp), u32(codec.CodeExperimentalResultCode, 0, code)})
	return g
}

func caps(list ...*codec.AVP) *codec.AVP {
	g, _ := codec.NewGrouped(avpServerCaps, gpp, codec.FlagMandatory, list)
	return g
}

func val(t *testing.T, m *codec.Message, code, vendor uint32) string {
	t.Helper()
	a := m.FindAVP(code, vendor)
	if a == nil {
		return "<none>"
	}
	return string(a.Data)
}

// TS 29.229 §6.1.1 — the UAR carries the identities, the visited network and the
// type; TS 29.229 §5.3 — NO_STATE_MAINTAINED; only Destination-Realm.
func TestUAR(t *testing.T) {
	f := &fake{answer: func(r *codec.Message) *codec.Message {
		return codec.NewAnswer(r).Add(experimental(FirstRegistration), caps(u32(avpMandatoryCap, gpp, 7),
			u32(avpOptionalCap, gpp, 9), str(avpServerName, gpp, "sip:scscf1.ims.example.net:6060"))).Build()
	}}
	c := client(t, f)
	a, err := c.UserAuthorization(UserAuthorization{Public: "sip:+15550001111@ims.example.net", Private: "001010000000001@ims.example.net",
		Visited: "ims.example.net", Type: Registration})
	if err != nil {
		t.Fatal(err)
	}
	m := f.got
	if m.Header.CommandCode != 300 || m.Header.AppID != AppID || m.Header.Flags&codec.FlagRequest == 0 {
		t.Errorf("header %+v", m.Header)
	}
	if m.AVPs[0].Code != codec.CodeSessionID {
		t.Error("Session-Id is not first")
	}
	for _, c := range []struct {
		code, vendor uint32
		want         string
	}{
		{codec.CodeUserName, 0, "001010000000001@ims.example.net"},
		{avpPublicIdentity, gpp, "sip:+15550001111@ims.example.net"},
		{avpVisitedNetwork, gpp, "ims.example.net"},
		{codec.CodeDestinationRealm, 0, "epc.example.net"},
		{codec.CodeDestinationHost, 0, "<none>"},
		{avpUARFlags, gpp, "<none>"},
	} {
		if g := val(t, m, c.code, c.vendor); g != c.want {
			t.Errorf("AVP %d: %q, want %q", c.code, g, c.want)
		}
	}
	if v, _ := m.FindAVP(codec.CodeAuthSessionState, 0).Uint32(); v != codec.AuthSessionStateNoStateMaintained {
		t.Errorf("Auth-Session-State %d", v)
	}
	if v, _ := m.FindAVP(avpUserAuthType, gpp).Uint32(); v != 0 {
		t.Errorf("User-Authorization-Type %d", v)
	}
	vsai, _ := codec.DecodeGrouped(m.FindAVP(codec.CodeVendorSpecificApplicationID, 0))
	if len(vsai) != 2 {
		t.Errorf("Vendor-Specific-Application-Id %v", vsai)
	}
	want := Answer{Result: Result{FirstRegistration, true}, Capabilities: &Capabilities{Mandatory: []uint32{7}, Optional: []uint32{9},
		Names: []string{"sip:scscf1.ims.example.net:6060"}}}
	if a.Result != want.Result || a.ServerName != "" || len(a.Capabilities.Mandatory) != 1 || a.Capabilities.Mandatory[0] != 7 ||
		a.Capabilities.Optional[0] != 9 || a.Capabilities.Names[0] != want.Capabilities.Names[0] {
		t.Errorf("answer %+v %+v", a, a.Capabilities)
	}
}

func TestUAREmergencyAndType(t *testing.T) {
	f := &fake{answer: func(r *codec.Message) *codec.Message {
		return codec.NewAnswer(r).Add(u32(codec.CodeResultCode, 0, 2001), str(avpServerName, gpp, "sip:s@x")).Build()
	}}
	a, _ := client(t, f).UserAuthorization(UserAuthorization{Public: "p", Private: "i", Visited: "v", Type: DeRegistration, Emergency: true})
	flags := f.got.FindAVP(avpUARFlags, gpp)
	if v, _ := flags.Uint32(); v != 1 || flags.Flags&codec.FlagMandatory != 0 {
		t.Errorf("UAR-Flags %v", flags)
	}
	if v, _ := f.got.FindAVP(avpUserAuthType, gpp).Uint32(); v != 1 {
		t.Errorf("type %d", v)
	}
	// Base DIAMETER_SUCCESS is 2001 too, but not experimental.
	if a.Result != (Result{2001, false}) || a.ServerName != "sip:s@x" || a.Capabilities != nil {
		t.Errorf("%+v", a)
	}
}

func TestLIR(t *testing.T) {
	f := &fake{answer: func(r *codec.Message) *codec.Message {
		return codec.NewAnswer(r).Add(experimental(UnregisteredService), caps(),
			codec.NewString(avpWildcardedPublic, gpp, 0, "sip:!.*!@ims.example.net")).Build()
	}}
	c := client(t, f)
	a, err := c.LocationInfo("tel:+15550001111", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.got.Header.CommandCode != 302 || val(t, f.got, avpPublicIdentity, gpp) != "tel:+15550001111" ||
		f.got.FindAVP(avpOriginatingReq, gpp) != nil || f.got.FindAVP(avpUserAuthType, gpp) != nil {
		t.Errorf("LIR %+v", f.got.AVPs)
	}
	if a.Result != (Result{UnregisteredService, true}) || a.Capabilities == nil || len(a.Capabilities.Mandatory) != 0 || a.Wildcarded != "sip:!.*!@ims.example.net" {
		t.Errorf("%+v", a)
	}
	rc := RegistrationAndCapabilities
	c.LocationInfo("tel:+15550001111", true, &rc)
	if v, _ := f.got.FindAVP(avpOriginatingReq, gpp).Uint32(); f.got.FindAVP(avpOriginatingReq, gpp) == nil || v != 0 {
		t.Error("Originating-Request")
	}
	if v, _ := f.got.FindAVP(avpUserAuthType, gpp).Uint32(); v != 2 {
		t.Error("User-Authorization-Type")
	}
	if c.LIRs.Load() != 2 {
		t.Error("count")
	}
}

func TestNoAnswer(t *testing.T) {
	c := client(t, &fake{})
	if _, err := c.LocationInfo("x", false, nil); !errors.Is(err, ErrNoAnswer) || c.NoAnswer.Load() != 1 {
		t.Errorf("%v", err)
	}
}

// An Experimental-Result from another vendor is not a Cx code.
func TestOtherVendor(t *testing.T) {
	g, _ := codec.NewGrouped(codec.CodeExperimentalResult, 0, codec.FlagMandatory, []*codec.AVP{
		u32(codec.CodeVendorID, 0, 99), u32(codec.CodeExperimentalResultCode, 0, 2001)})
	a := parse(codec.NewAnswer(codec.NewRequest(302, AppID).Build()).Add(g).Build())
	if a.Result.Success() || a.Result.Experimental {
		t.Errorf("%+v", a.Result)
	}
}

func TestConfig(t *testing.T) {
	if _, err := New(Config{LocalFQDN: "a", LocalRealm: "b", DestinationRealm: "c"}, nil); err == nil {
		t.Error("no timeout accepted")
	}
}

func FuzzParse(f *testing.F) {
	m := codec.NewAnswer(codec.NewRequest(300, AppID).Build()).Add(experimental(FirstRegistration),
		caps(u32(avpMandatoryCap, gpp, 1), str(avpServerName, gpp, "sip:s")), str(avpServerName, gpp, "sip:t")).Build()
	b, _ := m.Encode()
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := codec.DecodeMessage(bytes.NewReader(b), 1<<16)
		if err != nil {
			return
		}
		_ = parse(m)
	})
}

// TS 29.229 §6.3.59 — LIA-Flags bit 0 is PSI Direct Routing; other bits are
// discarded.
func TestLIAFlags(t *testing.T) {
	for _, tc := range []struct {
		flags uint32
		want  bool
	}{{1, true}, {3, true}, {2, false}} {
		a := parse(codec.NewAnswer(codec.NewRequest(302, AppID).Build()).Add(u32(avpLIAFlags, gpp, tc.flags)).Build())
		if a.PSIDirect != tc.want {
			t.Errorf("flags %d: %v", tc.flags, a.PSIDirect)
		}
	}
	if parse(codec.NewAnswer(codec.NewRequest(302, AppID).Build()).Build()).PSIDirect {
		t.Error("set without LIA-Flags")
	}
}
