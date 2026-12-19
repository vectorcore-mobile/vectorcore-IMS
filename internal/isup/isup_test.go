package isup

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An IAM as in Q.763 table 32, written by hand: called +1 999 555 5100 (an odd
// number of digits), calling 999 955 0123 with presentation restricted.
func TestIAM(t *testing.T) {
	raw := unhex(t, "01 01 2001 0a 03 02 0a 08 8410 919955550100"+" 0a07 0317 9999551032"+" 3d01 1f 00")
	m, err := Decode(ITU, raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.Type != IAM || len(m.Params) != 7 {
		t.Fatalf("got %v", m)
	}
	called, _ := m.Get(CalledPartyNumber)
	n, err := DecodeNumber(called)
	if want := (Number{Nature: NatureInternational, Plan: PlanE164, Digits: "19995555100"}); err != nil || n != want {
		t.Errorf("called = %+v, %v", n, err)
	}
	calling, _ := m.Get(CallingPartyNumber)
	n, err = DecodeNumber(calling)
	if want := (Number{Nature: NatureNational, Plan: PlanE164, Presentation: PresentationRestricted,
		Screening: NetworkProvided, Digits: "9999550123"}); err != nil || n != want {
		t.Errorf("calling = %+v, %v", n, err)
	}
	fci, _ := m.Get(ForwardCallIndicators)
	f, err := DecodeForwardCall(fci)
	if want := (ForwardCall{ISUPAllTheWay: true, ISDNAccess: true}); err != nil || f != want {
		t.Errorf("forward call indicators = %+v, %v", f, err)
	}
	if v, ok := m.Get(HopCounter); !ok || !bytes.Equal(v, []byte{31}) {
		t.Errorf("hop counter = %x", v)
	}
	out, err := Encode(ITU, m)
	if err != nil || !bytes.Equal(out, raw) {
		t.Errorf("encoded %x, %v", out, err)
	}
	// The optional part alone changes with Del and Set; the order of mandatory
	// parameters given to Encode does not matter.
	m.Del(HopCounter)
	m.Params[0], m.Params[4] = m.Params[4], m.Params[0]
	if out, err = Encode(ITU, m); err != nil || !bytes.Equal(out[:15], raw[:15]) || len(out) != len(raw)-3 {
		t.Errorf("encoded %x, %v", out, err)
	}
}

// The messages of our lab captures between two Yate servers (2023-06-19 and
// 2024-03-01), without the CIC. They show how Yate does ANSI, not what the
// standard says; see ansi in tables.go.
func TestYateANSI(t *testing.T) {
	for _, c := range []struct {
		hex  string
		typ  Type
		more func(m *Message) (got, want any)
	}{
		{"010000000a03060a038090a204828002000a048200010000", IAM, func(m *Message) (any, any) {
			a, _ := m.Get(CalledPartyNumber)
			b, _ := m.Get(CallingPartyNumber)
			na, _ := DecodeNumber(a)
			nb, _ := DecodeNumber(b)
			return []Number{na, nb}, []Number{{Nature: 2, Flag: true, Digits: "200"}, {Nature: 2, Digits: "100"}}
		}},
		{"010000000a03060c038090a2068280551532040a048200330300", IAM, func(m *Message) (any, any) {
			a, _ := m.Get(CalledPartyNumber)
			n, _ := DecodeNumber(a)
			usi, _ := m.Get(UserServiceInformation)
			return []any{n, usi}, []any{Number{Nature: 2, Flag: true, Digits: "5551234"}, []byte{0x80, 0x90, 0xA2}}
		}},
		{"0600000000"[:8], ACM, nil},
		{"2c0100", CPG, func(m *Message) (any, any) {
			v, _ := m.Get(EventInformation)
			return v, []byte{EventAlerting}
		}},
		{"0900", ANM, nil},
		{"0c0200028a90", REL, func(m *Message) (any, any) {
			v, _ := m.Get(CauseIndicators)
			c, _ := DecodeCause(v)
			return c, Cause{Location: LocationBeyondInterworking, Value: 16}
		}},
		{"10", RLC, nil},
		{"12", RSC, nil},
	} {
		raw := unhex(t, c.hex)
		m, err := Decode(ANSI, raw)
		if err != nil || m.Type != c.typ {
			t.Errorf("%s: %v, %v", c.hex, m, err)
			continue
		}
		if c.more != nil {
			if got, want := c.more(m); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: got %+v, want %+v", c.hex, got, want)
			}
		}
		if out, err := Encode(ANSI, m); err != nil || !bytes.Equal(out, raw) {
			t.Errorf("%s: encoded %x, %v", c.hex, out, err)
		}
	}
	// The same octets are not an ITU message: RLC has a pointer there.
	if _, err := Decode(ITU, []byte{0x10}); !errors.Is(err, ErrFormat) {
		t.Errorf("ITU RLC without a pointer: %v", err)
	}
}

func TestDecodeErrors(t *testing.T) {
	for _, c := range []struct {
		name, hex string
		want      error
	}{
		{"empty", "", ErrFormat},
		// Q.764 §2.9.5 a)
		{"short fixed part", "0600", ErrFormat},
		{"no pointers", "0c", ErrFormat},
		{"no optional pointer", "0c02", ErrFormat},
		// b)
		{"variable pointer too far", "0c090002809000"[:12], ErrFormat},
		{"optional pointer too far", "0905", ErrFormat},
		// c)
		{"variable too long", "0c0200098a90", ErrFormat},
		{"optional too long", "090112098a90", ErrFormat},
		{"optional name alone", "090112", ErrFormat},
		{"zero pointer for mandatory", "0c0000028a90", ErrFormat},
		// Not errors.
		{"no end octet", "090112028a90", nil},
		{"octets after the end", "0900ffff", nil},
		{"unrecognized", "4f0102", ErrUnrecognized},
	} {
		m, err := Decode(ITU, unhex(t, c.hex))
		if !errors.Is(err, c.want) || c.want == nil && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if c.want == ErrUnrecognized && (m == nil || m.Type != 0x4F || !bytes.Equal(m.Raw, []byte{1, 2})) {
			t.Errorf("%s: %v", c.name, m)
		}
	}
	if _, err := Decode(ANSI, []byte{byte(CON), 0, 0, 0}); !errors.Is(err, ErrUnrecognized) {
		t.Errorf("CON in ANSI: %v", err)
	}
}

func TestEncodeErrors(t *testing.T) {
	long := make([]byte, 255)
	for name, m := range map[string]*Message{
		"unknown type":       {Type: 0x4F},
		"mandatory missing":  {Type: REL},
		"wrong fixed size":   {Type: ACM, Params: []Param{{BackwardCallIndicators, []byte{0}}}},
		"optional not taken": {Type: BLO, Params: []Param{{CauseIndicators, []byte{0x80, 0x90}}}},
		"too long":           {Type: ANM, Params: []Param{{AccessTransport, make([]byte, 256)}}},
		"out of reach":       {Type: REL, Params: []Param{{CauseIndicators, long}, {AccessTransport, nil}}},
		"name 0":             {Type: ANM, Params: []Param{{0, nil}}},
	} {
		if b, err := Encode(ITU, m); !errors.Is(err, ErrEncode) {
			t.Errorf("%s: %x, %v", name, b, err)
		}
	}
}

// Every message type can be written with nothing but its mandatory parameters,
// and reads back the same.
func TestEveryFormat(t *testing.T) {
	for _, v := range []Variant{ITU, ANSI} {
		for i := 0; i < 256; i++ {
			f, ok := formatOf(v, Type(i))
			if !ok {
				continue
			}
			if strings.HasPrefix(Type(i).String(), "message type") {
				t.Errorf("type %d has no name", i)
			}
			m := &Message{Type: Type(i)}
			for _, x := range f.fixed {
				m.Add(x.code, make([]byte, x.size))
			}
			for _, c := range f.variable {
				m.Add(c, []byte{1, 2, 3})
			}
			if f.optional {
				m.Add(ParameterCompatibility, []byte{1, 0x80})
				m.Add(GenericNotificationIndicator, []byte{0x80})
				m.Add(GenericNotificationIndicator, []byte{0x81}) // may be repeated
			}
			b, err := Encode(v, m)
			if err != nil {
				t.Errorf("%s %s: %v", v, m.Type, err)
				continue
			}
			if got, err := Decode(v, b); err != nil || !reflect.DeepEqual(got, m) {
				t.Errorf("%s %s: %v, %v", v, m.Type, got, err)
			}
		}
	}
}

func TestNumbers(t *testing.T) {
	for _, c := range []struct {
		hex string
		n   Number
	}{
		{"0390", Number{Nature: 3, Plan: 1, Flag: true}},
		{"83902143f5"[:10], Number{Nature: 3, Plan: 1, Flag: true, Digits: "12345"}},
		{"000b", Number{Presentation: AddressNotAvailable, Screening: NetworkProvided}}, // §3.10 note 1
		{"0410bcf0", Number{Nature: 4, Plan: 1, Digits: "CB0F"}},                        // codes 12 and 11, ST
	} {
		b := unhex(t, c.hex)
		n, err := DecodeNumber(b)
		if err != nil || n != c.n {
			t.Errorf("%s: %+v, %v", c.hex, n, err)
		}
		out, err := n.Encode()
		if len(n.Digits)%2 == 1 {
			b[len(b)-1] &= 0x0F // the filler is written as 0000 (§3.9 f)
		}
		if err != nil || !bytes.Equal(out, b) {
			t.Errorf("%s: encoded %x, %v", c.hex, out, err)
		}
	}
	for _, bad := range []string{"", "03", "8310"} {
		if n, err := DecodeNumber(unhex(t, bad)); !errors.Is(err, ErrValue) {
			t.Errorf("%q: %+v, %v", bad, n, err)
		}
	}
	for _, bad := range []Number{{Digits: "+1"}, {Digits: "12a"}, {Nature: 128}, {Plan: 8}} {
		if b, err := bad.Encode(); !errors.Is(err, ErrValue) {
			t.Errorf("%+v: %x, %v", bad, b, err)
		}
	}
	b, err := EncodeGeneric(AdditionalCalling, Number{Nature: 3, Plan: 1, Digits: "12"})
	if err != nil || !bytes.Equal(b, []byte{6, 3, 0x10, 0x21}) {
		t.Errorf("generic %x, %v", b, err)
	}
	if q, n, err := DecodeGeneric(b); err != nil || q != AdditionalCalling || n.Digits != "12" {
		t.Errorf("generic %d %+v %v", q, n, err)
	}
	b, err = EncodeSubsequent("123")
	if err != nil || !bytes.Equal(b, []byte{0x80, 0x21, 0x03}) {
		t.Errorf("subsequent %x, %v", b, err)
	}
	if s, err := DecodeSubsequent(b); err != nil || s != "123" {
		t.Errorf("subsequent %q, %v", s, err)
	}
}

func TestCause(t *testing.T) {
	for _, c := range []struct {
		hex, out string
		want     Cause
	}{
		{"8291", "8291", Cause{Location: LocationLocalPublic, Value: 17}},
		{"80e101", "80e101", Cause{Value: 97, Diagnostic: []byte{1}}},
		{"0280 91", "8291", Cause{Location: 2, Value: 17}}, // with the recommendation octet
		{"e4ff", "e4ff", Cause{Location: 4, Standard: 3, Value: 127}},
	} {
		got, err := DecodeCause(unhex(t, c.hex))
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, %v", c.hex, got, err)
		}
		if b, err := got.Encode(); err != nil || !bytes.Equal(b, unhex(t, c.out)) {
			t.Errorf("%s: encoded %x, %v", c.hex, b, err)
		}
	}
	for _, bad := range []string{"", "82", "0280"} {
		if c, err := DecodeCause(unhex(t, bad)); !errors.Is(err, ErrValue) {
			t.Errorf("%q: %+v, %v", bad, c, err)
		}
	}
}

// Single bits land where Q.763 puts them.
func TestIndicators(t *testing.T) {
	for _, c := range []struct {
		got  []byte
		want []byte
	}{
		{BackwardCall{CalledStatus: SubscriberFree}.Encode(), []byte{0x04, 0}},
		{BackwardCall{Charge: 2, CalledCategory: 1, EndToEnd: 2}.Encode(), []byte{0x92, 0}},
		{BackwardCall{Interworking: true, ISDNAccess: true, SCCP: 2}.Encode(), []byte{0, 0x91}},
		{BackwardCall{EndToEndInfo: true, ISUPAllTheWay: true, Holding: true, EchoControl: true}.Encode(), []byte{0, 0x2E}},
		{ForwardCall{International: true, Interworking: true, Preference: 1}.Encode(), []byte{0x49, 0}},
		{ForwardCall{EndToEnd: 2, EndToEndInfo: true, SCCP: 2, Rest: 0x10}.Encode(), []byte{0x14, 0x84}},
		{Connection{Satellites: 1, ContinuityCheck: 2, EchoControl: true}.Encode(), []byte{0x19}},
		{Redirection{Indicator: 3, OriginalReason: 1, Counter: 2, Reason: 3}.Encode(), []byte{0x13, 0x32}},
	} {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("got %x, want %x", c.got, c.want)
		}
	}
	if r, err := DecodeRedirection([]byte{0x23}); err != nil || r != (Redirection{Indicator: 3, OriginalReason: 2}) {
		t.Errorf("ISUP'88 redirection information: %+v, %v", r, err)
	}
}

func TestRange(t *testing.T) {
	st := make([]bool, 10)
	st[0], st[9] = true, true
	for _, c := range []struct {
		r   Range
		hex string
	}{
		{Range{Circuits: 10, Status: st}, "090102"},
		{Range{Circuits: 31}, "1e"}, // circuit group reset: no status
	} {
		b, err := c.r.Encode()
		if err != nil || !bytes.Equal(b, unhex(t, c.hex)) {
			t.Errorf("%+v: %x, %v", c.r, b, err)
		}
		if r, err := DecodeRange(b); err != nil || !reflect.DeepEqual(r, c.r) {
			t.Errorf("%s: %+v, %v", c.hex, r, err)
		}
	}
	for _, bad := range []string{"", "0901"} {
		if r, err := DecodeRange(unhex(t, bad)); !errors.Is(err, ErrValue) {
			t.Errorf("%q: %+v, %v", bad, r, err)
		}
	}
}

// What can be read can be written and reads the same again; the one exception
// is a message whose parameters were packed closer than Encode packs them.
func FuzzDecode(f *testing.F) {
	for _, s := range []string{"010120010a03020a0884109199555501000a070317999955103200",
		"010000000a03060a038090a204828002000a048200010000", "0c0200028a90", "06000000", "0900", "10",
		"1801020309" + "0102", "2b020302010501020304"} {
		f.Add(uint8(0), unhex(f, s[:len(s)/2*2]))
		f.Add(uint8(1), unhex(f, s[:len(s)/2*2]))
	}
	f.Fuzz(func(t *testing.T, v uint8, b []byte) {
		va := Variant(v % 2)
		m, err := Decode(va, b)
		if err != nil {
			return
		}
		out, err := Encode(va, m)
		if err != nil {
			if !errors.Is(err, ErrEncode) || !strings.Contains(err.Error(), "too long for its pointers") {
				t.Fatalf("%x: %v", b, err)
			}
			return
		}
		again, err := Decode(va, out)
		if err != nil || !reflect.DeepEqual(again, m) {
			t.Fatalf("%x -> %x: %+v, %v", b, out, again, err)
		}
	})
}

func FuzzParams(f *testing.F) {
	for _, s := range []string{"83902143f5", "0280910102", "090102", "1332", "2001"} {
		f.Add(unhex(f, s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if n, err := DecodeNumber(b); err == nil {
			e, err := n.Encode()
			if again, err2 := DecodeNumber(e); err != nil || err2 != nil || again != n {
				t.Fatalf("number %x: %+v %v %v", b, again, err, err2)
			}
		}
		if c, err := DecodeCause(b); err == nil {
			e, err := c.Encode()
			if again, err2 := DecodeCause(e); err != nil || err2 != nil || !reflect.DeepEqual(again, c) {
				t.Fatalf("cause %x: %+v %v %v", b, again, err, err2)
			}
		}
		if r, err := DecodeRange(b); err == nil {
			e, err := r.Encode()
			if again, err2 := DecodeRange(e); err != nil || err2 != nil || !reflect.DeepEqual(again, r) {
				t.Fatalf("range %x: %+v %v %v", b, again, err, err2)
			}
		}
		if c, err := DecodeBackwardCall(b); err == nil && !bytes.Equal(c.Encode(), b[:2]) {
			t.Fatalf("backward call indicators %x: %x", b, c.Encode())
		}
		if c, err := DecodeForwardCall(b); err == nil && !bytes.Equal(c.Encode(), b[:2]) {
			t.Fatalf("forward call indicators %x: %x", b, c.Encode())
		}
		DecodeGeneric(b)
		DecodeSubsequent(b)
		DecodeRedirection(b)
		DecodeConnection(b)
	})
}
