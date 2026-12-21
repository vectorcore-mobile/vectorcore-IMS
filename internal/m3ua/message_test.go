package m3ua

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An ASP Active with traffic mode loadshare and routing context 7, written by
// hand from RFC 4666 §3.1, §3.2 and §3.7.1.
const aspacHex = "01000401" + "00000018" + "000b0008" + "00000002" + "00060008" + "00000007"

func TestDecodeASPActive(t *testing.T) {
	m, err := Decode(unhex(t, aspacHex))
	if err != nil {
		t.Fatal(err)
	}
	if m.Class != ClassASPTM || m.Type != TypeASPAC || m.Name() != "ASPAC" {
		t.Fatalf("got %v", m)
	}
	if v, ok, err := m.Uint32(TagTrafficMode); !ok || err != nil || TrafficMode(v) != Loadshare {
		t.Fatalf("traffic mode %d %v %v", v, ok, err)
	}
	if rc, err := m.Uint32s(TagRoutingContext); err != nil || !reflect.DeepEqual(rc, []uint32{7}) {
		t.Fatalf("routing context %v %v", rc, err)
	}
	if got := hex.EncodeToString(m.Encode()); got != aspacHex {
		t.Fatalf("encode\n got %s\nwant %s", got, aspacHex)
	}
}

func TestDataRoundTrip(t *testing.T) {
	pd := ProtocolData{OPC: 0x0102, DPC: 0x0304, SI: 5, NI: 2, MP: 0, SLS: 9, Data: []byte{0x01, 0x00, 0x01}}
	m := (&Message{Class: ClassTransfer, Type: TypeDATA}).AddUint32(TagRoutingContext, 1).Add(TagProtocolData, pd.Encode())
	b := m.Encode()
	// 8 header + 8 routing context + 4 + 15 protocol data + 1 padding.
	if len(b) != 36 || b[len(b)-1] != 0 {
		t.Fatalf("length %d: %x", len(b), b)
	}
	// RFC 4666 §3.2 — the parameter length leaves out the padding.
	if got := b[18:20]; !bytes.Equal(got, []byte{0, 19}) {
		t.Fatalf("protocol data length %x", got)
	}
	for _, in := range [][]byte{b, b[:len(b)-1]} {
		// RFC 4666 §3.1.4 — with and without the last padding sent.
		if len(in) < len(b) {
			in = append([]byte(nil), in...)
			in[7] = byte(len(in))
		}
		got, err := Decode(in)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := got.Get(TagProtocolData)
		back, err := DecodeProtocolData(v)
		if err != nil || !reflect.DeepEqual(back, pd) {
			t.Fatalf("got %+v %v", back, err)
		}
	}
	// The length may also leave out padding that was sent.
	short := append([]byte(nil), b...)
	short[7] = 35
	if _, err := Decode(short); err != nil {
		t.Fatalf("length without the sent padding: %v", err)
	}
}

func TestDecodeErrors(t *testing.T) {
	for _, c := range []struct {
		name string
		hex  string
		code ErrorCode
	}{
		{"short", "010004", ErrProtocolError},
		{"version", "02000401" + "00000008", ErrInvalidVersion},
		{"length past the end", "01000401" + "0000000c", ErrProtocolError},
		{"octets after the message", "01000401" + "00000008" + "00000000", ErrProtocolError},
		{"parameter longer than the message", "01000401" + "00000010" + "000b0010" + "00000002", ErrParameterField},
		{"parameter length under 4", "01000401" + "00000010" + "000b0002" + "00000002", ErrParameterField},
		{"repeated parameter", "01000401" + "00000018" + "000b0008" + "00000002" + "000b0008" + "00000002", ErrUnexpectedParameter},
	} {
		_, err := Decode(unhex(t, c.hex))
		var e *Error
		if !errors.As(err, &e) || e.Code != c.code {
			t.Errorf("%s: got %v, want %s", c.name, err, c.code)
		}
	}
}

func TestKnown(t *testing.T) {
	for _, c := range []struct {
		class Class
		typ   uint8
		ok    bool
		code  ErrorCode
	}{
		{ClassMGMT, TypeERR, true, 0},
		{ClassTransfer, 0, false, ErrUnsupportedType},
		{ClassASPSM, 7, false, ErrUnsupportedType},
		{5, 1, false, ErrUnsupportedClass},
		{ClassRKM, 1, true, 0},
	} {
		ok, code := (&Message{Class: c.class, Type: c.typ}).Known()
		if ok != c.ok || code != c.code {
			t.Errorf("class %d type %d: %v %v", c.class, c.typ, ok, code)
		}
	}
}

func TestAffected(t *testing.T) {
	// RFC 4666 §3.4.1 — mask 3 on an ITU point code: a whole region.
	b := EncodeAffected(Affected{Mask: 3, PC: 0x0408}, Affected{PC: 0x10})
	if hex.EncodeToString(b) != "0300040800000010" {
		t.Fatalf("%x", b)
	}
	m := (&Message{Class: ClassSSNM, Type: TypeDUNA}).Add(TagAffectedPointCode, b)
	l, err := m.AffectedList()
	if err != nil || len(l) != 2 {
		t.Fatal(l, err)
	}
	if !l[0].Covers(0x040f) || l[0].Covers(0x0410) || !l[1].Covers(0x10) || l[1].Covers(0x11) {
		t.Fatal("covers")
	}
	if !(Affected{Mask: 24}).Covers(0x3fff) {
		t.Fatal("a mask of the whole point code covers everything")
	}
	if _, err := (&Message{Class: ClassSSNM, Type: TypeDUNA}).AffectedList(); err == nil {
		t.Fatal("missing affected point code accepted")
	}
}

func TestPointCodes(t *testing.T) {
	for _, c := range []struct {
		f    Format
		in   string
		pc   PointCode
		text string
	}{
		{ITU, "2-100-1", 2<<11 | 100<<3 | 1, "2-100-1"},
		{ITU, "1825", 1825, "0-228-1"},
		{ANSI, "1-2-3", 0x010203, "1-2-3"},
	} {
		pc, err := ParsePointCode(c.f, c.in)
		if err != nil || pc != c.pc || pc.Format(c.f) != c.text {
			t.Errorf("%s %q: %d %q %v", c.f, c.in, pc, pc.Format(c.f), err)
		}
	}
	for _, bad := range []string{"8-0-0", "0-256-0", "16384", "1-2", "a-b-c", ""} {
		if _, err := ParsePointCode(ITU, bad); err == nil {
			t.Errorf("ITU %q accepted", bad)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(unhex(f, aspacHex))
	pd := ProtocolData{OPC: 1, DPC: 2, SI: 5, NI: 2, SLS: 1, Data: []byte{1, 0, 1, 2, 3}}
	f.Add((&Message{Class: ClassTransfer, Type: TypeDATA}).Add(TagProtocolData, pd.Encode()).Encode())
	f.Add((&Message{Class: ClassSSNM, Type: TypeDUNA}).Add(TagAffectedPointCode, EncodeAffected(Affected{Mask: 3, PC: 9})).Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Decode(b)
		if err != nil {
			return
		}
		m.Known()
		_, _ = m.AffectedList()
		_, _ = m.Uint32s(TagRoutingContext)
		if v, ok := m.Get(TagProtocolData); ok {
			_, _ = DecodeProtocolData(v)
		}
		// What we write we read back the same.
		again, err := Decode(m.Encode())
		if err != nil {
			t.Fatalf("re-reading %x: %v", m.Encode(), err)
		}
		if again.Class != m.Class || again.Type != m.Type || len(again.Params) != len(m.Params) {
			t.Fatalf("changed: %v %v", m, again)
		}
		for i := range m.Params {
			if again.Params[i].Tag != m.Params[i].Tag || !bytes.Equal(again.Params[i].Value, m.Params[i].Value) {
				t.Fatalf("parameter %d changed", i)
			}
		}
	})
}
