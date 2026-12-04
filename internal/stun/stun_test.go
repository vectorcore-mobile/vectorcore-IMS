package stun

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 5769 §2.2 — the sample IPv4 response, to the address 192.0.2.1:32853.
// The sample also has SOFTWARE, MESSAGE-INTEGRITY and FINGERPRINT, which a
// keep-alive answer does not need (RFC 5626 §8); the address part must match.
func TestRFC5769Address(t *testing.T) {
	req := unhex(t, "0001 0000 2112a442 b7e7a701bc34d686fa87dfae")
	got, err := Answer(req, netip.MustParseAddrPort("192.0.2.1:32853"))
	if err != nil {
		t.Fatal(err)
	}
	want := unhex(t, "0101 000c 2112a442 b7e7a701bc34d686fa87dfae 0020 0008 0001a147e112a643")
	if !bytes.Equal(got, want) {
		t.Errorf("got  %x\nwant %x", got, want)
	}
}

// RFC 5769 §2.3 — the sample IPv6 response, to [2001:db8:1234:5678:11:2233:4455:6677]:32853.
func TestRFC5769AddressIPv6(t *testing.T) {
	req := unhex(t, "0001 0000 2112a442 b7e7a701bc34d686fa87dfae")
	got, err := Answer(req, netip.MustParseAddrPort("[2001:db8:1234:5678:11:2233:4455:6677]:32853"))
	if err != nil {
		t.Fatal(err)
	}
	want := unhex(t, "0101 0018 2112a442 b7e7a701bc34d686fa87dfae 0020 0014 0002a147 0113a9fa a5d3f179 bc25f4b5 bed2b9d9")
	if !bytes.Equal(got, want) {
		t.Errorf("got  %x\nwant %x", got, want)
	}
}

func TestAnswerChecks(t *testing.T) {
	from := netip.MustParseAddrPort("198.18.3.1:5060")
	id := "b7e7a701bc34d686fa87dfae"
	for name, c := range map[string]struct {
		req  string
		want string // hex prefix of the answer, or "" for ErrNotSTUN
	}{
		"with FINGERPRINT":   {"0001 0008 2112a442" + id + "8028 0004 01020304", "0101"},
		"unknown, required":  {"0001 0008 2112a442" + id + "0006 0004 61626364", "0111"},
		"response":           {"0101 0000 2112a442" + id, ""},
		"old cookie":         {"0001 0000 00000000" + id, ""},
		"wrong length":       {"0001 0004 2112a442" + id, ""},
		"attribute too long": {"0001 0004 2112a442" + id + "8028 0008", ""},
		"short":              {"0001 0000 2112a442", ""},
	} {
		got, err := Answer(unhex(t, c.req), from)
		if c.want == "" {
			if err == nil {
				t.Errorf("%s: answered %x", name, got)
			}
			continue
		}
		if err != nil || !strings.HasPrefix(hex.EncodeToString(got), c.want) {
			t.Errorf("%s: %x %v", name, got, err)
		}
	}
	if !Looks([]byte{0, 1}) || Looks([]byte("REGISTER")) || Looks(nil) {
		t.Error("Looks")
	}
}

func FuzzAnswer(f *testing.F) {
	f.Add(unhex(f, "0001 0008 2112a442 b7e7a701bc34d686fa87dfae 0006 0004 61626364"))
	f.Add(unhex(f, "0001 0000 2112a442 b7e7a701bc34d686fa87dfae"))
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := Answer(b, netip.MustParseAddrPort("198.18.3.1:5060"))
		if err != nil {
			return
		}
		// An answer is itself a well-formed STUN message for the same transaction.
		if len(out) < headerLen || !bytes.Equal(out[4:20], b[4:20]) || int(out[2])<<8|int(out[3]) != len(out)-headerLen {
			t.Fatalf("bad answer %x", out)
		}
	})
}
