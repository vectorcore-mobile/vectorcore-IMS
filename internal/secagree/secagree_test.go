package secagree

import (
	"bytes"
	"encoding/hex"
	"testing"

	"vectorcore-ims/internal/sip"
)

// pcap: testdata/pcaps/volte-nokia-udp-register-tcp-call.pcap frame 1
const nokia = "ipsec-3gpp;alg=hmac-md5-96;ealg=null;spi-c=1234;spi-s=1235;port-c=7002;port-s=7003," +
	"ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=1234;spi-s=1235;port-c=7002;port-s=7003," +
	"ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=1234;spi-s=1235;port-c=7002;port-s=7003"

func list(t testing.TB, v string) []string {
	m := &sip.Message{Headers: []sip.Header{{Name: "Security-Client", Value: v}}}
	l, err := m.List("Security-Client")
	if err != nil {
		t.Skip()
	}
	return l
}

func TestSelect(t *testing.T) {
	ms, err := Parse(list(t, nokia))
	if err != nil || len(ms) != 3 {
		t.Fatal(ms, err)
	}
	aes, null, md5 := Suite{"hmac-sha-1-96", "aes-cbc"}, Suite{"hmac-sha-1-96", "null"}, Suite{"hmac-md5-96", "null"}
	for _, c := range []struct {
		ours []Suite
		want Suite
	}{{[]Suite{aes, null}, aes}, {[]Suite{null, aes}, null}, {[]Suite{md5, aes}, aes}} {
		m, err := Select(c.ours, ms)
		if err != nil || m.Suite != c.want || m.SPIC != 1234 || m.SPIS != 1235 || m.PortC != 7002 || m.PortS != 7003 {
			t.Errorf("%v: %v %v", c.ours, m, err)
		}
	}
	if _, err := Select([]Suite{md5}, ms); err != ErrNone {
		t.Error("MD5 accepted")
	}
}

func TestParse(t *testing.T) {
	const ok = "ipsec-3gpp;alg=hmac-sha-1-96;spi-c=4096;spi-s=4097;port-c=7002;port-s=7003"
	m, err := Parse([]string{ok})
	if err != nil || len(m) != 1 || m[0].EAlg != "null" {
		t.Fatal(m, err)
	}
	if again, err := Parse([]string{m[0].String()}); err != nil || again[0] != m[0] {
		t.Error("written form is not read back", again, err)
	}
	for _, s := range []string{"tls;q=0.1", ok + ";mod=tun", ok + ";prot=ah"} {
		if m, err := Parse([]string{s}); err != nil || len(m) != 0 {
			t.Error(s, m, err)
		}
	}
	for _, s := range []string{"ipsec-3gpp", ok + ";alg=null", ok + ";x", "ipsec-3gpp;alg=a;spi-c=4294967296;spi-s=1;port-c=1;port-s=2",
		"ipsec-3gpp;alg=a;spi-c=1;spi-s=1;port-c=65536;port-s=2", "ipsec-3gpp;alg=a;spi-c=1;spi-s=1;port-c=0;port-s=2"} {
		if _, err := Parse([]string{s}); err == nil {
			t.Error("accepted:", s)
		}
	}
	ours := []Suite{{"hmac-sha-1-96", "null"}}
	for _, b := range []Mechanism{{ours[0], 300, 301, 5060, 7003}, {ours[0], 300, 301, 7002, 5061}, {ours[0], 255, 301, 7002, 7003},
		{ours[0], 300, 300, 7002, 7003}, {ours[0], 300, 301, 7002, 7002}} {
		if _, err := Select(ours, []Mechanism{b}); err == nil {
			t.Error("accepted:", b)
		}
	}
}

// TS 33.203 Annex I.
func TestKeys(t *testing.T) {
	ck, ik := bytes.Repeat([]byte{0xc}, 16), bytes.Repeat([]byte{0x1}, 16)
	i, e, err := Keys(Suite{"hmac-sha-1-96", "aes-cbc"}, ck, ik)
	if err != nil || !bytes.Equal(i, append(bytes.Clone(ik), 0, 0, 0, 0)) || !bytes.Equal(e, ck) {
		t.Error(i, e, err)
	}
	if _, e, err := Keys(Suite{"hmac-sha-1-96", "null"}, ck, ik); e != nil || err != nil {
		t.Error(e, err)
	}
	// Expected salts: HMAC-SHA-256 worked out with Python's hmac module.
	gi, gcm, _ := Keys(Suite{"null", "aes-gcm"}, ck, ik)
	gmac, ge, _ := Keys(Suite{"aes-gmac", "null"}, ck, ik)
	if gi != nil || ge != nil || hex.EncodeToString(gcm) != hex.EncodeToString(ck)+"06461586" || hex.EncodeToString(gmac) != hex.EncodeToString(ik)+"2f7a8ebb" {
		t.Errorf("%x %x", gcm, gmac)
	}
	if !Same([]string{"a;x=1;y=2"}, []string{"A; y=2 ;X=1"}) || Same([]string{"a;x=1"}, []string{"a;x=2"}) || Same([]string{"a", "b"}, []string{"b", "a"}) || Same(nil, []string{"a"}) {
		t.Error("Same")
	}
	if _, _, err := Keys(Suite{"hmac-sha-1-96", "null"}, ck, ik[:15]); err == nil {
		t.Error("short key accepted")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(nokia)
	f.Add("ipsec-3gpp;q=0.1;prot=esp;mod=trans;spi-c=4100;spi-s=4101;port-c=5102;port-s=6102;alg=hmac-sha-1-96;ealg=aes-cbc")
	f.Fuzz(func(t *testing.T, s string) {
		ms, err := Parse(list(t, s))
		if err != nil {
			return
		}
		for _, m := range ms {
			if !m.Supported() {
				continue
			}
			if again, err := Parse([]string{m.String()}); err != nil || again[0] != m {
				t.Fatalf("%v: %v %v", m, again, err)
			}
		}
	})
}
