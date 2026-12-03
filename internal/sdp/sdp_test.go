package sdp

import (
	"net/netip"
	"testing"
)

const example = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\na=sendonly\r\n" +
	"m=audio 4000 RTP/AVP 104\r\nb=AS:41\r\nb=RR:2000\r\na=rtpmap:104 AMR-WB/16000\r\n" +
	"m=video 5000/2 RTP/AVP 99\r\nc=IN IP6 2001:db8::1\r\na=inactive\r\na=rtcp:6001 IN IP6 2001:db8::2\r\na=rtcp-mux\r\n" +
	"m=image 0 udptl t38\r\n"

func TestParse(t *testing.T) {
	m, err := Parse([]byte(example))
	if err != nil || len(m) != 3 {
		t.Fatal(err, len(m))
	}
	a, v := m[0], m[1]
	if a.Type != "audio" || a.Port != 4000 || a.RTCPPort != 4001 || a.Addr != netip.MustParseAddr("192.0.2.1") ||
		a.Direction != "sendonly" || a.Bandwidth["AS"] != 41 || a.Bandwidth["RR"] != 2000 || a.RTCPMux || len(a.Lines) != 3 {
		t.Errorf("audio: %+v", a)
	}
	if v.Port != 5000 || v.RTCPPort != 6001 || v.Addr != netip.MustParseAddr("2001:db8::1") ||
		v.RTCPAddr != netip.MustParseAddr("2001:db8::2") || v.Direction != "inactive" || !v.RTCPMux {
		t.Errorf("video: %+v", v)
	}
	if m[2].Port != 0 || m[2].RTCPPort != 0 {
		t.Errorf("image: %+v", m[2])
	}
	for _, bad := range []string{"", "x", "v=0\r\nm=audio\r\n", "v=0\r\nm=audio 70000 RTP/AVP 0\r\n", "v=0\r\nzz\r\n"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if m, _ := Parse([]byte("v=0\r\nc=PSTN - -\r\nm=audio 9 PSTN -\r\n")); len(m) != 1 || !m[0].PSTN {
		t.Error("PSTN not seen")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(example))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b)
		if err != nil && m != nil {
			t.Error("result with an error")
		}
	})
}
