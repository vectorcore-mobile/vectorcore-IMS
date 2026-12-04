package sdp

import (
	"strings"
	"testing"
)

const answerEVS = "v=0\r\no=- 7 1002 IN IP4 198.18.25.105\r\ns=Asterisk\r\nc=IN IP4 198.18.25.105\r\nt=0 0\r\n" +
	"m=audio 14012 RTP/AVP 106 104\r\na=rtpmap:106 EVS/16000\r\na=fmtp:106 hf-only=1;max-red=0;ch-aw-recv=-1\r\n" +
	"a=rtpmap:104 AMR-WB/16000\r\na=candidate:1 1 UDP 1 198.18.25.105 14012 typ host\r\na=rtcp:14013\r\na=sendrecv\r\n"

// What rtpengine 13.2.1.1 made of it: EVS is gone.
const relayedEVS = "v=0\r\no=- 7 1002 IN IP4 198.18.9.9\r\ns=Asterisk\r\nt=0 0\r\nm=audio 14980 RTP/AVP 104\r\n" +
	"c=IN IP4 198.18.9.9\r\na=rtpmap:104 AMR-WB/16000\r\na=sendrecv\r\na=rtcp:14981\r\n"

func TestMerge(t *testing.T) {
	rep := strings.NewReplacer
	video := "m=video 5000 RTP/AVP 99\r\n"
	for name, c := range map[string][3]string{
		"EVS kept": {answerEVS, relayedEVS, "v=0\r\no=- 7 1002 IN IP4 198.18.9.9\r\ns=Asterisk\r\nc=IN IP4 198.18.9.9\r\nt=0 0\r\n" +
			"m=audio 14980 RTP/AVP 106 104\r\na=rtpmap:106 EVS/16000\r\na=fmtp:106 hf-only=1;max-red=0;ch-aw-recv=-1\r\n" +
			"a=rtpmap:104 AMR-WB/16000\r\na=sendrecv\r\na=rtcp:14981\r\n"},
		"own c=": {"v=0\r\nt=0 0\r\nm=audio 1 RTP/AVP 0\r\ni=x\r\nc=IN IP4 198.18.1.1\r\nb=AS:1\r\n", "v=0\r\nt=0 0\r\nm=audio 2 RTP/AVP 0\r\nc=IN IP4 198.18.9.9\r\na=rtcp-mux\r\n",
			"v=0\r\nt=0 0\r\nm=audio 2 RTP/AVP 0\r\ni=x\r\nc=IN IP4 198.18.9.9\r\nb=AS:1\r\na=rtcp-mux\r\n"},
		"two addresses": {"v=0\r\nc=IN IP4 198.18.1.1\r\nm=audio 1 RTP/AVP 0\r\na=x\r\n" + video + "i=y\r\na=z\r\n",
			"v=0\r\nm=audio 2 RTP/AVP 0\r\nc=IN IP4 198.18.9.9\r\nm=video 4 RTP/AVP 99\r\nc=IN IP6 2001:db8::1\r\n",
			"v=0\r\nc=IN IP4 198.18.9.9\r\nm=audio 2 RTP/AVP 0\r\na=x\r\nm=video 4 RTP/AVP 99\r\ni=y\r\nc=IN IP6 2001:db8::1\r\na=z\r\n"},
		"no lines after m=": {"v=0\r\nc=IN IP4 198.18.1.1\r\n" + video + video,
			"v=0\r\nm=video 2 RTP/AVP 99\r\nc=IN IP4 198.18.9.9\r\nm=video 4 RTP/AVP 99\r\nc=IN IP4 198.18.9.8\r\n",
			"v=0\r\nc=IN IP4 198.18.9.9\r\nm=video 2 RTP/AVP 99\r\nm=video 4 RTP/AVP 99\r\nc=IN IP4 198.18.9.8\r\n"},
		"mux refused": {"v=0\r\nc=IN IP4 198.18.1.1\r\nm=audio 1 RTP/AVP 0\r\na=rtcp-mux\r\n", "v=0\r\nm=audio 2 RTP/AVP 0\r\nc=IN IP4 198.18.9.9\r\na=rtcp:3\r\n",
			"v=0\r\nc=IN IP4 198.18.9.9\r\nm=audio 2 RTP/AVP 0\r\na=rtcp:3\r\n"},
		"encrypted":   {rep("RTP/AVP", "RTP/SAVP").Replace(answerEVS), rep("RTP/AVP", "RTP/SAVP").Replace(relayedEVS), rep("RTP/AVP", "RTP/SAVP").Replace(relayedEVS)},
		"other count": {answerEVS + video, relayedEVS, ""},
		"other type":  {answerEVS, rep("m=audio", "m=video").Replace(relayedEVS), ""},
		"other proto": {answerEVS, rep("RTP/AVP", "RTP/AVPF").Replace(relayedEVS), ""},
		"no address":  {answerEVS, rep("c=IN IP4 198.18.9.9\r\n", "").Replace(relayedEVS), ""},
		"unreadable":  {answerEVS, "x", ""},
	} {
		got, err := Merge([]byte(c[0]), []byte(c[1]))
		if string(got) != c[2] || (err != nil) != (c[2] == "") {
			t.Errorf("%s: %v\n%s", name, err, got)
		}
	}
}

// Whatever comes in, the result never shows another transport than the server's.
func FuzzMerge(f *testing.F) {
	f.Add([]byte(answerEVS), []byte(relayedEVS))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		out, err := Merge(a, b)
		if err != nil {
			return
		}
		got, err := Parse(out)
		if err != nil {
			t.Fatalf("result not readable: %v\n%q", err, out)
		}
		want, _ := Parse(b)
		for i := range want {
			w, g := want[i], got[i]
			if g.Port != w.Port || w.Port != 0 && w.Addr.IsValid() && g.Addr != w.Addr {
				t.Fatalf("media %d: %v %d, want %v %d\n%q", i, g.Addr, g.Port, w.Addr, w.Port, out)
			}
		}
	})
}
