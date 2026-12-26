package pcscf

import (
	"strconv"
	"strings"
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/roles/imsalg"
)

// A location object as an emergency INVITE carries it next to the SDP
// (TS 24.229 §5.1.6.8; RFC 5621 §4.1). Shortened PIDF-LO, made-up place.
const locPart = "Content-Type: application/pidf+xml\r\nContent-ID: <loc1@198.18.3.50>\r\n\r\n" +
	"<?xml version=\"1.0\"?>\r\n<presence xmlns=\"urn:ietf:params:xml:ns:pidf\" entity=\"pres:loc1@example.net\"/>\r\n"

func withLocation(m *sip.Message) {
	m.Body = []byte("--b1\r\nContent-Type: application/sdp\r\n\r\n" + string(m.Body) + "\r\n--b1\r\n" + locPart + "\r\n--b1--\r\n")
	m.Set("Content-Type", "multipart/mixed;boundary=b1")
}

// Operator decision 2026-12-05 (relay.go): the SDP part of a multipart body
// goes through rtpengine and to Rx like a plain description; the location
// part and the multipart framing stay byte for byte.
func TestMultipartRelayed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, e := relayRig(t, rxReject, true)
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		first := msgs[19].Clone()
		withLocation(first)
		inv := r.to(r.in(phone, "tcp", first), sAddr)
		if inv.Get("Content-Type") != "multipart/mixed;boundary=b1" {
			t.Errorf("Content-Type %q", inv.Get("Content-Type"))
		}
		s := string(inv.Body)
		if !strings.HasPrefix(s, "--b1\r\nContent-Type: application/sdp\r\n\r\nv=0") || !strings.HasSuffix(s, "\r\n--b1\r\n"+locPart+"\r\n--b1--\r\n") {
			t.Errorf("framing or location changed:\n%s", s)
		}
		sdpOut, _, _ := imsalg.SessionPart(inv)
		if d := string(sdpOut); !strings.Contains(d, "c=IN IP4 198.18.9.9") || !strings.Contains(d, "m=audio 30002 ") || !strings.Contains(d, "a=rtpmap:104 AMR-WB") {
			t.Errorf("SDP part does not use rtpengine:\n%s", d)
		}
		if inv.Get("Content-Length") != strconv.Itoa(len(inv.Body)) {
			t.Error("wrong Content-Length")
		}
		ok := okFor(inv)
		withLocation(ok) // a multipart answer is read the same way
		out := r.to(r.in(sAddr, "tcp", ok), phone)
		if a, _, _ := imsalg.SessionPart(out); !strings.Contains(string(a), "c=IN IP4 198.18.9.9") {
			t.Errorf("answer does not use rtpengine:\n%s", out.Body)
		}
		e.expect(t, "offer answer")
		for _, d := range e.sdp {
			if strings.Contains(d, "--b1") || strings.Contains(d, "pidf") {
				t.Errorf("rtpengine got more than the description:\n%s", d)
			}
		}
		f.expect(t, 1, 0)
		if got := strings.Join(flows(f.got[0]), "|"); !strings.Contains(got, "198.18.9.9") {
			t.Errorf("flows: %s", got)
		}
	})
}

// An unreadable description is refused whether it is the body or a part of it.
func TestMultipartUnreadable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, _ := relayRig(t, rxReject, true)
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		first := msgs[19].Clone()
		first.Body = []byte("not a description")
		withLocation(first)
		if got := r.to(r.in(phone, "tcp", first), phone); got == nil || got.StatusCode != 400 {
			t.Errorf("phone got %v, want 400", got)
		}
	})
}

func TestSessionPartLeftAlone(t *testing.T) {
	sdpBody := "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 4000 RTP/AVP 0\r\n"
	part := func(head string) string { return "--b\r\n" + head + "\r\n" + sdpBody + "\r\n" }
	for name, c := range map[string]struct {
		ct, body string
		found    bool
		skip     string
	}{
		"plain sdp":           {"application/sdp", sdpBody, true, ""},
		"mixed":               {"multipart/mixed;boundary=b", part("Content-Type: application/sdp\r\n") + "--b--", true, ""},
		"unknown subtype":     {"multipart/x-foo;boundary=b", part("Content-Type: application/sdp\r\n") + "--b--", true, ""},
		"session disposition": {"multipart/mixed;boundary=b", part("Content-Type: application/sdp\r\nContent-Disposition: session\r\n") + "--b--", true, ""},
		"no sdp part":         {"multipart/mixed;boundary=b", part("Content-Type: text/plain\r\n") + "--b--", false, ""},
		"alternative":         {"multipart/alternative;boundary=b", part("Content-Type: application/sdp\r\n") + "--b--", false, "multipart/alternative"},
		"related":             {"multipart/related;boundary=b", part("Content-Type: application/sdp\r\n") + "--b--", false, "multipart/related"},
		"early-session":       {"multipart/mixed;boundary=b", part("Content-Type: application/sdp\r\nContent-Disposition: early-session\r\n") + "--b--", false, "session description with disposition early-session"},
		"two sdp":             {"multipart/mixed;boundary=b", part("Content-Type: application/sdp\r\n") + part("Content-Type: application/sdp\r\n") + "--b--", false, "more than one session description"},
		"nested":              {"multipart/mixed;boundary=b", part("Content-Type: multipart/mixed;boundary=c\r\n") + "--b--", false, "nested multipart body"},
		"base64":              {"multipart/mixed;boundary=b", part("Content-Type: application/sdp\r\nContent-Transfer-Encoding: base64\r\n") + "--b--", false, "session description with transfer encoding base64"},
		"8bit":                {"multipart/mixed;boundary=b", part("Content-Type: application/sdp\r\nContent-Transfer-Encoding: 8bit\r\n") + "--b--", true, ""},
		"broken":              {"multipart/mixed;boundary=b", "--b\r\n\r\nno end", false, "multipart: body does not follow RFC 2046 §5.1.1"},
	} {
		m := &sip.Message{Body: []byte(c.body)}
		m.Set("Content-Type", c.ct)
		desc, put, skip := imsalg.SessionPart(m)
		if (desc != nil) != c.found || skip != c.skip {
			t.Errorf("%s: found %v skip %q", name, desc != nil, skip)
			continue
		}
		if desc != nil {
			if string(desc) != sdpBody {
				t.Errorf("%s: %q", name, desc)
			}
			put([]byte("NEW"))
			if strings.Replace(string(m.Body), "NEW", sdpBody, 1) != c.body {
				t.Errorf("%s: put changed more than the description:\n%s", name, m.Body)
			}
		}
	}
}

// TS 24.390 §4.5.2 — a USSD session: the only media line has port 0 in the offer and
// in the answer, so rtpengine is not asked.
func TestNoMediaSkipsRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, e := relayRig(t, rxReject, true)
		e.fail = "offer" // rtpengine refuses a description without media
		ussd := func(m *sip.Message) {
			s := mediaRE.ReplaceAllString(string(m.Body), "m=audio 0")
			m.Body = []byte("--b1\r\nContent-Type: application/sdp\r\n\r\n" + s +
				"\r\n--b1\r\nContent-Type: application/vnd.3gpp.ussd+xml\r\n\r\n<ussd-data/>\r\n--b1--\r\n")
			m.Set("Content-Type", "multipart/mixed;boundary=b1")
		}
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		first := msgs[19].Clone()
		ussd(first)
		inv := r.to(r.in(phone, "tcp", first), sAddr)
		if inv == nil || inv.Method != "INVITE" || string(inv.Body) != string(first.Body) {
			t.Fatalf("the INVITE did not go on unchanged: %v", inv)
		}
		ok := okFor(inv)
		ussd(ok)
		out := r.to(r.in(sAddr, "tcp", ok), phone)
		if out == nil || out.StatusCode != 200 || string(out.Body) != string(ok.Body) {
			t.Fatalf("the 200 did not go on unchanged: %v", out)
		}
		f.expect(t, 1, 0) // Rx is told as before: the media is removed
		e.expect(t, "")
	})
}
