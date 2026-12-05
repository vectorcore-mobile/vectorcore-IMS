package pcscf

import (
	"strconv"
	"strings"
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/sdp"
)

const cryptoLine = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR\r\n"

// savp makes a description use SRTP with SDES (RFC 4568).
func savp(s string) string { return strings.Replace(s, "RTP/AVP", "RTP/SAVP", -1) + cryptoLine }

// Operator decision 2026-12-05 (relay.go): an encrypted call does not use
// rtpengine, so its descriptions pass unchanged both ways; Rx still gets the
// flows, now between the phone and the far side.
func TestEncryptedNotRelayed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, e := relayRig(t, rxReject, true)
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		first := msgs[19].Clone()
		first.Body = []byte(savp(string(first.Body)))
		first.Set("Content-Length", strconv.Itoa(len(first.Body)))
		sent := string(first.Body)
		inv := r.to(r.in(phone, "tcp", first), sAddr)
		if string(inv.Body) != sent {
			t.Errorf("offer changed:\n%s", inv.Body)
		}
		ok := okFor(inv)
		ok.Body = []byte(savp(farSDP))
		out := r.to(r.in(sAddr, "tcp", ok), phone)
		if string(out.Body) != savp(farSDP) {
			t.Errorf("answer changed:\n%s", out.Body)
		}
		e.expect(t, "")
		f.expect(t, 1, 0)
		if got := strings.Join(flows(f.got[0]), "|"); !strings.Contains(got, "198.18.25.105") || strings.Contains(got, "198.18.9.9") {
			t.Errorf("flows: %s", got)
		}
	})
}

// A call that uses rtpengine and then gets an encrypted offer: the change is
// refused with 488 and the session stays as it was (relay.go OPEN).
func TestEncryptedMidCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, e := relayRig(t, rxReject, true)
		inv := outgoing(r)
		out := r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		e.expect(t, "offer answer")
		rr, _ := uris(out, "Record-Route")
		re := withSDP(request("INVITE", sAddr.String(), "From", out.Get("To"), "To", out.Get("From"), "Call-ID", out.Get("Call-ID"),
			"Contact", "<sip:198.18.25.105:5060>", "Route", "<"+rr[len(rr)-1]+">"), savp(farSDP))
		sent := r.in(sAddr, "udp", re)
		if got := r.to(sent, sAddr); got.StatusCode != 488 || sentTo(sent, phone) {
			t.Errorf("far side got %d", got.StatusCode)
		}
		e.expect(t, "offer answer")
	})
}

func TestEncryptedCheck(t *testing.T) {
	for s, want := range map[string]bool{
		"m=audio 4000 RTP/AVP 0\r\n":                              false,
		"m=audio 4000 RTP/SAVP 0\r\n":                             true,
		"m=audio 4000 UDP/TLS/RTP/SAVPF 0\r\n":                    true,
		"m=audio 4000 RTP/AVP 0\r\nm=video 0 RTP/SAVP 96\r\n":     false, // refused line (RFC 3264 §6)
		"m=audio 4000 RTP/AVP 0\r\nm=video 5000 RTP/SAVPF 96\r\n": true,
	} {
		list, err := sdp.Parse([]byte("v=0\r\nc=IN IP4 192.0.2.1\r\n" + s))
		if err != nil {
			t.Fatal(err)
		}
		if encrypted(list) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}
