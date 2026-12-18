package sip

import "testing"

// RFC 2617 §3.5 example: user Mufasa, password "Circle Of Life".
func TestDigestMD5(t *testing.T) {
	got := DigestMD5("Mufasa", "testrealm@host.com", []byte("Circle Of Life"), "GET", "/dir/index.html",
		"dcd98b7102dd2f0e8b11d0f600bfb0c093", "00000001", "0a4f113b", "auth")
	if got != "6629fae49393a05397450978507c4ef1" {
		t.Error(got)
	}
	if !SameDigest(got, "6629FAE49393A05397450978507C4EF1") || SameDigest(got, "6629fae4") || SameDigest(got, "zz") {
		t.Error("SameDigest")
	}
}

// RFC 7616 §3.9.1: the same request with SHA-256 and with MD5.
func TestDigestSHA256(t *testing.T) {
	const nonce, cnonce = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"
	for want, f := range map[string]func(user, realm string, password []byte, method, uri, nonce, nc, cnonce, qop string) string{
		"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1": DigestSHA256,
		"8ca523f5e9506fed4657c9700eebdbec":                                 DigestMD5,
	} {
		got := f("Mufasa", "http-auth@example.org", []byte("Circle of Life"), "GET", "/dir/index.html", nonce, "00000001", cnonce, "auth")
		if got != want || !SameDigest(got, want) {
			t.Errorf("%s, want %s", got, want)
		}
	}
	if SameDigest("", "") {
		t.Error("two empty digests are the same")
	}
}

// RFC 4169 has no test vector: the value is from a separate implementation
// (Python hmac, hashlib, base64) of §2.1.
func TestAKAv2SHA256Password(t *testing.T) {
	seq := func(from byte, n int) (b []byte) {
		for i := range n {
			b = append(b, from+byte(i))
		}
		return
	}
	if got := string(AKAv2SHA256Password(seq(0, 8), seq(0xa0, 16), seq(0xc0, 16))); got != "Pksy2Pq1mnkQxgmnNNEcXSThgBpBmeVNotFp6j3/2Uw=" {
		t.Error(got)
	}
}
