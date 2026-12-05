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
