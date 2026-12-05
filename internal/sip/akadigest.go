package sip

import (
	"crypto/md5"
	"crypto/subtle"
	"encoding/hex"
)

// DigestMD5 is the request-digest of RFC 2617 §3.2.2.1 with MD5, A1 of §3.2.2.2
// ("username:realm:password", no -sess) and A2 of §3.2.2.3 ("method:uri", qop
// "auth" or none). With qop empty, nc and cnonce are not used.
// RFC 3310 §3.1 — Digest AKA ("AKAv1-MD5") is this with the AKA RES as the
// password, as octets; §3.4 — an empty password when "auts" is sent.
func DigestMD5(user, realm string, password []byte, method, uri, nonce, nc, cnonce, qop string) string {
	h := func(b []byte) string { s := md5.Sum(b); return hex.EncodeToString(s[:]) }
	a1 := append([]byte(user+":"+realm+":"), password...)
	ha2 := h([]byte(method + ":" + uri))
	data := nonce + ":" + ha2
	if qop != "" {
		data = nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2
	}
	return h([]byte(h(a1) + ":" + data))
}

// SameDigest compares two request-digests in constant time; case is ignored
// (32LHEX, RFC 2617 §3.2.2).
func SameDigest(a, b string) bool {
	x, err1 := hex.DecodeString(a)
	y, err2 := hex.DecodeString(b)
	return err1 == nil && err2 == nil && len(x) == md5.Size && subtle.ConstantTimeCompare(x, y) == 1
}
