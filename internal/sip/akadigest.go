package sip

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"hash"
)

// DigestMD5 is the request-digest of RFC 2617 §3.2.2.1 with MD5, A1 of §3.2.2.2
// ("username:realm:password", no -sess) and A2 of §3.2.2.3 ("method:uri", qop
// "auth" or none). With qop empty, nc and cnonce are not used.
// RFC 3310 §3.1 — Digest AKA ("AKAv1-MD5") is this with the AKA RES as the
// password, as octets; §3.4 — an empty password when "auts" is sent.
func DigestMD5(user, realm string, password []byte, method, uri, nonce, nc, cnonce, qop string) string {
	return digest(md5.New, user, realm, password, method, uri, nonce, nc, cnonce, qop)
}

// DigestSHA256 is DigestMD5 with SHA-256 (RFC 7616 §3.4.1, §3.4.2, §3.4.3).
// "AKAv2-SHA-256" is this with the password of AKAv2SHA256Password.
func DigestSHA256(user, realm string, password []byte, method, uri, nonce, nc, cnonce, qop string) string {
	return digest(sha256.New, user, realm, password, method, uri, nonce, nc, cnonce, qop)
}

func digest(alg func() hash.Hash, user, realm string, password []byte, method, uri, nonce, nc, cnonce, qop string) string {
	h := func(b []byte) string { s := alg(); s.Write(b); return hex.EncodeToString(s.Sum(nil)) }
	a1 := append([]byte(user+":"+realm+":"), password...)
	ha2 := h([]byte(method + ":" + uri))
	data := nonce + ":" + ha2
	if qop != "" {
		data = nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2
	}
	return h([]byte(h(a1) + ":" + data))
}

// AKAv2SHA256Password is RFC 4169 §2.1: base64 of PRF(RES||IK||CK,
// "http-digest-akav2-password"), the PRF being HMAC (its first argument the
// key) with the hash of the algorithm, here SHA-256.
func AKAv2SHA256Password(res, ik, ck []byte) []byte {
	var key []byte
	for _, p := range [][]byte{res, ik, ck} {
		key = append(key, p...)
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("http-digest-akav2-password"))
	return []byte(base64.StdEncoding.EncodeToString(m.Sum(nil)))
}

// SameDigest compares two request-digests in constant time; case is ignored
// (32LHEX, RFC 2617 §3.2.2; 64 digits with SHA-256, RFC 7616 §3).
func SameDigest(a, b string) bool {
	x, err1 := hex.DecodeString(a)
	y, err2 := hex.DecodeString(b)
	return err1 == nil && err2 == nil && len(x) > 0 && subtle.ConstantTimeCompare(x, y) == 1
}
