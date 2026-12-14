package sip

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"strings"
)

// DigestAnswer is the Authorization (or Proxy-Authorization) value answering
// a WWW-Authenticate or Proxy-Authenticate challenge for a request with
// method and Request-URI uri (RFC 3261 §22.2): digest of RFC 2617 with MD5
// or SHA-256 (RFC 8760), qop "auth" or none. ok is false when the challenge
// cannot be answered (another scheme, -sess, auth-int, no nonce).
func DigestAnswer(challenge, method, uri, user, password string) (value string, ok bool) {
	scheme, parts := DigestParams(challenge)
	if !strings.EqualFold(scheme, "Digest") || parts == nil {
		return "", false
	}
	realm, nonce := DigestGet(challenge, "realm"), DigestGet(challenge, "nonce")
	opaque, algo := DigestGet(challenge, "opaque"), DigestGet(challenge, "algorithm")
	var h func() hash.Hash
	switch strings.ToUpper(algo) {
	case "", "MD5":
		h = md5.New
	case "SHA-256":
		h = sha256.New
	default:
		return "", false // -sess and others: OPEN, not answered
	}
	qop := ""
	if q := DigestGet(challenge, "qop"); q != "" {
		found := false
		for _, t := range strings.Split(q, ",") {
			found = found || strings.EqualFold(strings.TrimSpace(t), "auth")
		}
		if !found {
			return "", false // auth-int only: not answered
		}
		qop = "auth"
	}
	if nonce == "" {
		return "", false
	}
	H := func(s string) string { x := h(); x.Write([]byte(s)); return hex.EncodeToString(x.Sum(nil)) }
	ha1 := H(user + ":" + realm + ":" + password)
	ha2 := H(method + ":" + uri)
	nc, cnonce := "00000001", NewTag()
	resp := H(ha1 + ":" + nonce + ":" + ha2)
	if qop != "" {
		resp = H(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
	}
	v := `Digest username="` + user + `", realm="` + realm + `", nonce="` + nonce + `", uri="` + uri +
		`", response="` + resp + `"`
	if algo != "" {
		v += ", algorithm=" + algo
	}
	if opaque != "" {
		v += `, opaque="` + opaque + `"`
	}
	if qop != "" {
		v += ", qop=" + qop + ", nc=" + nc + `, cnonce="` + cnonce + `"`
	}
	return v, true
}
