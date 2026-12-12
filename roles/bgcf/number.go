package bgcf

import (
	"strconv"
	"strings"

	"vectorcore-ims/internal/sip"
)

// number is a telephone number from a Request-URI.
type number struct {
	digits string // "+" and digits when global; the dialled digits when local
	global bool
	rn     string // the ported-to routing number ("+" and digits), or ""
}

// maxE164 is the longest international number: 15 digits (ITU-T E.164, the
// plan TS 23.003 §3.3 numbers come from; not checked in E.164 itself here).
const maxE164 = 15

// numberOf reads the number of a tel URI, or of a SIP URI with user=phone
// (TS 24.229 §5.6.2: "the BGCF NP procedures also apply when the
// Request-URI is in the form of a SIP URI user=phone, where the "npdi" and
// "rn" tel-URI parameters are contained in the userinfo part").
func numberOf(u sip.URI) (number, bool) {
	var v string
	switch {
	case u.Scheme == "tel":
		v = u.Opaque
	case u.IsSIP():
		user, _ := u.Params.Get("user")
		if !strings.EqualFold(user, "phone") || !u.HasUser {
			return number{}, false
		}
		v = u.User
	default:
		return number{}, false
	}
	parts := strings.Split(v, ";")
	n := number{digits: visual(parts[0])}
	if strings.HasPrefix(n.digits, "+") {
		// RFC 3966 §5.1.4 — global-number-digits = "+" *phonedigit DIGIT.
		n.global = true
		if !allDigits(n.digits[1:], maxE164) {
			return number{}, false
		}
	} else if !localDigits(n.digits) {
		// RFC 3966 §5.1.5 — local-number-digits: HEXDIG, "*" and "#".
		return number{}, false
	}
	for _, p := range parts[1:] {
		name, val, _ := strings.Cut(p, "=")
		if !strings.EqualFold(name, "rn") {
			continue
		}
		// RFC 4694 §4 — rn = global-rn / local-rn. A local routing number
		// needs its rn-context to mean anything, and a global one may hold
		// hex digits after the country code.
		// OPEN: a local "rn" (with "rn-context"), or one with hex digits, is
		// not used for routing: the number is.
		if rn := visual(val); strings.HasPrefix(rn, "+") && allDigits(rn[1:], maxE164) {
			n.rn = rn
		}
	}
	return n, true
}

// visual removes the visual separators of RFC 3966 §5.1.1.
func visual(v string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune("-.()", r) {
			return -1
		}
		return r
	}, v)
}

func allDigits(v string, max int) bool {
	if v == "" || len(v) > max {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func localDigits(v string) bool {
	if v == "" {
		return false
	}
	for _, c := range v {
		if !strings.ContainsRune("0123456789abcdefABCDEF*#", c) {
			return false
		}
	}
	return true
}

func itoa(n int) string { return strconv.Itoa(n) }
