package sip

import (
	"strconv"
	"strings"
)

// MinSessionExpires is the lowest session interval there is, and the Min-SE
// of a request without one (RFC 4028 §4, §5).
const MinSessionExpires = 90

// SessionExpires is a Session-Expires value (RFC 4028 §4):
//
//	Session-Expires = ("Session-Expires" / "x") HCOLON delta-seconds *(SEMI se-params)
//	se-params       = refresher-param / generic-param
//	refresher-param = "refresher" EQUAL ("uas" / "uac")
type SessionExpires struct {
	Seconds   uint32
	Refresher string // "uac", "uas", or "" when absent; lower case
	params    string // what follows delta-seconds, as received
}

// ParseSessionExpires reads a Session-Expires value.
func ParseSessionExpires(v string) (SessionExpires, error) {
	parts, ok := split(v, ';')
	if !ok {
		return SessionExpires{}, ErrHeader
	}
	n, err := deltaSeconds(parts[0])
	if err != nil {
		return SessionExpires{}, err
	}
	s := SessionExpires{Seconds: n}
	for _, p := range parts[1:] {
		name, value, _ := strings.Cut(p, "=")
		name, value = strings.TrimSpace(name), strings.ToLower(strings.TrimSpace(value))
		if name == "" {
			return SessionExpires{}, ErrHeader
		}
		if strings.EqualFold(name, "refresher") {
			if value != "uac" && value != "uas" {
				return SessionExpires{}, ErrHeader
			}
			s.Refresher = value
		}
		s.params += ";" + p
	}
	return s, nil
}

// String gives the value back, with Seconds as it is now.
func (s SessionExpires) String() string { return strconv.FormatUint(uint64(s.Seconds), 10) + s.params }

// ParseMinSE reads a Min-SE value (RFC 4028 §5):
//
//	Min-SE = "Min-SE" HCOLON delta-seconds *(SEMI generic-param)
func ParseMinSE(v string) (uint32, error) {
	parts, ok := split(v, ';')
	if !ok {
		return 0, ErrHeader
	}
	return deltaSeconds(parts[0])
}

// deltaSeconds is RFC 3261 §25.1: delta-seconds = 1*DIGIT.
func deltaSeconds(v string) (uint32, error) {
	if v == "" || strings.TrimLeft(v, "0123456789") != "" {
		return 0, ErrHeader
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0, ErrHeader
	}
	return uint32(n), nil
}
