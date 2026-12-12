package sip

import (
	"errors"
	"net/url"
	"strings"
)

// URIHeader is one header field carried in a SIP URI (RFC 3261 §19.1.1:
// "?" then hname "=" hvalue pairs joined by "&"). The name "body" is the
// message body.
type URIHeader struct {
	Name, Value string
}

// HeaderFields returns the header fields of the URI, unescaped (RFC 3261
// §25.1: hname = 1*( hnv-unreserved / unreserved / escaped ), hvalue the
// same, possibly empty).
func (u URI) HeaderFields() ([]URIHeader, error) {
	if u.Headers == "" {
		return nil, nil
	}
	var out []URIHeader
	for _, h := range strings.Split(u.Headers, "&") {
		n, v, ok := strings.Cut(h, "=")
		if !ok || n == "" {
			return nil, errors.New("sip: URI header without hname=hvalue")
		}
		// %XX only; "+" is a plain character in SIP (hnv-unreserved), so not
		// url.QueryUnescape.
		name, err1 := url.PathUnescape(n)
		value, err2 := url.PathUnescape(v)
		if err1 != nil || err2 != nil {
			return nil, errors.New("sip: bad escape in URI header")
		}
		out = append(out, URIHeader{name, value})
	}
	return out, nil
}

// SetHeaderFields replaces the URI's header fields, escaping each name and
// value (RFC 3261 §25.1).
func (u *URI) SetHeaderFields(list []URIHeader) {
	var parts []string
	for _, h := range list {
		parts = append(parts, escapeHeaderPart(h.Name)+"="+escapeHeaderPart(h.Value))
	}
	u.Headers = strings.Join(parts, "&")
}

// escapeHeaderPart keeps unreserved and hnv-unreserved characters; every
// other byte becomes %XX (RFC 3261 §25.1: unreserved = alphanum / mark;
// mark = "-" / "_" / "." / "!" / "~" / "*" / "'" / "(" / ")";
// hnv-unreserved = "[" / "]" / "/" / "?" / ":" / "+" / "$").
func escapeHeaderPart(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			strings.IndexByte("-_.!~*'()[]/?:+$", c) >= 0:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}
