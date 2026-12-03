package sip

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// Errors from header and URI parsing.
var (
	ErrURI    = errors.New("sip: bad URI")
	ErrVia    = errors.New("sip: bad Via")
	ErrAddr   = errors.New("sip: bad name-addr")
	ErrParams = errors.New("sip: bad parameters")
	ErrCSeq   = errors.New("sip: bad CSeq")
)

// Param is one ;name or ;name=value. Value keeps any quotes it had.
type Param struct {
	Name, Value string
	HasValue    bool
}

// Params keeps parameters in received order.
type Params []Param

// Get finds a parameter. RFC 3261 §7.3.1 — names are case-insensitive.
func (p Params) Get(name string) (string, bool) {
	for _, x := range p {
		if strings.EqualFold(x.Name, name) {
			return x.Value, true
		}
	}
	return "", false
}

// Set replaces a parameter or adds it at the end.
func (p *Params) Set(name, value string) {
	for i := range *p {
		if strings.EqualFold((*p)[i].Name, name) {
			(*p)[i].Value, (*p)[i].HasValue = value, true
			return
		}
	}
	*p = append(*p, Param{name, value, true})
}

// Del removes a parameter.
func (p *Params) Del(name string) {
	var out Params
	for _, x := range *p {
		if !strings.EqualFold(x.Name, name) {
			out = append(out, x)
		}
	}
	*p = out
}

func (p Params) String() string {
	var b strings.Builder
	for _, x := range p {
		b.WriteString(";" + x.Name)
		if x.HasValue {
			b.WriteString("=" + x.Value)
		}
	}
	return b.String()
}

// parseParams reads ";a;b=c". s is empty or starts with ";".
func parseParams(s string) (Params, error) {
	s = strings.Trim(s, " \t")
	if s == "" {
		return nil, nil
	}
	if s[0] != ';' {
		return nil, ErrParams
	}
	parts, ok := split(s[1:], ';')
	if !ok {
		return nil, ErrParams
	}
	var out Params
	for _, part := range parts {
		n, v, has := strings.Cut(part, "=")
		n, v = strings.Trim(n, " \t"), strings.Trim(v, " \t")
		if n == "" || strings.ContainsAny(n, " \t\"<>") || has && v == "" {
			return nil, ErrParams
		}
		out = append(out, Param{n, v, has})
	}
	return out, nil
}

// split cuts s at sep, ignoring separators inside quotes or <>.
// ok is false when a quote or bracket is not closed.
func split(s string, sep byte) (parts []string, ok bool) {
	start, quoted, angle := 0, false, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quoted && c == '\\':
			i++
		case c == '"' && !angle:
			quoted = !quoted
		case quoted:
		case c == '<':
			angle = true
		case c == '>':
			angle = false
		case c == sep && !angle:
			parts = append(parts, strings.Trim(s[start:i], " \t"))
			start = i + 1
		}
	}
	return append(parts, strings.Trim(s[start:], " \t")), !quoted && !angle
}

// URI is a parsed URI. For schemes other than sip and sips only Scheme and
// Opaque are set.
type URI struct {
	Scheme  string // lower case
	User    string // userinfo as received, escapes kept
	HasUser bool
	Host    string // without IPv6 brackets
	Port    int    // 0 when absent
	Params  Params
	Headers string // after "?"
	Opaque  string
}

// ParseURI parses a URI (RFC 3261 §19.1.1, §25.1).
func ParseURI(s string) (URI, error) {
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok || rest == "" || !isScheme(scheme) || strings.ContainsAny(s, " \t\r\n<>\"") {
		return URI{}, ErrURI
	}
	u := URI{Scheme: strings.ToLower(scheme)}
	if !u.IsSIP() {
		u.Opaque = rest
		return u, nil
	}
	// userinfo may hold ";" and "?", so it is cut off first.
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		u.User, u.HasUser, rest = rest[:i], true, rest[i+1:]
		if u.User == "" || strings.Contains(u.User, "@") {
			return URI{}, ErrURI
		}
	}
	rest, u.Headers, _ = strings.Cut(rest, "?")
	hostport, params := rest, ""
	if i := strings.IndexByte(rest, ';'); i >= 0 {
		hostport, params = rest[:i], rest[i:]
	}
	var err error
	if u.Host, u.Port, err = parseHostPort(hostport); err != nil {
		return URI{}, ErrURI
	}
	if u.Params, err = parseParams(params); err != nil {
		return URI{}, ErrURI
	}
	return u, nil
}

// IsSIP reports whether the scheme is sip or sips.
func (u URI) IsSIP() bool { return u.Scheme == "sip" || u.Scheme == "sips" }

func (u URI) String() string {
	if !u.IsSIP() {
		return u.Scheme + ":" + u.Opaque
	}
	s := u.Scheme + ":"
	if u.HasUser {
		s += u.User + "@"
	}
	s += joinHostPort(u.Host, u.Port) + u.Params.String()
	if u.Headers != "" {
		s += "?" + u.Headers
	}
	return s
}

func isScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		letter := 'a' <= c && c <= 'z'
		if !letter && (i == 0 || !('0' <= s[i] && s[i] <= '9') && strings.IndexByte("+-.", s[i]) < 0) {
			return false
		}
	}
	return s != ""
}

func parseHostPort(s string) (string, int, error) {
	host, port, hasPort := s, "", false
	if strings.HasPrefix(s, "[") {
		i := strings.IndexByte(s, ']')
		if i < 0 {
			return "", 0, ErrURI
		}
		a, err := netip.ParseAddr(s[1:i])
		if err != nil || !a.Is6() || a.Zone() != "" {
			return "", 0, ErrURI
		}
		host = s[1:i]
		if rest := s[i+1:]; rest != "" {
			if rest[0] != ':' {
				return "", 0, ErrURI
			}
			port, hasPort = rest[1:], true
		}
	} else {
		host, port, hasPort = strings.Cut(s, ":")
		host = strings.TrimRight(host, " \t")
		if !isHost(host) {
			return "", 0, ErrURI
		}
		port = strings.Trim(port, " \t")
	}
	if !hasPort {
		return host, 0, nil
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", 0, ErrURI
	}
	return host, int(n), nil
}

func isHost(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c|0x20 && c|0x20 <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return s != ""
}

func joinHostPort(host string, port int) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != 0 {
		host += ":" + strconv.Itoa(port)
	}
	return host
}

// Equal compares two URIs (RFC 3261 §19.1.4). Escaped characters are compared
// as written. Other schemes are compared as text without letter case.
func (u URI) Equal(v URI) bool {
	if u.Scheme != v.Scheme {
		return false
	}
	if !u.IsSIP() {
		return strings.EqualFold(u.Opaque, v.Opaque)
	}
	if u.User != v.User || u.HasUser != v.HasUser || !strings.EqualFold(u.Host, v.Host) || u.Port != v.Port || u.Headers != v.Headers {
		return false
	}
	// A parameter in both must match. These must also not be missing in one.
	for _, name := range []string{"user", "ttl", "method", "maddr", "transport"} {
		_, a := u.Params.Get(name)
		_, b := v.Params.Get(name)
		if a != b {
			return false
		}
	}
	for _, p := range u.Params {
		if w, ok := v.Params.Get(p.Name); ok && !strings.EqualFold(p.Value, w) {
			return false
		}
	}
	return true
}

// EqualURIs parses and compares two URIs.
func EqualURIs(a, b string) bool {
	u, err := ParseURI(a)
	if err != nil {
		return false
	}
	v, err := ParseURI(b)
	return err == nil && u.Equal(v)
}
