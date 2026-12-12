package sip

import (
	"crypto/rand"
	"strconv"
	"strings"
)

// BranchCookie starts every RFC 3261 branch (§8.1.1.7).
const BranchCookie = "z9hG4bK"

// Via is one Via value (RFC 3261 §20.42).
type Via struct {
	Transport string // as received, for example "UDP"
	Host      string
	Port      int // 0 when absent
	Params    Params
}

// ParseVia parses one Via value.
func ParseVia(s string) (Via, error) {
	head, params := s, ""
	if i := strings.IndexByte(s, ';'); i >= 0 {
		head, params = s[:i], s[i:]
	}
	// RFC 3261 §25.1 — white space is allowed around the slashes.
	p := strings.SplitN(head, "/", 3)
	if len(p) != 3 || !strings.EqualFold(strings.Trim(p[0], " \t"), "SIP") || strings.Trim(p[1], " \t") != "2.0" {
		return Via{}, ErrVia
	}
	rest := strings.Trim(p[2], " \t")
	i := strings.IndexAny(rest, " \t")
	if i < 0 || !isToken(rest[:i]) {
		return Via{}, ErrVia
	}
	v := Via{Transport: rest[:i]}
	var err error
	if v.Host, v.Port, err = parseHostPort(strings.Trim(rest[i:], " \t")); err != nil {
		return Via{}, ErrVia
	}
	if v.Params, err = parseParams(params); err != nil {
		return Via{}, ErrVia
	}
	return v, nil
}

func (v Via) String() string {
	return version + "/" + v.Transport + " " + joinHostPort(v.Host, v.Port) + v.Params.String()
}

// Branch returns the branch parameter, or "".
func (v Via) Branch() string { b, _ := v.Params.Get("branch"); return b }

// SentBy returns host and port for comparison. RFC 3261 §18.1.1 — the default
// port is 5060, or 5061 for TLS.
func (v Via) SentBy() string {
	port := v.Port
	if port == 0 {
		if port = 5060; strings.EqualFold(v.Transport, "TLS") {
			port = 5061
		}
	}
	return strings.ToLower(joinHostPort(v.Host, port))
}

// NameAddr is a From, To, Contact, Route or similar value.
type NameAddr struct {
	Display string // as received, quotes kept
	URI     string
	Params  Params
}

// ParseNameAddr parses one value.
// RFC 3261 §20.10 — without <>, parameters belong to the header, not the URI.
func ParseNameAddr(s string) (NameAddr, error) {
	var n NameAddr
	rest := ""
	if i := indexUnquoted(s, '<'); i >= 0 {
		j := strings.IndexByte(s[i:], '>')
		if j < 0 {
			return n, ErrAddr
		}
		n.Display, n.URI, rest = strings.Trim(s[:i], " \t"), s[i+1:i+j], s[i+j+1:]
	} else {
		n.URI = s
		if i := strings.IndexByte(s, ';'); i >= 0 {
			n.URI, rest = s[:i], s[i:]
		}
		n.URI = strings.Trim(n.URI, " \t")
		// RFC 3261 §20 — a URI with a comma or question mark needs brackets.
		if strings.ContainsAny(n.URI, ",?") {
			return n, ErrAddr
		}
	}
	if _, err := ParseURI(n.URI); err != nil {
		return n, ErrAddr
	}
	var err error
	if n.Params, err = parseParams(rest); err != nil {
		return n, ErrAddr
	}
	return n, nil
}

func (n NameAddr) String() string {
	s := "<" + n.URI + ">" + n.Params.String()
	if n.Display != "" {
		s = n.Display + " " + s
	}
	return s
}

// Tag returns the tag parameter, or "".
func (n NameAddr) Tag() string { t, _ := n.Params.Get("tag"); return t }

func indexUnquoted(s string, c byte) int {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch {
		case quoted && s[i] == '\\':
			i++
		case s[i] == '"':
			quoted = !quoted
		case s[i] == c && !quoted:
			return i
		}
	}
	return -1
}

// Count returns how many lines of a header there are.
func (m *Message) Count(name string) int {
	n := 0
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, name) {
			n++
		}
	}
	return n
}

// List returns every value of a comma-separated header, in order
// (RFC 3261 §7.3.1). Do not use it for headers that are not lists.
func (m *Message) List(name string) ([]string, error) {
	var out []string
	for _, h := range m.Headers {
		if !strings.EqualFold(h.Name, name) {
			continue
		}
		parts, ok := split(h.Value, ',')
		if !ok {
			return nil, ErrHeader
		}
		for _, p := range parts {
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// Set replaces every line of a header with one value, in the place of the
// first, or at the end.
func (m *Message) Set(name, value string) {
	var out []Header
	done := false
	for _, h := range m.Headers {
		if !strings.EqualFold(h.Name, name) {
			out = append(out, h)
		} else if !done {
			out, done = append(out, Header{h.Name, value}), true
		}
	}
	if !done {
		out = append(out, Header{name, value})
	}
	m.Headers = out
}

// Add puts a header line after all others.
func (m *Message) Add(name, value string) { m.Headers = append(m.Headers, Header{name, value}) }

// Prepend puts a value before every other value of the same header.
func (m *Message) Prepend(name, value string) {
	at := 0
	for i, h := range m.Headers {
		if strings.EqualFold(h.Name, name) {
			at = i
			break
		}
	}
	out := append([]Header{}, m.Headers[:at]...)
	out = append(out, Header{name, value})
	m.Headers = append(out, m.Headers[at:]...)
}

// Del removes every line of a header.
func (m *Message) Del(name string) {
	var out []Header
	for _, h := range m.Headers {
		if !strings.EqualFold(h.Name, name) {
			out = append(out, h)
		}
	}
	m.Headers = out
}

// SetList replaces a list header, one value per line, in its old place.
func (m *Message) SetList(name string, values []string) {
	var out []Header
	done := false
	put := func(n string) {
		for _, v := range values {
			out = append(out, Header{n, v})
		}
		done = true
	}
	for _, h := range m.Headers {
		if !strings.EqualFold(h.Name, name) {
			out = append(out, h)
		} else if !done {
			put(h.Name)
		}
	}
	if !done {
		put(name)
	}
	m.Headers = out
}

// TopVia returns the first Via value.
func (m *Message) TopVia() (Via, error) {
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, "Via") {
			parts, ok := split(h.Value, ',')
			if !ok {
				return Via{}, ErrVia
			}
			return ParseVia(parts[0])
		}
	}
	return Via{}, ErrVia
}

// SetTopVia replaces the first Via value. With nil it removes it.
func (m *Message) SetTopVia(v *Via) {
	list, err := m.List("Via")
	if err != nil || len(list) == 0 {
		return
	}
	list = list[1:]
	if v != nil {
		list = append([]string{v.String()}, list...)
	}
	m.SetList("Via", list)
}

// CSeq returns the CSeq number and method.
// RFC 3261 §8.1.1.5 — the number is less than 2**31.
func (m *Message) CSeq() (uint32, string, error) {
	f := strings.Fields(m.Get("CSeq"))
	if len(f) != 2 || !isToken(f[1]) {
		return 0, "", ErrCSeq
	}
	n, err := strconv.ParseUint(f[0], 10, 31)
	if err != nil {
		return 0, "", ErrCSeq
	}
	return uint32(n), f[1], nil
}

// Clone returns a deep copy.
func (m *Message) Clone() *Message {
	c := *m
	c.Headers = append([]Header(nil), m.Headers...)
	c.Body = append([]byte(nil), m.Body...)
	return &c
}

// Bytes serialises the message. Content-Length always matches the body.
func (m *Message) Bytes() []byte {
	var b strings.Builder
	if m.IsRequest() {
		b.WriteString(m.Method + " " + m.RequestURI + " " + version + "\r\n")
	} else {
		b.WriteString(version + " " + strconv.Itoa(m.StatusCode) + " " + m.Reason + "\r\n")
	}
	length := strconv.Itoa(len(m.Body))
	done := false
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, "Content-Length") {
			if done {
				continue
			}
			h.Value, done = length, true
		}
		b.WriteString(h.Name + ": " + h.Value + "\r\n")
	}
	if !done {
		b.WriteString("Content-Length: " + length + "\r\n")
	}
	b.WriteString("\r\n")
	b.Write(m.Body)
	return []byte(b.String())
}

// Reason phrases used by this program (RFC 3261 §21).
// reasons are the default reason phrases: RFC 3261 §21, and RFC 3265/6665
// (489), RFC 3329 (494), RFC 4028 (422), RFC 3903 (412), RFC 3313 (580),
// RFC 6228 (199), RFC 5393 (440).
var reasons = map[int]string{
	100: "Trying", 180: "Ringing", 199: "Early Dialog Terminated", 181: "Call Is Being Forwarded", 182: "Queued", 183: "Session Progress",
	200: "OK", 202: "Accepted",
	300: "Multiple Choices", 301: "Moved Permanently", 302: "Moved Temporarily", 305: "Use Proxy", 380: "Alternative Service",
	400: "Bad Request", 401: "Unauthorized", 402: "Payment Required", 403: "Forbidden", 404: "Not Found",
	405: "Method Not Allowed", 406: "Not Acceptable", 407: "Proxy Authentication Required", 408: "Request Timeout",
	410: "Gone", 412: "Conditional Request Failed", 413: "Request Entity Too Large", 414: "Request-URI Too Long",
	415: "Unsupported Media Type", 416: "Unsupported URI Scheme", 420: "Bad Extension", 421: "Extension Required",
	422: "Session Interval Too Small", 423: "Interval Too Brief", 440: "Max-Breadth Exceeded", 480: "Temporarily Unavailable",
	481: "Call/Transaction Does Not Exist", 482: "Loop Detected", 483: "Too Many Hops", 484: "Address Incomplete",
	485: "Ambiguous", 486: "Busy Here", 487: "Request Terminated", 488: "Not Acceptable Here", 489: "Bad Event",
	491: "Request Pending", 493: "Undecipherable", 494: "Security Agreement Required",
	500: "Server Internal Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable",
	504: "Server Time-out", 505: "Version Not Supported", 513: "Message Too Large", 580: "Precondition Failure",
	600: "Busy Everywhere", 603: "Decline", 604: "Does Not Exist Anywhere", 606: "Not Acceptable",
}

// ReasonPhrase returns the default reason phrase of a status code, or "".
func ReasonPhrase(code int) string { return reasons[code] }

// NewResponse builds a response (RFC 3261 §8.2.6). Other than for 100, a
// missing To tag is added; toTag must stay the same for one request.
func NewResponse(req *Message, code int, toTag string) *Message {
	r := &Message{StatusCode: code, Reason: reasons[code]}
	for _, h := range req.Headers {
		switch strings.ToLower(h.Name) {
		case "via", "from", "call-id", "cseq":
			r.Headers = append(r.Headers, h)
		case "timestamp":
			if code == 100 { // §8.2.6.1
				r.Headers = append(r.Headers, h)
			}
		case "to":
			if n, err := ParseNameAddr(h.Value); err == nil && n.Tag() == "" && code != 100 {
				h.Value += ";tag=" + toTag
			}
			r.Headers = append(r.Headers, h)
		}
	}
	return r
}

// NewTag returns a random tag. RFC 3261 §19.3 — at least 32 random bits.
func NewTag() string { return rand.Text() }

// NewBranch returns a random branch.
func NewBranch() string { return BranchCookie + rand.Text() }
