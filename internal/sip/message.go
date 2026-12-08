// Package sip holds the SIP message model, parser and serialiser.
package sip

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
)

// Header is one header field line, in received order.
type Header struct {
	Name  string // canonical name when a compact form was used
	Value string // unfolded
}

// Message is a parsed request or response.
type Message struct {
	// Requests.
	Method     string
	RequestURI string
	// Responses.
	StatusCode int
	Reason     string

	Headers []Header
	Body    []byte
}

// IsRequest reports whether the message is a request.
func (m *Message) IsRequest() bool { return m.Method != "" }

// Get returns the first value of a header (RFC 3261 §7.3.1: names are
// case-insensitive), or "".
func (m *Message) Get(name string) string {
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// Parse errors.
var (
	ErrStartLine     = errors.New("sip: bad start line")
	ErrHeader        = errors.New("sip: bad header line")
	ErrIncomplete    = errors.New("sip: message is incomplete")
	ErrTruncated     = errors.New("sip: body is shorter than Content-Length")
	ErrContentLength = errors.New("sip: bad Content-Length")
	ErrNoLength      = errors.New("sip: Content-Length is required on a stream")
)

const version = "SIP/2.0"

// compact forms: RFC 3261 §7.3.3 and §20; "x" is RFC 4028 §4.
var compact = map[string]string{
	"i": "Call-ID", "m": "Contact", "e": "Content-Encoding", "l": "Content-Length",
	"c": "Content-Type", "f": "From", "s": "Subject", "k": "Supported", "t": "To", "v": "Via",
	"x": "Session-Expires",
}

// ParseDatagram parses one UDP packet.
// RFC 3261 §18.3 — bytes after the body are discarded; without Content-Length
// the body runs to the end of the packet. A short body gives ErrTruncated
// together with the message, so that a request can be answered with 400.
func ParseDatagram(b []byte) (*Message, error) {
	b = TrimLeadingCRLF(b)
	end := HeaderEnd(b)
	if end < 0 {
		return nil, ErrIncomplete
	}
	m, n, err := parseHead(b[:end])
	if err != nil {
		return nil, err
	}
	body := b[end:]
	if n >= 0 {
		if n > len(body) {
			return m, ErrTruncated
		}
		body = body[:n]
	}
	m.Body = bytes.Clone(body)
	return m, nil
}

// ParseHead parses a header block ending at HeaderEnd and returns the body
// length. RFC 3261 §18.3 — streams must carry Content-Length.
func ParseHead(b []byte) (*Message, int, error) {
	m, n, err := parseHead(b)
	if err != nil {
		return nil, 0, err
	}
	if n < 0 {
		return nil, 0, ErrNoLength
	}
	return m, n, nil
}

// HeaderEnd returns the index just after the blank line, or -1.
func HeaderEnd(b []byte) int {
	if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
		return i + 4
	}
	return -1
}

// TrimLeadingCRLF drops CRLFs before the start line (RFC 3261 §7.5).
func TrimLeadingCRLF(b []byte) []byte {
	for len(b) >= 2 && b[0] == '\r' && b[1] == '\n' {
		b = b[2:]
	}
	return b
}

func parseHead(b []byte) (*Message, int, error) {
	lines := strings.Split(strings.TrimSuffix(string(b), "\r\n\r\n"), "\r\n")
	m := &Message{}
	if err := m.startLine(lines[0]); err != nil {
		return nil, 0, err
	}
	for _, line := range lines[1:] {
		if line == "" || strings.ContainsAny(line, "\r\n\x00") {
			return nil, 0, ErrHeader
		}
		// RFC 3261 §7.3.1 — a line starting with SP or HT continues the header.
		if line[0] == ' ' || line[0] == '\t' {
			if len(m.Headers) == 0 {
				return nil, 0, ErrHeader
			}
			h := &m.Headers[len(m.Headers)-1]
			h.Value = strings.Trim(h.Value+" "+strings.Trim(line, " \t"), " ")
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.TrimRight(name, " \t")
		if !ok || !isToken(name) {
			return nil, 0, ErrHeader
		}
		if long, ok := compact[strings.ToLower(name)]; ok {
			name = long
		}
		m.Headers = append(m.Headers, Header{name, strings.Trim(value, " \t")})
	}
	n, err := m.contentLength()
	return m, n, err
}

func (m *Message) startLine(line string) error {
	if strings.ContainsAny(line, "\r\n\x00") {
		return ErrStartLine
	}
	a, rest, ok := strings.Cut(line, " ")
	if !ok {
		return ErrStartLine
	}
	// RFC 3261 §7.1 — SIP-Version is case-insensitive.
	if strings.EqualFold(a, version) {
		// RFC 3261 §7.2, §25.1 — 3-digit code; the reason may be empty but the
		// space before it is not optional.
		code, reason, ok := strings.Cut(rest, " ")
		n, err := strconv.Atoi(code)
		if !ok || err != nil || len(code) != 3 || n < 100 || n > 699 {
			return ErrStartLine
		}
		m.StatusCode, m.Reason = n, reason
		return nil
	}
	uri, v, ok := strings.Cut(rest, " ")
	if !ok || !strings.EqualFold(v, version) || uri == "" || !isToken(a) {
		return ErrStartLine
	}
	m.Method, m.RequestURI = a, uri
	return nil
}

// contentLength returns -1 when the header is absent. Differing values are
// refused: they would let two elements disagree on where a message ends.
func (m *Message) contentLength() (int, error) {
	n := -1
	for _, h := range m.Headers {
		if !strings.EqualFold(h.Name, "Content-Length") {
			continue
		}
		// RFC 3261 §25.1 — 1*DIGIT.
		v, err := strconv.ParseUint(h.Value, 10, 31)
		if err != nil || (n >= 0 && n != int(v)) {
			return 0, ErrContentLength
		}
		n = int(v)
	}
	return n, nil
}

// IsToken reports whether s is an RFC 3261 §25.1 token.
func IsToken(s string) bool { return isToken(s) }

// RFC 3261 §25.1 — token.
func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			strings.IndexByte("-.!%*_+`'~", c) >= 0) {
			return false
		}
	}
	return s != ""
}
