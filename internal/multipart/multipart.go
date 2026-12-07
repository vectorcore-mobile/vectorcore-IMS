// Package multipart splits a MIME multipart body (RFC 2046 §5.1) into its parts
// and replaces the content of one part, leaving every other byte as received.
package multipart

import (
	"bytes"
	"errors"
	"mime"
	"strings"
)

var (
	ErrNotMultipart = errors.New("multipart: not a multipart content type")
	ErrBoundary     = errors.New("multipart: missing or bad boundary")
	ErrFormat       = errors.New("multipart: body does not follow RFC 2046 §5.1.1")
)

// Body is a parsed multipart body. It keeps the received bytes.
type Body struct {
	Subtype string // "mixed", "alternative", ... (lower case)
	Parts   []Part
	raw     []byte
}

// Part is one body part.
type Part struct {
	Header  map[string]string // names in lower case; repeated fields joined with ", "
	Content []byte            // the octets after the blank line
	start   int               // offset of Content in the whole body
	bare    bool              // header fields only: no blank line before Content
	hstart  int               // offset of the part's header fields in the whole body
	hlen    int               // their length, without the CRLF CRLF that ends them
}

// ContentType returns the media type of a part, lower case, without parameters.
// RFC 2045 §5.2 — with no Content-Type the type is text/plain.
func (p Part) ContentType() string {
	v, ok := p.Header["content-type"]
	if !ok {
		return "text/plain"
	}
	t, _, err := mime.ParseMediaType(v)
	if err != nil {
		return ""
	}
	return t
}

// Disposition returns the disposition type of a part, lower case, or "".
func (p Part) Disposition() string {
	v, ok := p.Header["content-disposition"]
	if !ok {
		return ""
	}
	d, _, _ := strings.Cut(v, ";")
	return strings.ToLower(strings.TrimSpace(d))
}

// IsMultipart reports whether contentType is a multipart media type.
func IsMultipart(contentType string) bool {
	t, _, _ := strings.Cut(contentType, ";")
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "multipart/")
}

// Parse splits body using the boundary in contentType.
func Parse(contentType string, body []byte) (*Body, error) {
	t, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(t, "multipart/") {
		return nil, ErrNotMultipart
	}
	b := params["boundary"]
	if !validBoundary(b) {
		return nil, ErrBoundary
	}
	out := &Body{Subtype: strings.TrimPrefix(t, "multipart/"), raw: body}
	dash := []byte("--" + b)
	delim := append([]byte("\r\n"), dash...)

	// multipart-body := [preamble CRLF] dash-boundary transport-padding CRLF ...
	var pos int
	if bytes.HasPrefix(body, dash) {
		pos = len(dash)
	} else if i := bytes.Index(body, delim); i >= 0 {
		pos = i + len(delim)
	} else {
		return nil, ErrFormat
	}
	for {
		// After a delimiter: "--" closes; else transport-padding CRLF.
		if bytes.HasPrefix(body[pos:], []byte("--")) {
			if len(out.Parts) == 0 {
				return nil, ErrFormat
			}
			return out, nil // close-delimiter; the epilogue is ignored
		}
		pos = skipPadding(body, pos)
		if !bytes.HasPrefix(body[pos:], []byte("\r\n")) {
			return nil, ErrFormat
		}
		pos += 2
		end := bytes.Index(body[pos:], delim)
		if end < 0 {
			return nil, ErrFormat // no close-delimiter
		}
		part, err := parsePart(body[pos:pos+end], pos)
		if err != nil {
			return nil, err
		}
		out.Parts = append(out.Parts, part)
		pos += end + len(delim)
	}
}

// Replace returns the whole body with the content of part i changed. Every
// other byte, including the other parts and the part's own header, is kept.
func (b *Body) Replace(i int, content []byte) []byte {
	p := b.Parts[i]
	out := make([]byte, 0, len(b.raw)-len(p.Content)+len(content))
	out = append(out, b.raw[:p.start]...)
	if p.bare && len(content) > 0 {
		// RFC 2046 §5.1.1 — header fields end in CRLF, then CRLF before the octets.
		if !bytes.HasSuffix(b.raw[:p.start], []byte("\r\n")) {
			out = append(out, "\r\n"...)
		}
		out = append(out, "\r\n"...)
	}
	out = append(out, content...)
	return append(out, b.raw[p.start+len(p.Content):]...)
}

// SetHeader returns the whole body with one header field of part i set:
// every field of that name (folded lines included) is removed and name:
// value is added after the others. Every other byte is kept.
func (b *Body) SetHeader(i int, name, value string) []byte {
	p := b.Parts[i]
	head := string(b.raw[p.hstart : p.hstart+p.hlen])
	var keep []string
	drop := false
	for _, l := range strings.Split(head, "\r\n") {
		if l == "" {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' { // RFC 822 folding: part of the field above
			if !drop {
				keep = append(keep, l)
			}
			continue
		}
		n, _, _ := strings.Cut(l, ":")
		drop = strings.EqualFold(strings.TrimSpace(n), name)
		if !drop {
			keep = append(keep, l)
		}
	}
	keep = append(keep, name+": "+value)
	newHead := strings.Join(keep, "\r\n")
	out := make([]byte, 0, len(b.raw)+len(name)+len(value)+4)
	out = append(out, b.raw[:p.hstart]...)
	if p.hlen == 0 && !p.bare {
		// No header fields: the part began with the CRLF before its content.
		out = append(out, newHead+"\r\n"...)
		return append(out, b.raw[p.hstart:]...)
	}
	out = append(out, newHead...)
	return append(out, b.raw[p.hstart+p.hlen:]...)
}

// RFC 2046 §5.1.1 — boundary := 0*69<bchars> bcharsnospace
func validBoundary(b string) bool {
	if len(b) == 0 || len(b) > 70 || b[len(b)-1] == ' ' {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case strings.IndexByte("'()+_,-./:=? ", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// RFC 2046 §5.1.1 — transport-padding := *LWSP-char (receivers must accept it).
func skipPadding(b []byte, pos int) int {
	for pos < len(b) && (b[pos] == ' ' || b[pos] == '\t') {
		pos++
	}
	return pos
}

// RFC 2046 §5.1.1 — body-part := MIME-part-headers [CRLF *OCTET].
// RFC 2045 §1 — part header fields follow RFC 822 syntax, so a field may be
// folded onto lines that start with white space.
func parsePart(b []byte, start int) (Part, error) {
	p := Part{Header: map[string]string{}, hstart: start}
	var head []byte
	switch {
	case bytes.HasPrefix(b, []byte("\r\n")): // no header fields
		p.Content, p.start = b[2:], start+2
	default:
		i := bytes.Index(b, []byte("\r\n\r\n"))
		if i < 0 { // header fields only
			head, p.bare = b, true
			p.start = start + len(b)
		} else {
			head, p.Content, p.start = b[:i], b[i+4:], start+i+4
		}
	}
	if p.Content == nil {
		p.Content = []byte{}
	}
	p.hlen = len(head)
	var lines []string
	for _, l := range strings.Split(string(head), "\r\n") {
		if l == "" {
			continue
		}
		if (l[0] == ' ' || l[0] == '\t') && len(lines) > 0 {
			lines[len(lines)-1] += " " + strings.TrimSpace(l)
			continue
		}
		lines = append(lines, l)
	}
	for _, l := range lines {
		name, val, ok := strings.Cut(l, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return Part{}, ErrFormat
		}
		val = strings.TrimSpace(val)
		if old, dup := p.Header[name]; dup {
			val = old + ", " + val
		}
		p.Header[name] = val
	}
	return p, nil
}
