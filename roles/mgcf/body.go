package mgcf

import (
	"bytes"
	"strings"

	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/multipart"
	"vectorcore-ims/internal/sip"
)

// bodies are the parts of a SIP-I message. TS 29.231 §5.2: only
// application/sdp and application/ISUP exist there, alone or in a
// multipart/mixed body that is not nested.
type bodies struct {
	sdp  []byte
	isup []byte
	more bool // something else was there
}

func mediaType(v string) string {
	t, _, _ := strings.Cut(v, ";")
	return strings.ToLower(strings.TrimSpace(t))
}

func split(m *sip.Message) (bodies, error) {
	var b bodies
	if len(m.Body) == 0 {
		return b, nil
	}
	put := func(ct string, content []byte) {
		switch {
		case ct == "application/sdp" && b.sdp == nil:
			b.sdp = content
		case ct == "application/isup" && b.isup == nil:
			b.isup = content
		default:
			b.more = true
		}
	}
	ct := m.Get("Content-Type")
	if !multipart.IsMultipart(ct) {
		put(mediaType(ct), m.Body)
		return b, nil
	}
	p, err := multipart.Parse(ct, m.Body)
	if err != nil {
		return b, err
	}
	for _, x := range p.Parts {
		put(x.ContentType(), x.Content)
	}
	return b, nil
}

// join replaces the body of m. msg is the ISUP message as octets, from the
// message type on (RFC 3204 §3.1: without CIC and routing label).
func join(m *sip.Message, desc, msg []byte, v isup.Variant) {
	for _, h := range []string{"Content-Type", "c", "Content-Disposition", "Content-Encoding", "e", "Content-Language",
		"Content-Transfer-Encoding", "MIME-Version"} {
		m.Del(h)
	}
	// Q.1912.5 §5.4.1.2 — the header fields of an ISUP body.
	ct, disp := "application/ISUP;version=itu-t92+", "signal;handling=required"
	if v == isup.ANSI {
		// OPEN: ATIS-1000679 (SIP-I with ANSI ISUP) is not available to us;
		// the name is the one in RFC 3204 §3.1's list. Lab only.
		ct = "application/ISUP;version=ansi88"
	}
	switch {
	case msg == nil && desc == nil:
		m.Body = nil
	case msg == nil:
		m.Add("Content-Type", "application/sdp")
		m.Body = desc
	case desc == nil:
		m.Add("Content-Type", ct)
		m.Add("Content-Disposition", disp)
		m.Body = msg
	default:
		mark := "mgcf-" + sip.NewTag() // random: cannot be in the binary part but by chance
		var b bytes.Buffer
		b.WriteString("--" + mark + "\r\nContent-Type: application/sdp\r\n\r\n")
		b.Write(desc)
		b.WriteString("\r\n--" + mark + "\r\nContent-Type: " + ct + "\r\nContent-Disposition: " + disp + "\r\n\r\n")
		b.Write(msg)
		b.WriteString("\r\n--" + mark + "--\r\n")
		m.Add("MIME-Version", "1.0")
		m.Add("Content-Type", "multipart/mixed;boundary="+mark)
		m.Body = b.Bytes()
	}
}

// crosses are the header fields that go from one network to the other; the
// B2BUA builds its own (From, To, Via, Contact, CSeq...). TS 29.235 §7.2.1 and
// §7.3.1: only what the profile of the other side permits. The list is what
// basic calls use of TS 29.231 §5; all else ends here, so nothing of our
// network (charging, access, topology) reaches a trunk.
var crosses = map[string]bool{"allow": true, "supported": true, "k": true, "require": true, "unsupported": true, "accept": true,
	"reason": true, "retry-after": true, "session-expires": true, "x": true, "min-se": true, "warning": true,
	"p-early-media": true, "p-asserted-identity": true, "privacy": true,
	"from": true, "to": true, "f": true, "t": true, "via": true, "v": true, "route": true, "record-route": true, "contact": true,
	"m": true, "call-id": true, "i": true, "cseq": true, "max-forwards": true, "rseq": true, "rack": true}

func filter(m *sip.Message) {
	out := m.Headers[:0:0]
	for _, h := range m.Headers {
		if crosses[strings.ToLower(h.Name)] {
			out = append(out, h)
		}
	}
	m.Headers = out
}

// option adds or removes an option tag in Supported or Require.
func option(m *sip.Message, name, tag string, want bool) {
	list, _ := m.List(name)
	var out []string
	for _, v := range list {
		if !strings.EqualFold(v, tag) {
			out = append(out, v)
		}
	}
	if want {
		out = append(out, tag)
	}
	m.Del(name)
	if len(out) > 0 {
		m.Add(name, strings.Join(out, ", "))
	}
}

func hasOption(m *sip.Message, name, tag string) bool {
	list, _ := m.List(name)
	for _, v := range list {
		if strings.EqualFold(v, tag) {
			return true
		}
	}
	return false
}
