// Package sdp reads the parts of a session description that describe media
// flows (RFC 4566), and can put the addresses of a media server into one.
package sdp

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// Media is one "m=" line with what belongs to it.
type Media struct {
	Type  string // audio, video, ...
	Port  uint16 // 0 means refused or removed (RFC 3264 §6)
	Proto string // RTP/AVP, TCP/MSRP, ...
	Line  string // the whole "m=" line
	Lines []string
	// Addr is the address of this media, or of the session (RFC 4566 §5.7).
	// It is not valid when the description gave a name or nothing.
	Addr netip.Addr
	// PSTN marks a circuit-switched bearer ("c=PSTN ...").
	PSTN bool
	// Direction is sendrecv, sendonly, recvonly or inactive
	// (RFC 4566 §6: sendrecv when nothing is said).
	Direction string
	// Bandwidth holds "b=" values by type, in the unit of that type.
	Bandwidth map[string]uint64
	// RTCPMux is set by "a=rtcp-mux" (RFC 5761 §5.1.1).
	RTCPMux bool
	// RTCPPort and RTCPAddr come from "a=rtcp:" (RFC 3605 §2.1), else they are
	// the next port (RFC 3550 §11) and Addr.
	RTCPPort uint16
	RTCPAddr netip.Addr
}

var errBad = errors.New("sdp: not readable")

type conn struct {
	addr netip.Addr
	pstn bool
}

// connection reads "IN IP4 192.0.2.1", with RFC 4566 §5.7 suffixes.
func connection(v string) conn {
	f := strings.Fields(v)
	if len(f) > 0 && f[0] == "PSTN" {
		return conn{pstn: true} // RFC 3108, TS 24.292
	}
	if len(f) != 3 || f[0] != "IN" || f[1] != "IP4" && f[1] != "IP6" {
		return conn{}
	}
	s, _, _ := strings.Cut(f[2], "/")
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.Is4() != (f[1] == "IP4") {
		return conn{}
	}
	return conn{addr: a}
}

func isDirection(s string) bool {
	return s == "sendrecv" || s == "sendonly" || s == "recvonly" || s == "inactive"
}

// Parse reads a description. The result has one entry for each "m=" line.
func Parse(b []byte) ([]Media, error) {
	var out []Media
	var session conn
	dir := "sendrecv"
	if !strings.HasPrefix(string(b), "v=0") {
		return nil, errBad
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		if len(line) < 2 || line[1] != '=' {
			return nil, errBad
		}
		v := line[2:]
		if line[0] == 'm' {
			// RFC 4566 §5.14 — m=<media> <port>[/<count>] <proto> <fmt> ...
			f := strings.Fields(v)
			if len(f) < 3 {
				return nil, errBad
			}
			s, _, _ := strings.Cut(f[1], "/")
			port, err := strconv.ParseUint(s, 10, 16)
			if err != nil {
				return nil, errBad
			}
			out = append(out, Media{Type: f[0], Port: uint16(port), Proto: f[2], Line: line, Addr: session.addr, PSTN: session.pstn,
				Direction: dir, Bandwidth: map[string]uint64{}})
			continue
		}
		if len(out) == 0 {
			switch {
			case line[0] == 'c':
				session = connection(v)
			case line[0] == 'a' && isDirection(v):
				dir = v
			}
			continue
		}
		m := &out[len(out)-1]
		switch line[0] {
		case 'c':
			c := connection(v)
			m.Addr, m.PSTN = c.addr, c.pstn
		case 'b':
			m.Lines = append(m.Lines, line)
			name, val, _ := strings.Cut(v, ":")
			if n, err := strconv.ParseUint(val, 10, 32); err == nil {
				m.Bandwidth[name] = n
			}
		case 'a':
			m.Lines = append(m.Lines, line)
			switch {
			case isDirection(v):
				m.Direction = v
			case v == "rtcp-mux":
				m.RTCPMux = true
			case strings.HasPrefix(v, "rtcp:"):
				f := strings.SplitN(v[len("rtcp:"):], " ", 2)
				if n, err := strconv.ParseUint(f[0], 10, 16); err == nil {
					m.RTCPPort = uint16(n)
				}
				if len(f) == 2 {
					m.RTCPAddr = connection(f[1]).addr
				}
			}
		}
	}
	for i := range out {
		m := &out[i]
		if m.RTCPPort == 0 && m.Port != 0 && m.Port < 65535 {
			m.RTCPPort = m.Port + 1
		}
		if !m.RTCPAddr.IsValid() {
			m.RTCPAddr = m.Addr
		}
	}
	return out, nil
}
