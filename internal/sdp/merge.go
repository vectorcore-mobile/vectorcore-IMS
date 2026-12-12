package sdp

import (
	"errors"
	"strings"
)

// ErrMerge means that two descriptions do not belong together.
var ErrMerge = errors.New("sdp: descriptions do not fit together")

// Merge returns the description orig with the transport of relayed, which a
// media server made from orig: addresses, ports, RTCP and no ICE. Codecs and all
// else stay as in orig, unless codecs says otherwise for a media; nil means Keep.
// Where the server ends encryption, relayed is returned, as the keys in it are
// the server's: an SRTP profile on either side, or SDES keys (RFC 4568
// "a=crypto") with a plain profile, as in an opportunistic offer (RFC 8643).
func Merge(orig, relayed []byte, codecs func(media int) Codecs) ([]byte, error) {
	from, err := Parse(orig)
	if err != nil {
		return nil, err
	}
	to, err := Parse(relayed)
	if err != nil {
		return nil, err
	}
	if len(from) != len(to) {
		return nil, ErrMerge // RFC 3264 §6 — lines are never added or removed
	}
	if hasKeys(orig) || hasKeys(relayed) {
		for i := range to {
			if to[i].Type != from[i].Type {
				return nil, ErrMerge
			}
		}
		return relayed, nil
	}
	// The session's "c=" gets the address of the first media in use.
	session := ""
	for i := range to {
		if to[i].Type != from[i].Type {
			return nil, ErrMerge
		}
		if strings.Contains(strings.ToUpper(to[i].Proto+from[i].Proto), "SAVP") {
			return relayed, nil
		}
		if to[i].Proto != from[i].Proto {
			return nil, ErrMerge
		}
		if to[i].Port != 0 && !to[i].Addr.IsValid() {
			return nil, ErrMerge // the media would bypass the server
		}
		if session == "" && to[i].Port != 0 && to[i].Addr.IsValid() {
			session = connLine(to[i])
		}
	}
	var out []string
	media, hadSession, own := -1, false, false
	how := Keep
	// finish ends a media description: RTCP comes from the server.
	finish := func() {
		if media < 0 {
			return
		}
		m := to[media]
		for _, l := range m.Lines {
			if pt := formatOf(l); pt != "" && (how == Replace || how == Append && !has(from[media], pt)) {
				out = append(out, l)
			}
			if v, ok := strings.CutPrefix(l, "a="); ok && isRTCP(v) {
				out = append(out, l)
			}
		}
	}
	// connect adds the "c=" that the description lacks, before its other lines
	// (RFC 4566 §5: i=, c=, b=, k=, a=).
	pending := false
	connect := func(line string) {
		if !pending || strings.HasPrefix(line, "i=") {
			return
		}
		pending = false
		if m := to[media]; !own && m.Addr.IsValid() && (!hadSession || connLine(m) != session) {
			out = append(out, connLine(m))
		}
	}
	for _, line := range lines(orig) {
		switch {
		case strings.HasPrefix(line, "m="):
			connect(line)
			finish()
			media++
			own, pending = hasOwn(orig, media), true
			f := strings.Fields(line[2:])
			g := strings.Fields(to[media].Line[2:])
			f[1] = g[1]
			how = Keep
			if codecs != nil {
				how = codecs(media)
			}
			if how == Replace {
				f = append(f[:3:3], g[3:]...)
			} else if how == Append {
				for _, pt := range g[3:] {
					if !has(from[media], pt) {
						f = append(f, pt)
					}
				}
			}
			out = append(out, "m="+strings.Join(f, " "))
			continue
		case media < 0 && strings.HasPrefix(line, "o="):
			line = origin(line, relayed)
		case media < 0 && strings.HasPrefix(line, "c="):
			if session == "" {
				break // every media is refused: nothing to connect to
			}
			hadSession = true
			line = session
		case strings.HasPrefix(line, "c="):
			if to[media].Addr.IsValid() {
				line = connLine(to[media])
			}
		case strings.HasPrefix(line, "a=") && (isICE(line[2:]) || media >= 0 && isRTCP(line[2:])):
			continue
		case media >= 0 && how == Replace && formatOf(line) != "":
			continue
		}
		connect(line)
		out = append(out, line)
	}
	connect("")
	finish()
	return []byte(strings.Join(out, "\r\n") + "\r\n"), nil
}

func lines(b []byte) (out []string) {
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSuffix(l, "\r"); l != "" {
			out = append(out, l)
		}
	}
	return
}

// hasOwn reports whether the n-th media of a description has a "c=" of its own.
func hasOwn(b []byte, n int) bool {
	i := -1
	for _, l := range lines(b) {
		if strings.HasPrefix(l, "m=") {
			i++
		} else if i == n && strings.HasPrefix(l, "c=") {
			return true
		}
	}
	return false
}

func connLine(m Media) string {
	if m.Addr.Is4() {
		return "c=IN IP4 " + m.Addr.String()
	}
	return "c=IN IP6 " + m.Addr.String()
}

// origin gives an "o=" line the address of the server's (RFC 4566 §5.2).
func origin(line string, relayed []byte) string {
	f := strings.Fields(line)
	for _, l := range lines(relayed) {
		g := strings.Fields(l)
		if strings.HasPrefix(l, "o=") && len(f) == 6 && len(g) == 6 {
			copy(f[3:], g[3:])
			return strings.Join(f, " ")
		}
	}
	return line
}

// isRTCP: RFC 3605 §2.1, RFC 5761 §5.1.1.
func isRTCP(v string) bool { return strings.HasPrefix(v, "rtcp:") || v == "rtcp-mux" }

// isICE: RFC 8839 §5.
func isICE(v string) bool {
	name, _, _ := strings.Cut(v, ":")
	switch name {
	case "candidate", "remote-candidates", "ice-lite", "ice-mismatch", "ice-ufrag", "ice-pwd", "ice-pacing", "ice-options", "end-of-candidates":
		return true
	}
	return false
}

// hasKeys reports whether a description holds SDES keys (RFC 4568 §9.1).
func hasKeys(b []byte) bool {
	for _, l := range lines(b) {
		if strings.HasPrefix(l, "a=crypto:") {
			return true
		}
	}
	return false
}
