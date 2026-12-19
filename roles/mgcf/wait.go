package mgcf

import (
	"net/netip"
	"strconv"
	"strings"

	"vectorcore-ims/internal/sdp"
)

// Waiting for the caller's preconditions (RFC 3312; TS 29.163 §7.2.3.1.1,
// figure 4: "the I-MGCF shall delay sending the IAM until the SIP
// preconditions are met"). The MGCF answers the caller's offer itself with
// the address of the media server, so the trunk is only called when the
// caller is ready. TS 29.235 §7.2.3 passes them on instead, which needs a
// trunk that knows them; Yate does not.

type qos struct {
	curr, des map[string]string // by "local", "remote" or "e2e": a direction
}

func qosOf(m sdp.Media) qos {
	q := qos{map[string]string{}, map[string]string{}}
	for _, l := range m.Lines {
		if v, ok := strings.CutPrefix(l, "a=curr:qos "); ok {
			if f := strings.Fields(v); len(f) == 2 {
				q.curr[f[0]] = f[1]
			}
		} else if v, ok := strings.CutPrefix(l, "a=des:qos "); ok {
			if f := strings.Fields(v); len(f) == 3 && (f[0] == "mandatory" || f[0] == "optional") {
				q.des[f[1]] = f[2]
			}
		}
	}
	return q
}

// ready reports whether every stream in use has the sender's own resources
// (RFC 3312 §5: the current status is at least the desired one).
func ready(list []sdp.Media) bool {
	for _, m := range list {
		if m.Port == 0 {
			continue
		}
		q := qosOf(m)
		for _, seg := range []string{"local", "e2e"} {
			want, have := q.des[seg], q.curr[seg]
			if want != "" && want != "none" && have != want && have != "sendrecv" {
				return false
			}
		}
	}
	return true
}

// asks reports whether an offer has preconditions at all.
func asks(list []sdp.Media) bool {
	for _, m := range list {
		if m.Port != 0 && len(qosOf(m).des) > 0 {
			return true
		}
	}
	return false
}

func audio(list []sdp.Media) int {
	for i, m := range list {
		if m.Type == "audio" && m.Port != 0 && len(m.Formats()) > 0 {
			return i
		}
	}
	return -1
}

// choose is the one speech codec of the call with the caller: the first it
// offers that the media server is configured for, else its first.
func choose(m sdp.Media, known ...[]string) (sdp.Format, bool) {
	var first sdp.Format
	found := false
	for _, f := range m.Formats() {
		if !f.Speech() {
			continue
		}
		for _, list := range known {
			for _, n := range list {
				if strings.EqualFold(n, f.Name) {
					return f, true
				}
			}
		}
		if !found {
			first, found = f, true
		}
	}
	return first, found
}

// only keeps one audio stream with that codec and tones at its clock rate;
// the other streams get port 0 (RFC 3264 §6) and preconditions go.
func only(desc []byte, at int, codec sdp.Format) ([]byte, error) {
	out, err := sdp.Strip(desc, func(i int, f sdp.Format) bool {
		tone := strings.EqualFold(f.Name, "telephone-event") && f.Rate == codec.Rate
		return i == at && f.PT != codec.PT && !tone
	})
	if err != nil {
		return nil, err
	}
	media := -1
	return edit(out, func(l string) (string, bool) {
		if strings.HasPrefix(l, "m=") {
			if media++; media != at {
				return withPort(l, 0), true
			}
		}
		return l, !isQoS(l)
	}), nil
}

// stand is the answer in place of the trunk, which is not called yet: the
// offer with one codec, at the trunk's address. Port 9 (discard) is never
// used for media: the trunk's real answer replaces it before the call is
// answered.
func stand(offer []byte, at int, trunk netip.Addr) []byte {
	media := -1
	conn := "c=IN IP4 " + trunk.String()
	if !trunk.Is4() {
		conn = "c=IN IP6 " + trunk.String()
	}
	session := false
	return edit(offer, func(l string) (string, bool) {
		switch {
		case strings.HasPrefix(l, "o="):
			return "o=- 1 1 " + conn[2:], true
		case strings.HasPrefix(l, "m="):
			media++
			if media == at {
				l = withPort(l, 9)
			}
			if !session && media == 0 {
				return conn + "\r\n" + l, true // RFC 4566 §5: c= before the first m=
			}
			return l, true
		case strings.HasPrefix(l, "c="):
			if media < 0 {
				session = true
				return conn, true
			}
			return l, false
		case l == "a=sendonly": // RFC 3264 §6.1
			return "a=recvonly", true
		case l == "a=recvonly":
			return "a=sendonly", true
		}
		for _, p := range []string{"a=rtcp:", "a=candidate:", "a=ice-", "a=ssrc"} {
			if strings.HasPrefix(l, p) {
				return l, false
			}
		}
		return l, true
	})
}

// confirm adds our side of the preconditions to an answer (RFC 3312 §5.1,
// §6): our resources are there; the caller's are as it says, and we ask to be
// told when they are. version makes each description newer (RFC 3264 §8).
func confirm(answer []byte, at int, offer sdp.Media, version int) []byte {
	q := qosOf(offer)
	have := q.curr["local"]
	if have == "" {
		have = "none"
	}
	lines := "a=curr:qos local sendrecv\r\na=curr:qos remote " + have +
		"\r\na=des:qos mandatory local sendrecv\r\na=des:qos mandatory remote sendrecv"
	if have != "sendrecv" {
		lines += "\r\na=conf:qos remote sendrecv"
	}
	media := -1
	out := edit(answer, func(l string) (string, bool) {
		if strings.HasPrefix(l, "m=") {
			if media++; media == at+1 {
				return lines + "\r\n" + l, true
			}
		}
		if f := strings.Fields(l); strings.HasPrefix(l, "o=") && len(f) == 6 {
			f[2] = strconv.Itoa(version)
			return strings.Join(f, " "), true
		}
		return l, !isQoS(l)
	})
	if media == at {
		out = append(out, lines+"\r\n"...)
	}
	return out
}

// portOfAudio and its address: where the caller was told to send.
func placeOf(desc []byte, at int) netip.AddrPort {
	list, err := sdp.Parse(desc)
	if err != nil || at >= len(list) {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(list[at].Addr, list[at].Port)
}

func isQoS(l string) bool {
	return strings.HasPrefix(l, "a=curr:") || strings.HasPrefix(l, "a=des:") || strings.HasPrefix(l, "a=conf:")
}

func withPort(l string, port int) string {
	f := strings.Fields(l)
	if len(f) > 1 {
		f[1] = strconv.Itoa(port)
	}
	return strings.Join(f, " ")
}

// edit runs f on every line; f gives the new line and whether it stays.
func edit(desc []byte, f func(string) (string, bool)) []byte {
	var out strings.Builder
	for _, l := range strings.Split(string(desc), "\n") {
		if l = strings.TrimSuffix(l, "\r"); l == "" {
			continue
		}
		if v, ok := f(l); ok {
			out.WriteString(v + "\r\n")
		}
	}
	return []byte(out.String())
}
