package sdp

import "strings"

// Codecs says whose codecs Merge uses for a media.
type Codecs int

const (
	Keep    Codecs = iota // those of the original
	Append                // and those the server added, at the end
	Replace               // those of the server
)

// Format is one codec of an RTP media.
type Format struct {
	PT   string // payload type
	Name string // encoding name, "" if not known
	Rate string // clock rate
}

// Speech reports whether the format carries sound by itself.
func (f Format) Speech() bool {
	// RFC 4733 §2.4 and RFC 3389 — tones and comfort noise go along with a codec.
	return f.Name != "" && !strings.EqualFold(f.Name, "telephone-event") && !strings.EqualFold(f.Name, "CN")
}

// Same compares encoding names (RFC 4855 §3: case does not matter) and rates.
func (f Format) Same(g Format) bool { return strings.EqualFold(f.Name, g.Name) && f.Rate == g.Rate }

// static is RFC 3551 §6 for types that are in use without "a=rtpmap".
var static = map[string][2]string{"0": {"PCMU", "8000"}, "3": {"GSM", "8000"}, "4": {"G723", "8000"}, "8": {"PCMA", "8000"},
	"9": {"G722", "8000"}, "13": {"CN", "8000"}, "18": {"G729", "8000"}}

// Formats returns the codecs of an RTP media, in order.
func (m Media) Formats() []Format {
	var out []Format
	f := strings.Fields(m.Line)
	if strings.HasPrefix(m.Line, "m= ") {
		f = f[1:]
	}
	if len(f) < 4 || !strings.Contains(strings.ToUpper(m.Proto), "RTP/") {
		return nil
	}
	names := map[string][2]string{}
	for _, l := range m.Lines {
		if v, ok := strings.CutPrefix(l, "a=rtpmap:"); ok {
			pt, v, _ := strings.Cut(v, " ")
			name, rest, _ := strings.Cut(strings.TrimSpace(v), "/")
			rate, _, _ := strings.Cut(rest, "/")
			names[pt] = [2]string{name, rate}
		}
	}
	for _, pt := range f[3:] {
		n, ok := names[pt]
		if !ok {
			n = static[pt]
		}
		out = append(out, Format{pt, n[0], n[1]})
	}
	return out
}

func has(m Media, pt string) bool {
	for _, f := range m.Formats() {
		if f.PT == pt {
			return true
		}
	}
	return false
}

// formatOf returns the payload type an attribute line belongs to, or "".
// RFC 4566 §6, RFC 4585 §4.2.
func formatOf(line string) string {
	for _, p := range []string{"a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"} {
		if v, ok := strings.CutPrefix(line, p); ok {
			pt, _, _ := strings.Cut(v, " ")
			if pt == "*" {
				return ""
			}
			return pt
		}
	}
	return ""
}

// Strip removes codecs from a description. A media keeps all if none would be left.
func Strip(b []byte, drop func(media int, f Format) bool) ([]byte, error) {
	list, err := Parse(b)
	if err != nil {
		return nil, err
	}
	gone := make([]map[string]bool, len(list))
	for i, m := range list {
		gone[i] = map[string]bool{}
		all := m.Formats()
		for _, f := range all {
			if drop(i, f) {
				gone[i][f.PT] = true
			}
		}
		if len(gone[i]) == len(all) {
			clear(gone[i])
		}
	}
	var out []string
	media := -1
	for _, line := range lines(b) {
		if strings.HasPrefix(line, "m=") {
			media++
			if len(gone[media]) > 0 {
				f := strings.Fields(line[2:])
				keep := f[:3:3]
				for _, pt := range f[3:] {
					if !gone[media][pt] {
						keep = append(keep, pt)
					}
				}
				line = "m=" + strings.Join(keep, " ")
			}
		} else if media >= 0 && gone[media][formatOf(line)] {
			continue
		}
		out = append(out, line)
	}
	return []byte(strings.Join(out, "\r\n") + "\r\n"), nil
}
