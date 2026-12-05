package sip

import "strings"

// DigestParams splits an Authorization, WWW-Authenticate or similar value into
// its scheme and its comma-separated parameters (RFC 3261 §25.1 credentials and
// challenge). parts is nil if the value cannot be read.
func DigestParams(v string) (scheme string, parts []string) {
	v = strings.TrimSpace(v)
	i := strings.IndexByte(v, ' ')
	if i < 0 {
		return v, nil
	}
	m := Message{Headers: []Header{{Name: "x", Value: v[i+1:]}}}
	parts, err := m.List("x")
	if err != nil {
		return "", nil
	}
	return v[:i], parts
}

func digestName(part string) string {
	n, _, _ := strings.Cut(part, "=")
	return strings.ToLower(strings.TrimSpace(n))
}

// DigestGet returns one parameter, without quotes, or "".
func DigestGet(v, name string) string {
	_, parts := DigestParams(v)
	for _, p := range parts {
		if digestName(p) == name {
			_, val, _ := strings.Cut(p, "=")
			return strings.Trim(strings.TrimSpace(val), `"`)
		}
	}
	return ""
}

// DigestWithout removes parameters. It returns "" if the value cannot be read,
// so that nothing secret can pass by accident.
func DigestWithout(v string, names ...string) string {
	scheme, parts := DigestParams(v)
	if parts == nil {
		return ""
	}
	var keep []string
	for _, p := range parts {
		drop := false
		for _, n := range names {
			drop = drop || digestName(p) == n
		}
		if !drop {
			keep = append(keep, p)
		}
	}
	return scheme + " " + strings.Join(keep, ", ")
}

// MapHeader rewrites every line of a header. An empty result removes the line.
func (m *Message) MapHeader(name string, f func(string) string) {
	var out []Header
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, name) {
			if h.Value = f(h.Value); h.Value == "" {
				continue
			}
		}
		out = append(out, h)
	}
	m.Headers = out
}
