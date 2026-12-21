package h248

import (
	"fmt"
	"strings"
)

// ErrEncode is wrapped by encoding errors: something that has no text form.
var ErrEncode = fmt.Errorf("h248: cannot encode")

type writer struct {
	sb  strings.Builder
	err error
}

func (w *writer) fail(format string, a ...any) {
	if w.err == nil {
		w.err = fmt.Errorf("%w: %s", ErrEncode, fmt.Sprintf(format, a...))
	}
}

func allSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		if !safe(s[i]) {
			return false
		}
	}
	return s != ""
}

// value writes a VALUE: SafeChars as they are, anything else quoted.
// Annex B.2: "there is no way to use the double quote character within a
// value".
func (w *writer) value(v string, quoted bool) {
	if !quoted && allSafe(v) {
		w.sb.WriteString(v)
		return
	}
	if strings.IndexByte(v, '"') >= 0 {
		w.fail("double quote in value %q", v)
	}
	w.sb.WriteByte('"')
	w.sb.WriteString(v)
	w.sb.WriteByte('"')
}

func (w *writer) nodes(l []*Node) {
	for i, n := range l {
		if i > 0 {
			w.sb.WriteByte(',')
		}
		w.node(n)
	}
}

func (w *writer) node(n *Node) {
	if n.Name == "" && n.Quoted { // error text
		w.value(n.Value, true)
		return
	}
	if n.Optional {
		w.sb.WriteString("O-")
	}
	if n.Wildcard {
		w.sb.WriteString("W-")
	}
	if n.Time != "" {
		if !allSafe(n.Time) {
			w.fail("time stamp %q", n.Time)
		}
		w.sb.WriteString(n.Time)
		w.sb.WriteByte(':')
	}
	if !allSafe(n.Name) {
		w.fail("name %q", n.Name)
	}
	w.sb.WriteString(n.Name)
	switch n.Op {
	case 0:
	case '=', '>', '<', '#':
		w.sb.WriteByte(n.Op)
		switch {
		case n.RawEq:
		case n.Kind != 0:
			w.list(n)
		case midValued(n.Name):
			if n.Value == "" || strings.ContainsAny(n.Value, " \t\r\n,{}\"") && !strings.HasPrefix(n.Value, "MTP{") {
				w.fail("mId %q", n.Value)
			}
			w.sb.WriteString(n.Value)
		default:
			w.value(n.Value, n.Quoted)
		}
	default:
		w.fail("operator %q", n.Op)
	}
	switch {
	case n.IsRaw:
		w.sb.WriteByte('{')
		if octetBody(n.Name) {
			// Annex B.2 octetString: "}" in SDP is escaped as "\}". SDP lines
			// end with a line end; the brace goes on a line of its own.
			w.sb.WriteByte('\n')
			w.sb.WriteString(strings.ReplaceAll(n.Raw, "}", `\}`))
			if !strings.HasSuffix(n.Raw, "\n") {
				w.sb.WriteByte('\n')
			}
		} else {
			if strings.IndexByte(n.Raw, '}') >= 0 {
				w.fail("} in digit map")
			}
			w.sb.WriteString(n.Raw)
		}
		w.sb.WriteByte('}')
	case n.HasBody || len(n.Body) > 0:
		w.sb.WriteByte('{')
		w.nodes(n.Body)
		w.sb.WriteByte('}')
	}
}

func (w *writer) list(n *Node) {
	open, sep, end := byte('['), byte(','), byte(']')
	switch n.Kind {
	case '{':
		open, end = '{', '}'
	case ':':
		sep = ':'
		if len(n.List) != 2 {
			w.fail("range of %d values", len(n.List))
		}
	}
	if len(n.List) == 0 {
		w.fail("empty list")
	}
	w.sb.WriteByte(open)
	for i, v := range n.List {
		if i > 0 {
			w.sb.WriteByte(sep)
		}
		if q, ok := strings.CutPrefix(v, `"`); ok && strings.HasSuffix(q, `"`) {
			w.value(q[:len(q)-1], true)
		} else {
			w.value(v, false)
		}
	}
	w.sb.WriteByte(end)
}
