package h248

import (
	"errors"
	"fmt"
	"strings"
)

// Node is one item of a text-encoded message (H.248.1 Annex B.2). Nearly
// every production has the same shape:
//
//	[O-][W-]Name [op value] [{ item, item, ... }]
//
// so a message is read as a tree of Nodes, and the meaning is given by the
// layer above (message.go). What this package does not interpret stays in
// the tree and is written back unchanged.
type Node struct {
	// Optional and Wildcard are the "O-" and "W-" command prefixes.
	Optional, Wildcard bool
	// Time is the TimeStamp before an observed event ("Time:Name").
	Time string
	Name string
	// Op is 0 (no value), '=', or one of INEQUAL's '>', '<', '#'.
	Op byte
	// Value is a VALUE, a TerminationID, an mId and so on, without quotes.
	Value  string
	Quoted bool
	// List is a value in brackets: Kind '[' a sub-list or termIDList,
	// ':' a range [a:b], '{' alternatives {a,b}. A quoted element keeps its
	// quotes.
	List []string
	Kind byte
	// Body are the items in braces; HasBody tells "X{}" from "X".
	Body    []*Node
	HasBody bool
	// Raw is the content of braces that are not items: the SDP of a Local or
	// Remote descriptor (octetString) or a digit map. RawEq is "DM={...}".
	Raw   string
	IsRaw bool
	RawEq bool
}

// Is reports whether the node's name is t.
func (n *Node) Is(t Token) bool { return n != nil && t.Is(n.Name) }

// Find returns the first child named t, or nil.
func (n *Node) Find(t Token) *Node {
	if n == nil {
		return nil
	}
	return find(n.Body, t)
}

func find(l []*Node, t Token) *Node {
	for _, c := range l {
		if c.Is(t) {
			return c
		}
	}
	return nil
}

// FindName returns the first child with this name (a package item such as
// "al/of"), case ignored, or nil.
func (n *Node) FindName(name string) *Node {
	if n == nil {
		return nil
	}
	for _, c := range n.Body {
		if strings.EqualFold(c.Name, name) {
			return c
		}
	}
	return nil
}

// ErrSyntax is wrapped by every parse error.
var ErrSyntax = errors.New("h248: syntax error")

type parser struct {
	b     []byte
	i     int
	depth int
}

// maxDepth bounds nesting. The deepest production of Annex B.2 is about a
// dozen levels (transaction, context, command, events, embed, signals,
// signal list, signal, parameter...); a peer nesting further is not
// speaking H.248, and a bound keeps hostile input from exhausting the stack.
const maxDepth = 32

func (p *parser) fail(format string, a ...any) error {
	return fmt.Errorf("%w at offset %d: %s", ErrSyntax, p.i, fmt.Sprintf(format, a...))
}

func (p *parser) eof() bool { return p.i >= len(p.b) }

func (p *parser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.b[p.i]
}

// lwsp skips LWSP: white space, line ends and comments (";" to the end of
// the line).
func (p *parser) lwsp() {
	for !p.eof() {
		switch p.b[p.i] {
		case ' ', '\t', '\r', '\n':
			p.i++
		case ';':
			for !p.eof() && p.b[p.i] != '\r' && p.b[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}

// safe reports whether c is a SafeChar or %x80-FF (Annex B.2 VALUE).
func safe(c byte) bool {
	switch {
	case c >= '0' && c <= '9', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= 0x80:
		return true
	}
	return strings.IndexByte(`+-&!_/'?@^`+"`"+`~*$\()%|.`, c) >= 0
}

func (p *parser) word() string {
	s := p.i
	for !p.eof() && safe(p.b[p.i]) {
		p.i++
	}
	return string(p.b[s:p.i])
}

func (p *parser) quoted() (string, error) {
	p.i++ // "
	s := p.i
	for !p.eof() && p.b[p.i] != '"' {
		p.i++
	}
	if p.eof() {
		return "", p.fail("unterminated quoted string")
	}
	v := string(p.b[s:p.i])
	p.i++
	return v, nil
}

// value reads a VALUE: a quoted string or SafeChars.
func (p *parser) value() (string, bool, error) {
	if p.peek() == '"' {
		v, err := p.quoted()
		return v, true, err
	}
	v := p.word()
	if v == "" {
		return "", false, p.fail("value expected")
	}
	return v, false, nil
}

// items reads comma-separated items up to a closing brace or, at the top,
// the end. Transactions at the top follow each other without commas
// (Annex B.2 transactionList).
func (p *parser) items(top bool) ([]*Node, error) {
	var l []*Node
	end := func() bool { return p.eof() || p.peek() == '}' }
	for {
		p.lwsp()
		if end() {
			if !top && p.eof() {
				return nil, p.fail("missing }")
			}
			return l, nil
		}
		if len(l) > 0 && !top {
			if p.peek() != ',' {
				return nil, p.fail("comma or } expected, got %q", p.peek())
			}
			p.i++
			p.lwsp()
			if end() {
				return nil, p.fail("item expected after comma")
			}
		}
		n, err := p.item()
		if err != nil {
			return nil, err
		}
		l = append(l, n)
	}
}

// Names whose value is an mId (Annex B.2 serviceChangeAddress and
// serviceChangeMgcId), which may contain ':', '<', '>', '[' and ']'.
func midValued(name string) bool {
	return ServiceChangeAddressToken.Is(name) || MgcIdToken.Is(name)
}

// Names whose braces hold a digit map, not items.
func digitMapBody(name string) bool { return DigitMapToken.Is(name) }

// Names whose braces hold an octetString (SDP).
func octetBody(name string) bool { return LocalToken.Is(name) || RemoteToken.Is(name) }

func (p *parser) item() (*Node, error) {
	if p.depth++; p.depth > maxDepth {
		return nil, p.fail("nested too deep")
	}
	defer func() { p.depth-- }()
	n := &Node{}
	if p.peek() == '"' { // the text of an errorDescriptor
		v, err := p.quoted()
		n.Value, n.Quoted = v, true
		return n, err
	}
	for {
		if len(p.b)-p.i > 2 && p.b[p.i+1] == '-' && (p.b[p.i+2] == '*' || p.b[p.i+2] == '$' || isAlpha(p.b[p.i+2])) {
			switch p.b[p.i] {
			case 'O', 'o':
				n.Optional = true
				p.i += 2
				continue
			case 'W', 'w':
				n.Wildcard = true
				p.i += 2
				continue
			}
		}
		break
	}
	n.Name = p.word()
	if n.Name == "" {
		return nil, p.fail("name expected, got %q", p.peek())
	}
	p.lwsp()
	if p.peek() == ':' { // Annex B.2 observedEvent: [TimeStamp LWSP COLON] LWSP pkgdName
		p.i++
		p.lwsp()
		n.Time, n.Name = n.Name, p.word()
		if n.Name == "" {
			return nil, p.fail("event name expected after time stamp")
		}
		p.lwsp()
	}
	switch c := p.peek(); c {
	case '=', '>', '<', '#':
		p.i++
		n.Op = c
		p.lwsp()
		if err := p.opValue(n); err != nil {
			return nil, err
		}
		p.lwsp()
	}
	if p.peek() == '{' {
		p.i++
		n.HasBody = true
		switch {
		case octetBody(n.Name):
			n.IsRaw = true
			n.Raw = p.octets()
		case digitMapBody(n.Name):
			n.IsRaw = true
			s := p.i
			for !p.eof() && p.b[p.i] != '}' {
				p.i++
			}
			n.Raw = strings.TrimSpace(string(p.b[s:p.i]))
		default:
			body, err := p.items(false)
			if err != nil {
				return nil, err
			}
			n.Body = body
		}
		if p.peek() != '}' {
			return nil, p.fail("missing } after %s", n.Name)
		}
		p.i++
	}
	return n, nil
}

func isAlpha(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

// octets reads an octetString up to the unescaped '}' and removes the "\}"
// escapes (Annex B.2: "Whenever "}" appears in SDP, it is escaped by "\"").
// White space after the opening brace is accepted and dropped (Annex B.2
// NOTE on Local/Remote), and so is white space before the closing one.
func (p *parser) octets() string {
	var sb strings.Builder
	for !p.eof() {
		c := p.b[p.i]
		if c == '}' {
			break
		}
		if c == '\\' && p.i+1 < len(p.b) && p.b[p.i+1] == '}' {
			c = '}'
			p.i++
		}
		sb.WriteByte(c)
		p.i++
	}
	return strings.TrimSpace(sb.String())
}

func (p *parser) opValue(n *Node) error {
	if n.Op == '=' && midValued(n.Name) {
		v, err := p.mid()
		n.Value = v
		return err
	}
	switch p.peek() {
	case '{':
		if n.Op != '=' {
			break
		}
		if digitMapBody(n.Name) { // eventDM / digitMapDescriptor: DM={digitMapValue}
			n.RawEq = true // the braces are read as the body
			return nil
		}
		p.i++
		return p.list(n, '{', '}')
	case '[':
		p.i++
		return p.list(n, '[', ']')
	}
	v, q, err := p.value()
	n.Value, n.Quoted = v, q
	return err
}

// list reads "a, b, c" or "a:b" (range, square brackets only) up to end.
func (p *parser) list(n *Node, kind, end byte) error {
	n.Kind = kind
	for {
		p.lwsp()
		v, q, err := p.value()
		if err != nil {
			return err
		}
		if q {
			v = `"` + v + `"`
		}
		n.List = append(n.List, v)
		p.lwsp()
		switch c := p.peek(); {
		case c == end:
			p.i++
			return nil
		case c == ',' && n.Kind != ':':
			p.i++
		case c == ':' && kind == '[' && len(n.List) == 1:
			n.Kind = ':'
			p.i++
		default:
			return p.fail("%q unexpected in list", c)
		}
	}
}

// mid reads an mId (Annex B.2): [address]:port, <domain>:port, MTP{hex} or
// a device name.
func (p *parser) mid() (string, error) {
	s := p.i
	switch p.peek() {
	case '[':
		for !p.eof() && p.b[p.i] != ']' {
			p.i++
		}
		if p.eof() {
			return "", p.fail("missing ] in address")
		}
		p.i++
	case '<':
		for !p.eof() && p.b[p.i] != '>' {
			p.i++
		}
		if p.eof() {
			return "", p.fail("missing > in domain name")
		}
		p.i++
	default:
		w := p.word()
		if MTPToken.Is(w) {
			p.lwsp()
			if p.peek() != '{' {
				return "", p.fail("{ expected after MTP")
			}
			p.i++
			p.lwsp()
			h := p.word()
			p.lwsp()
			if p.peek() != '}' {
				return "", p.fail("} expected after MTP address")
			}
			p.i++
			return "MTP{" + h + "}", nil
		}
		if w == "" {
			return "", p.fail("mId expected")
		}
		return w, nil // deviceName, or a bare portNumber in ServiceChangeAddress
	}
	if p.peek() == ':' {
		p.i++
		for !p.eof() && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
		}
	}
	return string(p.b[s:p.i]), nil
}
