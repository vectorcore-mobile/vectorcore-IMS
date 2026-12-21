// Package h248 reads and writes H.248 (MEGACO) messages in the text encoding
// of ITU-T H.248.1 Annex B, as profiled for the Mn interface between an MGCF
// and an IM-MGW by 3GPP TS 29.332 (Annex A: H.248.1 version 2, text and
// binary both optional, short and long tokens both accepted).
//
// A message is read into Transactions, Actions and Commands; descriptors stay
// a tree of Nodes (node.go) for the layer that knows the packages.
//
// OPEN, not built: the binary encoding (Annex A, ASN.1 BER). TS 29.332
// table A.9/1 makes both encodings optional; text comes first because a
// gateway that speaks it can be read in logs and captures.
package h248

import (
	"fmt"
	"strconv"
	"strings"
)

// Message is a megacoMessage (Annex B.2).
type Message struct {
	// Auth is an authenticationHeader as written, without "AU=" (§10.1).
	Auth    string
	Version int
	// MID identifies the sender: [address]:port, <domain>:port, MTP{...} or a
	// device name (Annex B.2 mId), as written.
	MID string
	// Error is a message-level errorDescriptor; then there are no
	// transactions (Annex B.2 messageBody).
	Error        *Error
	Transactions []*Transaction
}

// Kind of a transaction item (Annex B.2 transactionList).
type Kind int

const (
	Request Kind = iota + 1
	Reply
	Pending
	ResponseAck
	SegmentReply
)

func (k Kind) String() string {
	switch k {
	case Request:
		return TransToken.Long
	case Reply:
		return ReplyToken.Long
	case Pending:
		return PendingToken.Long
	case ResponseAck:
		return ResponseAckToken.Long
	case SegmentReply:
		return MessageSegmentToken.Long
	}
	return "Kind(" + strconv.Itoa(int(k)) + ")"
}

// Transaction is one item of a transactionList.
type Transaction struct {
	Kind Kind
	ID   uint32
	// Segment is "n" or "n/END" after a Reply or Segment id (§8.1.1, version
	// 3); TS 29.332 table A.12/2 has no segmentation, so it is kept, not used.
	Segment string
	// ImmAck is ImmAckRequired in a Reply (§8.2.3).
	ImmAck bool
	// Error is a transaction-level errorDescriptor in a Reply.
	Error   *Error
	Actions []*Action
	// Acks are the ranges of a TransactionResponseAck (first, last).
	Acks [][2]uint32
}

// ContextID is a context identifier. §A.1 gives the special ones their
// numbers; the text encoding writes them "-", "$" and "*" (Annex B.2).
type ContextID uint32

const (
	NullContext ContextID = 0          // "-"
	Choose      ContextID = 0xFFFFFFFE // "$"
	All         ContextID = 0xFFFFFFFF // "*"
)

func (c ContextID) String() string {
	switch c {
	case NullContext:
		return "-"
	case Choose:
		return "$"
	case All:
		return "*"
	}
	return strconv.FormatUint(uint64(c), 10)
}

func parseContext(s string) (ContextID, error) {
	switch s {
	case "-":
		return NullContext, nil
	case "$":
		return Choose, nil
	case "*":
		return All, nil
	}
	v, err := parseUint32(s)
	// Annex B.2: "The values 0x0, 0xFFFFFFFE and 0xFFFFFFFF are reserved."
	if err != nil || v == 0 || v >= uint32(Choose) {
		return 0, fmt.Errorf("%w: context id %q", ErrSyntax, s)
	}
	return ContextID(v), nil
}

// Action is an actionRequest or actionReply: what is done in one context.
type Action struct {
	Context ContextID
	// Props are context properties and audits: Topology, Priority,
	// Emergency, IEPSCall, ContextAttr, ContextAudit.
	Props    []*Node
	Commands []*Command
	// Error is the errorDescriptor of an actionReply (§8.2.2).
	Error *Error
}

// Command is a commandRequest or commandReply.
type Command struct {
	// Type is Add, Move, Modify, Subtract, AuditValue, AuditCapability,
	// Notify or ServiceChange.
	Type               Token
	Optional, Wildcard bool
	// Terms are the TerminationIDs ("ROOT", "$", "*" or a name).
	Terms []string
	// Desc are the descriptors in the command's braces.
	Desc []*Node
}

// Error is an errorDescriptor: a code (§14 and the packages) and text.
type Error struct {
	Code int
	Text string
}

func (e *Error) Error() string { return fmt.Sprintf("h248 error %d %s", e.Code, e.Text) }

var commands = []Token{AddToken, MoveToken, ModifyToken, SubtractToken, AuditValueToken, AuditCapToken, NotifyToken, ServiceChangeToken}

func commandToken(name string) (Token, bool) {
	for _, t := range commands {
		if t.Is(name) {
			return t, true
		}
	}
	return Token{}, false
}

func parseUint32(s string) (uint32, error) {
	// Annex B.2 UINT32 = 1*10(DIGIT); no sign, no hex.
	if s == "" || len(s) > 10 || strings.TrimLeft(s, "0123456789") != "" {
		return 0, fmt.Errorf("%w: %q is not a UINT32", ErrSyntax, s)
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %q is not a UINT32", ErrSyntax, s)
	}
	return uint32(v), nil
}

// Parse reads a text-encoded message.
func Parse(b []byte) (*Message, error) {
	p := &parser{b: b}
	m := &Message{}
	p.lwsp()
	w := p.word()
	if AuthToken.Is(w) {
		// Annex B.2 authenticationHeader: AU=spi:seq:data SEP.
		p.lwsp()
		if p.peek() != '=' {
			return nil, p.fail("= expected after %s", w)
		}
		p.i++
		p.lwsp()
		s := p.i
		for !p.eof() && (safe(p.b[p.i]) || p.b[p.i] == ':') {
			p.i++
		}
		m.Auth = string(p.b[s:p.i])
		p.lwsp()
		w = p.word()
	}
	tok, ver, ok := strings.Cut(w, "/")
	if !ok || !MegacopToken.Is(tok) || len(ver) < 1 || len(ver) > 2 || strings.TrimLeft(ver, "0123456789") != "" {
		return nil, p.fail("message must start with MEGACO/version, got %q", w)
	}
	m.Version, _ = strconv.Atoi(ver)
	if err := p.sep(); err != nil {
		return nil, err
	}
	mid, err := p.mid()
	if err != nil {
		return nil, err
	}
	m.MID = mid
	if err := p.sep(); err != nil {
		return nil, err
	}
	items, err := p.items(true)
	if err != nil {
		return nil, err
	}
	if !p.eof() {
		return nil, p.fail("unexpected %q", p.peek())
	}
	if len(items) == 0 {
		return nil, p.fail("message without transactions")
	}
	if len(items) == 1 && items[0].Is(ErrorToken) {
		m.Error, err = parseError(items[0])
		return m, err
	}
	for _, n := range items {
		t, err := parseTransaction(n)
		if err != nil {
			return nil, err
		}
		m.Transactions = append(m.Transactions, t)
	}
	return m, nil
}

// sep is Annex B.2 SEP: at least one space, line end or comment.
func (p *parser) sep() error {
	s := p.i
	p.lwsp()
	if p.i == s {
		return p.fail("white space expected")
	}
	return nil
}

func parseError(n *Node) (*Error, error) {
	// Annex B.2 errorDescriptor = ErrorToken EQUAL ErrorCode LBRKT [quotedString] RBRKT
	if n.Op != '=' || len(n.Value) > 4 || n.Quoted {
		return nil, fmt.Errorf("%w: error descriptor %s", ErrSyntax, n.Value)
	}
	code, err := strconv.Atoi(n.Value)
	if err != nil || code < 0 {
		return nil, fmt.Errorf("%w: error code %q", ErrSyntax, n.Value)
	}
	e := &Error{Code: code}
	switch len(n.Body) {
	case 0:
	case 1:
		if n.Body[0].Name != "" {
			return nil, fmt.Errorf("%w: error text must be quoted", ErrSyntax)
		}
		e.Text = n.Body[0].Value
	default:
		return nil, fmt.Errorf("%w: error descriptor with %d items", ErrSyntax, len(n.Body))
	}
	return e, nil
}

func parseTransaction(n *Node) (*Transaction, error) {
	t := &Transaction{}
	bad := func(why string) error { return fmt.Errorf("%w: %s %s: %s", ErrSyntax, n.Name, n.Value, why) }
	idOf := func(v string) error {
		id, seg, _ := strings.Cut(v, "/")
		var err error
		t.ID, err = parseUint32(id)
		t.Segment = seg
		return err
	}
	switch {
	case TransToken.Is(n.Name):
		t.Kind = Request
	case ReplyToken.Is(n.Name):
		t.Kind = Reply
	case PendingToken.Is(n.Name):
		t.Kind = Pending
	case ResponseAckToken.Is(n.Name):
		t.Kind = ResponseAck
		if n.Op != 0 || len(n.Body) == 0 {
			return nil, bad("acknowledgement list expected")
		}
		for _, a := range n.Body {
			first, last, rng := strings.Cut(a.Name, "-")
			f, err1 := parseUint32(first)
			l := f
			var err2 error
			if rng {
				l, err2 = parseUint32(last)
			}
			if err1 != nil || err2 != nil || a.Op != 0 || a.HasBody || l < f {
				return nil, bad("bad acknowledgement " + a.Name)
			}
			t.Acks = append(t.Acks, [2]uint32{f, l})
		}
		return t, nil
	case MessageSegmentToken.Is(n.Name):
		t.Kind = SegmentReply
		if n.Op != '=' || n.HasBody {
			return nil, bad("segment reply")
		}
		return t, idOf(n.Value)
	default:
		return nil, bad("not a transaction")
	}
	if n.Op != '=' || n.Quoted || n.Kind != 0 || !n.HasBody {
		return nil, bad("id and braces expected")
	}
	if err := idOf(n.Value); err != nil {
		return nil, err
	}
	if t.Segment != "" && t.Kind != Reply {
		return nil, bad("segment number on a " + t.Kind.String())
	}
	body := n.Body
	switch t.Kind {
	case Pending:
		if len(body) != 0 {
			return nil, bad("pending has no content")
		}
		return t, nil
	case Reply:
		if len(body) > 0 && body[0].Is(ImmAckRequiredToken) && body[0].Op == 0 && !body[0].HasBody {
			t.ImmAck = true
			body = body[1:]
		}
		if len(body) == 1 && body[0].Is(ErrorToken) {
			e, err := parseError(body[0])
			t.Error = e
			return t, err
		}
	}
	if len(body) == 0 {
		return nil, bad("no actions")
	}
	for _, c := range body {
		a, err := parseAction(c, t.Kind == Reply)
		if err != nil {
			return nil, err
		}
		t.Actions = append(t.Actions, a)
	}
	return t, nil
}

func parseAction(n *Node, reply bool) (*Action, error) {
	if !n.Is(CtxToken) || n.Op != '=' || n.Quoted || n.Kind != 0 {
		return nil, fmt.Errorf("%w: Context expected, got %s", ErrSyntax, n.Name)
	}
	id, err := parseContext(n.Value)
	if err != nil {
		return nil, err
	}
	a := &Action{Context: id}
	// Annex B.2: an actionRequest has braces with something in them; an
	// actionReply may have none.
	if !reply && len(n.Body) == 0 {
		return nil, fmt.Errorf("%w: empty context %s", ErrSyntax, n.Value)
	}
	for _, c := range n.Body {
		if c.Is(ErrorToken) {
			if !reply || a.Error != nil {
				return nil, fmt.Errorf("%w: error descriptor in context %s", ErrSyntax, n.Value)
			}
			if a.Error, err = parseError(c); err != nil {
				return nil, err
			}
			continue
		}
		if a.Error != nil {
			return nil, fmt.Errorf("%w: items after the error in context %s", ErrSyntax, n.Value)
		}
		typ, ok := commandToken(c.Name)
		if !ok {
			if c.Optional || c.Wildcard || len(a.Commands) > 0 {
				return nil, fmt.Errorf("%w: %s is not a command", ErrSyntax, c.Name)
			}
			a.Props = append(a.Props, c)
			continue
		}
		cmd, err := parseCommand(c, typ)
		if err != nil {
			return nil, err
		}
		a.Commands = append(a.Commands, cmd)
	}
	return a, nil
}

func parseCommand(n *Node, typ Token) (*Command, error) {
	c := &Command{Type: typ, Optional: n.Optional, Wildcard: n.Wildcard, Desc: n.Body}
	if n.Op != '=' || n.Quoted {
		return nil, fmt.Errorf("%w: %s without termination", ErrSyntax, typ)
	}
	switch n.Kind {
	case 0:
		c.Terms = []string{n.Value}
	case '[':
		if len(n.List) < 2 { // Annex B.2 termIDList: LSBRKT TerminationID 1*(COMMA TerminationID) RSBRKT
			return nil, fmt.Errorf("%w: %s: a list of one termination", ErrSyntax, typ)
		}
		c.Terms = n.List
	default:
		return nil, fmt.Errorf("%w: %s: bad termination list", ErrSyntax, typ)
	}
	for _, t := range c.Terms {
		if !terminationID(t) {
			return nil, fmt.Errorf("%w: %s: termination %q", ErrSyntax, typ, t)
		}
	}
	return c, nil
}

// terminationID checks Annex B.2 TerminationID = "ROOT" / pathNAME / "$" / "*"
// loosely: no quotes, at most 64 characters ("Total length of pathNAME must
// not exceed 64 chars"). In an audit reply "Context" may stand here
// (contextTerminationAudit) and is accepted too.
func terminationID(s string) bool {
	return s != "" && len(s) <= 64 && !strings.HasPrefix(s, `"`)
}

// Encode writes a message in the text encoding with long tokens.
func Encode(m *Message) ([]byte, error) {
	w := &writer{}
	if m.Auth != "" {
		w.sb.WriteString(AuthToken.Long + "=" + m.Auth + "\n")
	}
	if m.Version < 1 || m.Version > 99 {
		w.fail("version %d", m.Version)
	}
	if m.MID == "" || strings.ContainsAny(m.MID, " \t\r\n") {
		w.fail("mId %q", m.MID)
	}
	fmt.Fprintf(&w.sb, "%s/%d %s\n", MegacopToken.Long, m.Version, m.MID)
	switch {
	case m.Error != nil && len(m.Transactions) > 0:
		w.fail("message error with transactions")
	case m.Error != nil:
		w.node(errorNode(m.Error))
	case len(m.Transactions) == 0:
		w.fail("no transactions")
	}
	for i, t := range m.Transactions {
		// Annex B.2 transactionList has no separator; a line end is LWSP after
		// a "}", but nothing may follow a segmentReply's segment number.
		if i > 0 {
			if m.Transactions[i-1].Kind == SegmentReply {
				w.fail("segment reply followed by another transaction")
			}
			w.sb.WriteByte('\n')
		}
		w.node(transactionNode(t, w))
	}
	if w.err != nil {
		return nil, w.err
	}
	return []byte(w.sb.String()), nil
}

func errorNode(e *Error) *Node {
	n := &Node{Name: ErrorToken.Long, Op: '=', Value: strconv.Itoa(e.Code), HasBody: true}
	if e.Text != "" {
		n.Body = []*Node{{Value: e.Text, Quoted: true}}
	}
	return n
}

func transactionNode(t *Transaction, w *writer) *Node {
	id := strconv.FormatUint(uint64(t.ID), 10)
	if t.Segment != "" {
		id += "/" + t.Segment
	}
	n := &Node{Name: t.Kind.String(), Op: '=', Value: id, HasBody: true}
	switch t.Kind {
	case Pending:
		return n
	case SegmentReply:
		n.HasBody = false
		return n
	case ResponseAck:
		n.Op, n.Value = 0, ""
		if len(t.Acks) == 0 {
			w.fail("acknowledgement without ranges")
		}
		for _, a := range t.Acks {
			v := strconv.FormatUint(uint64(a[0]), 10)
			if a[1] != a[0] {
				v += "-" + strconv.FormatUint(uint64(a[1]), 10)
			}
			n.Body = append(n.Body, &Node{Name: v})
		}
		return n
	case Request, Reply:
	default:
		w.fail("transaction kind %d", t.Kind)
		return n
	}
	if t.ImmAck {
		n.Body = append(n.Body, &Node{Name: ImmAckRequiredToken.Long})
	}
	if t.Error != nil {
		n.Body = append(n.Body, errorNode(t.Error))
		return n
	}
	if len(t.Actions) == 0 {
		w.fail("transaction %d without actions", t.ID)
	}
	for _, a := range t.Actions {
		c := &Node{Name: CtxToken.Long, Op: '=', Value: a.Context.String(), HasBody: len(a.Props)+len(a.Commands) > 0 || a.Error != nil}
		c.Body = append(c.Body, a.Props...)
		for _, cmd := range a.Commands {
			x := &Node{Name: cmd.Type.Long, Op: '=', Optional: cmd.Optional, Wildcard: cmd.Wildcard, Body: cmd.Desc}
			switch len(cmd.Terms) {
			case 0:
				w.fail("%s without termination", cmd.Type)
			case 1:
				x.Value = cmd.Terms[0]
			default:
				x.List, x.Kind = cmd.Terms, '['
			}
			c.Body = append(c.Body, x)
		}
		if a.Error != nil {
			c.Body = append(c.Body, errorNode(a.Error))
		}
		n.Body = append(n.Body, c)
	}
	return n
}
