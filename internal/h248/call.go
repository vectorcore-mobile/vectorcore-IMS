package h248

import "fmt"

// Call-related commands (H.248.1 §7.2.1 Add, §7.2.2 Modify, §7.2.3
// Subtract) and the descriptors TS 29.332 uses in them: one stream, its
// LocalControl Mode (through-connection, H.248.1 §7.1.7), and the Local and
// Remote descriptors (§7.1.8), SDP in the text encoding (Annex B.2,
// octetString).

// Stream is what a command sets of a termination's stream 1. Zero values
// are left out: a nil Mode or SDP is not changed.
type Stream struct {
	Mode          *Token // SendonlyToken, RecvonlyToken, SendrecvToken, InactiveToken
	Local, Remote []byte // SDP
}

// MediaDescriptor encodes s as Media{Stream=1{...}} (H.248.1 §7.1.4).
func MediaDescriptor(s Stream) *Node {
	st := &Node{Name: StreamToken.Long, Op: '=', Value: "1", HasBody: true}
	if s.Mode != nil {
		st.Body = append(st.Body, &Node{Name: LocalControlToken.Long, HasBody: true, Body: []*Node{prop(ModeToken, s.Mode.Long)}})
	}
	if s.Local != nil {
		st.Body = append(st.Body, &Node{Name: LocalToken.Long, Raw: string(s.Local), IsRaw: true})
	}
	if s.Remote != nil {
		st.Body = append(st.Body, &Node{Name: RemoteToken.Long, Raw: string(s.Remote), IsRaw: true})
	}
	return &Node{Name: MediaToken.Long, HasBody: true, Body: []*Node{st}}
}

// SignalsDescriptor encodes Signals{...} with signals such as "cg/rt"
// (H.248.1 §7.1.11). With none it is empty: every signal stops.
func SignalsDescriptor(names ...string) *Node {
	n := &Node{Name: SignalsToken.Long, HasBody: true}
	for _, s := range names {
		n.Body = append(n.Body, &Node{Name: s})
	}
	return n
}

// AddCommand is Add (H.248.1 §7.2.1); term "$" asks the gateway to choose.
func AddCommand(term string, desc ...*Node) *Command {
	return &Command{Type: AddToken, Terms: []string{term}, Desc: desc}
}

// ModifyCommand is Modify (§7.2.2).
func ModifyCommand(term string, desc ...*Node) *Command {
	return &Command{Type: ModifyToken, Terms: []string{term}, Desc: desc}
}

// SubtractCommand is Subtract (§7.2.3); term "*" takes every termination
// out, which deletes the context (§6.1.1).
func SubtractCommand(term string) *Command {
	return &Command{Type: SubtractToken, Wildcard: term == "*", Terms: []string{term}}
}

// Local returns the Local descriptor's SDP of a command reply, as the
// gateway filled it in, or nil.
func (c *Command) Local() []byte {
	for _, d := range c.Desc {
		if !d.Is(MediaToken) {
			continue
		}
		if l := localIn(d); l != nil {
			return l
		}
		for _, st := range d.Body {
			if st.Is(StreamToken) {
				if l := localIn(st); l != nil {
					return l
				}
			}
		}
	}
	return nil
}

func localIn(n *Node) []byte {
	if l := n.Find(LocalToken); l != nil && l.IsRaw {
		return []byte(l.Raw)
	}
	return nil
}

// OneAction is the one action reply to a request of one action: its context
// and commands, or the error of the action or of the transaction.
func OneAction(t *Transaction) (*Action, error) {
	if t.Error != nil {
		return nil, t.Error
	}
	if len(t.Actions) != 1 {
		return nil, &Error{Code: 400, Text: fmt.Sprintf("reply has %d actions", len(t.Actions))}
	}
	a := t.Actions[0]
	if a.Error != nil {
		return nil, a.Error
	}
	return a, nil
}
