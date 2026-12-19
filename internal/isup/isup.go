// Package isup reads and writes ISDN User Part messages (ITU-T Q.763 12/1999),
// from the message type code on. The routing label and the circuit
// identification code are not part of it: SIP-I leaves them out (RFC 3204 §3.1)
// and in SS7 they belong to the layer below.
//
// The ITU variant follows Q.763. The ANSI variant (ATIS-1000113, earlier
// T1.113) is for lab use only: we do not have that standard. See ansi in
// tables.go.
package isup

import (
	"errors"
	"fmt"
)

// Variant is the national or international form of ISUP.
type Variant uint8

const (
	ITU  Variant = iota // ITU-T Q.763
	ANSI                // ATIS-1000113; OPEN: not checked against the standard
)

func (v Variant) String() string {
	switch v {
	case ITU:
		return "ITU"
	case ANSI:
		return "ANSI"
	}
	return fmt.Sprintf("Variant(%d)", uint8(v))
}

var (
	// ErrFormat is a message format error: Q.764 §2.9.5, the message is discarded.
	ErrFormat = errors.New("isup: message format error")
	// ErrUnrecognized is a message type with no format known for the variant.
	// Decode still returns its type and content, for the confusion message or
	// for passing it on (Q.764 §2.9.5.3.1).
	ErrUnrecognized = errors.New("isup: unrecognized message type")
	// ErrEncode is a message that cannot be written in the variant's format.
	ErrEncode = errors.New("isup: cannot encode")
)

// Message is one ISUP message.
type Message struct {
	Type Type
	// Params has the mandatory parameters first, in the order of the message's
	// table, then the optional ones in the order received. Encode needs the
	// mandatory ones to be present but not to be in order.
	Params []Param
	// Raw is the content after the message type of an unrecognized message.
	Raw []byte
}

// Param is a parameter: its name code and its content, without the length.
type Param struct {
	Code  Code
	Value []byte
}

// Get returns the content of the first parameter with the code.
func (m *Message) Get(c Code) ([]byte, bool) {
	for _, p := range m.Params {
		if p.Code == c {
			return p.Value, true
		}
	}
	return nil, false
}

// Set replaces the first parameter with the code, or adds one at the end.
func (m *Message) Set(c Code, value []byte) {
	for i := range m.Params {
		if m.Params[i].Code == c {
			m.Params[i].Value = value
			return
		}
	}
	m.Add(c, value)
}

// Add adds a parameter at the end, for those that may be repeated (Q.763
// tables 21 to 53, "this parameter may be repeated").
func (m *Message) Add(c Code, value []byte) {
	m.Params = append(m.Params, Param{c, value})
}

// Del removes every parameter with the code.
func (m *Message) Del(c Code) {
	var keep []Param
	for _, p := range m.Params {
		if p.Code != c {
			keep = append(keep, p)
		}
	}
	m.Params = keep
}

// Decode reads a message that starts with the message type code. The result
// does not share memory with b.
//
// Format errors are those of Q.764 §2.9.5 a) to c). Octets after the end of the
// message are not among them and are left out, as is a missing "end of optional
// parameters" octet at the very end of b.
func Decode(v Variant, b []byte) (*Message, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: empty", ErrFormat)
	}
	m := &Message{Type: Type(b[0])}
	f, ok := formatOf(v, m.Type)
	if !ok {
		m.Raw = append([]byte(nil), b[1:]...)
		return m, fmt.Errorf("%w %d (%s)", ErrUnrecognized, b[0], v)
	}
	// Q.763 §1.5 — mandatory fixed part: no names, no lengths.
	pos := 1
	for _, x := range f.fixed {
		if pos+x.size > len(b) {
			return nil, fmt.Errorf("%w: %s ends in the mandatory fixed part", ErrFormat, m.Type)
		}
		m.add(x.code, b[pos:pos+x.size])
		pos += x.size
	}
	// Q.763 §1.6 — the pointers follow each other; §2.3 — a pointer counts from
	// itself to the length indicator of its parameter.
	for _, c := range f.variable {
		at, err := pointer(b, pos, m.Type)
		if err != nil {
			return nil, err
		}
		if at == 0 {
			// Q.763 §2.3 — zero means "no optional parameter", nothing else.
			return nil, fmt.Errorf("%w: %s has a zero pointer for mandatory %s", ErrFormat, m.Type, c)
		}
		end := at + 1 + int(b[at])
		if end > len(b) {
			return nil, fmt.Errorf("%w: %s %s is longer than the message", ErrFormat, m.Type, c)
		}
		m.add(c, b[at+1:end])
		pos++
	}
	if !f.optional {
		return m, nil
	}
	at, err := pointer(b, pos, m.Type)
	if err != nil || at == 0 {
		return m.orNil(err)
	}
	// Q.763 §1.7, §1.8 — name, length, content, until the name 0.
	for at < len(b) && b[at] != 0 {
		if at+2 > len(b) {
			return nil, fmt.Errorf("%w: %s ends after the name of %s", ErrFormat, m.Type, Code(b[at]))
		}
		end := at + 2 + int(b[at+1])
		if end > len(b) {
			return nil, fmt.Errorf("%w: %s %s is longer than the message", ErrFormat, m.Type, Code(b[at]))
		}
		m.add(Code(b[at]), b[at+2:end])
		at = end
	}
	return m, nil
}

func (m *Message) add(c Code, v []byte) { m.Add(c, append([]byte{}, v...)) }

func (m *Message) orNil(err error) (*Message, error) {
	if err != nil {
		return nil, err
	}
	return m, nil
}

// pointer returns the offset the pointer at pos leads to, or 0 for a zero
// pointer.
func pointer(b []byte, pos int, t Type) (int, error) {
	if pos >= len(b) {
		return 0, fmt.Errorf("%w: %s ends before its pointers do", ErrFormat, t)
	}
	if b[pos] == 0 {
		return 0, nil
	}
	if at := pos + int(b[pos]); at < len(b) {
		return at, nil
	}
	return 0, fmt.Errorf("%w: %s has a pointer beyond the message", ErrFormat, t)
}

// Encode writes a message from the message type code on. The first parameter
// with the code of a mandatory one fills its place; the others go in the
// optional part in their order.
//
// The 272 octets an MTP message may have (Q.764 §2.9.5) are not checked here:
// SIP-I has no such limit.
func Encode(v Variant, m *Message) ([]byte, error) {
	f, ok := formatOf(v, m.Type)
	if !ok {
		return nil, fmt.Errorf("%w: no %s format for %s", ErrEncode, v, m.Type)
	}
	used := make([]bool, len(m.Params))
	take := func(c Code) ([]byte, error) {
		for i, p := range m.Params {
			if !used[i] && p.Code == c {
				used[i] = true
				if len(p.Value) > 255 {
					return nil, fmt.Errorf("%w: %s %s has more than 255 octets", ErrEncode, m.Type, c)
				}
				return p.Value, nil
			}
		}
		return nil, fmt.Errorf("%w: %s without mandatory %s", ErrEncode, m.Type, c)
	}
	out := []byte{byte(m.Type)}
	for _, x := range f.fixed {
		val, err := take(x.code)
		if err != nil {
			return nil, err
		}
		if len(val) != x.size {
			return nil, fmt.Errorf("%w: %s %s has %d octets, not %d", ErrEncode, m.Type, x.code, len(val), x.size)
		}
		out = append(out, val...)
	}
	ptr := len(out)
	n := len(f.variable)
	if f.optional {
		n++
	}
	out = append(out, make([]byte, n)...)
	// Q.763 §2.3 — a pointer is one octet, so a long first parameter can leave
	// the next one out of reach.
	point := func() error {
		d := len(out) - ptr
		if d > 255 {
			return fmt.Errorf("%w: %s is too long for its pointers", ErrEncode, m.Type)
		}
		out[ptr] = byte(d)
		ptr++
		return nil
	}
	for _, c := range f.variable {
		val, err := take(c)
		if err != nil {
			return nil, err
		}
		if err := point(); err != nil {
			return nil, err
		}
		out = append(append(out, byte(len(val))), val...)
	}
	first := true
	for i, p := range m.Params {
		if used[i] {
			continue
		}
		if !f.optional {
			return nil, fmt.Errorf("%w: %s takes no optional parameters, has %s", ErrEncode, m.Type, p.Code)
		}
		if p.Code == 0 || len(p.Value) > 255 {
			return nil, fmt.Errorf("%w: %s %s with %d octets", ErrEncode, m.Type, p.Code, len(p.Value))
		}
		if first {
			if err := point(); err != nil {
				return nil, err
			}
			first = false
		}
		out = append(append(out, byte(p.Code), byte(len(p.Value))), p.Value...)
	}
	if !first {
		out = append(out, 0) // Q.763 §1.8 — only when there are optional parameters
	}
	return out, nil
}
