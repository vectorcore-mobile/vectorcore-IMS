// Package m3ua is the ASP side of M3UA (RFC 4666): it carries MTP3-user
// messages, such as ISUP, over SCTP to signalling gateways and follows which
// SS7 destinations they can reach.
//
// It is an ASP only: no SGP and no IPSP. Routing contexts are configured, not
// registered (no RKM, RFC 4666 §3.6, which is optional).
package m3ua

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// RFC 4666 §3.1.1 — version 1 (Release 1.0) is the only one.
const Version = 1

// RFC 4666 §7.1 — SCTP payload protocol identifier for M3UA.
const PPID = 3

// RFC 4666 §1.4.8 — registered SCTP port.
const Port = 2905

// Class is a message class, RFC 4666 §3.1.2.
type Class uint8

const (
	ClassMGMT     Class = 0
	ClassTransfer Class = 1
	ClassSSNM     Class = 2
	ClassASPSM    Class = 3
	ClassASPTM    Class = 4
	ClassRKM      Class = 9
)

// Message types, RFC 4666 §3.1.2, by class.
const (
	// MGMT
	TypeERR  uint8 = 0
	TypeNTFY uint8 = 1
	// Transfer
	TypeDATA uint8 = 1
	// SSNM
	TypeDUNA uint8 = 1
	TypeDAVA uint8 = 2
	TypeDAUD uint8 = 3
	TypeSCON uint8 = 4
	TypeDUPU uint8 = 5
	TypeDRST uint8 = 6
	// ASPSM
	TypeASPUP    uint8 = 1
	TypeASPDN    uint8 = 2
	TypeBEAT     uint8 = 3
	TypeASPUPAck uint8 = 4
	TypeASPDNAck uint8 = 5
	TypeBEATAck  uint8 = 6
	// ASPTM
	TypeASPAC    uint8 = 1
	TypeASPIA    uint8 = 2
	TypeASPACAck uint8 = 3
	TypeASPIAAck uint8 = 4
)

// Tag is a parameter tag, RFC 4666 §3.2.
type Tag uint16

const (
	TagInfoString           Tag = 0x0004
	TagRoutingContext       Tag = 0x0006
	TagDiagnostic           Tag = 0x0007
	TagHeartbeatData        Tag = 0x0009
	TagTrafficMode          Tag = 0x000b
	TagErrorCode            Tag = 0x000c
	TagStatus               Tag = 0x000d
	TagASPIdentifier        Tag = 0x0011
	TagAffectedPointCode    Tag = 0x0012
	TagCorrelationID        Tag = 0x0013
	TagNetworkAppearance    Tag = 0x0200
	TagUserCause            Tag = 0x0204
	TagCongestion           Tag = 0x0205
	TagConcernedDestination Tag = 0x0206
	TagProtocolData         Tag = 0x0210
)

// ErrorCode is the Error Code parameter, RFC 4666 §3.8.1.
type ErrorCode uint32

const (
	ErrInvalidVersion         ErrorCode = 0x01
	ErrUnsupportedClass       ErrorCode = 0x03
	ErrUnsupportedType        ErrorCode = 0x04
	ErrUnsupportedTrafficMode ErrorCode = 0x05
	ErrUnexpectedMessage      ErrorCode = 0x06
	ErrProtocolError          ErrorCode = 0x07
	ErrInvalidStream          ErrorCode = 0x09
	ErrManagementBlocking     ErrorCode = 0x0d
	ErrASPIdentifierRequired  ErrorCode = 0x0e
	ErrInvalidASPIdentifier   ErrorCode = 0x0f
	ErrInvalidParameterValue  ErrorCode = 0x11
	ErrParameterField         ErrorCode = 0x12
	ErrUnexpectedParameter    ErrorCode = 0x13
	ErrDestinationStatus      ErrorCode = 0x14
	ErrInvalidNetworkAppear   ErrorCode = 0x15
	ErrMissingParameter       ErrorCode = 0x16
	ErrInvalidRoutingContext  ErrorCode = 0x19
	ErrNoConfiguredAS         ErrorCode = 0x1a
)

var errorNames = map[ErrorCode]string{
	ErrInvalidVersion: "invalid version", ErrUnsupportedClass: "unsupported message class",
	ErrUnsupportedType: "unsupported message type", ErrUnsupportedTrafficMode: "unsupported traffic mode type",
	ErrUnexpectedMessage: "unexpected message", ErrProtocolError: "protocol error",
	ErrInvalidStream: "invalid stream identifier", ErrManagementBlocking: "refused - management blocking",
	ErrASPIdentifierRequired: "ASP identifier required", ErrInvalidASPIdentifier: "invalid ASP identifier",
	ErrInvalidParameterValue: "invalid parameter value", ErrParameterField: "parameter field error",
	ErrUnexpectedParameter: "unexpected parameter", ErrDestinationStatus: "destination status unknown",
	ErrInvalidNetworkAppear: "invalid network appearance", ErrMissingParameter: "missing parameter",
	ErrInvalidRoutingContext: "invalid routing context", ErrNoConfiguredAS: "no configured AS for ASP",
}

func (c ErrorCode) String() string {
	if s, ok := errorNames[c]; ok {
		return s
	}
	return fmt.Sprintf("error code %d", uint32(c))
}

// TrafficMode is the Traffic Mode Type, RFC 4666 §3.7.1.
type TrafficMode uint32

const (
	Override  TrafficMode = 1
	Loadshare TrafficMode = 2
	Broadcast TrafficMode = 3
)

func (t TrafficMode) String() string {
	switch t {
	case Override:
		return "override"
	case Loadshare:
		return "loadshare"
	case Broadcast:
		return "broadcast"
	}
	return fmt.Sprintf("traffic mode %d", uint32(t))
}

// Notify status, RFC 4666 §3.8.2.
const (
	StatusASStateChange uint16 = 1
	StatusOther         uint16 = 2

	ASInactive uint16 = 2
	ASActive   uint16 = 3
	ASPending  uint16 = 4

	OtherInsufficientResources uint16 = 1
	OtherAlternateASPActive    uint16 = 2
	OtherASPFailure            uint16 = 3
)

// Message is one M3UA message: the common header and the parameters in the
// order received.
type Message struct {
	Class  Class
	Type   uint8
	Params []Param
}

// Param is one parameter, without its padding.
type Param struct {
	Tag   Tag
	Value []byte
}

const headerLen = 8

// Error is a message that cannot be read, with the Error Code to answer it
// with (RFC 4666 §3.8.1).
type Error struct {
	Code ErrorCode
	Text string
}

func (e *Error) Error() string { return fmt.Sprintf("m3ua: %s: %s", e.Code, e.Text) }

func fail(code ErrorCode, format string, a ...any) error {
	return &Error{code, fmt.Sprintf(format, a...)}
}

// Length returns the message length in the header of b, so that a reader can
// tell how much it needs. ok is false when b is shorter than the header.
func Length(b []byte) (n int, ok bool) {
	if len(b) < headerLen {
		return 0, false
	}
	return int(binary.BigEndian.Uint32(b[4:8])), true
}

// Decode reads one message. The result does not share memory with b.
//
// RFC 4666 §3.1.4 — b may end with or without the last parameter's padding.
// Octets past the header's message length are an error: over SCTP one read is
// one message.
func Decode(b []byte) (*Message, error) {
	if len(b) < headerLen {
		return nil, fail(ErrProtocolError, "message of %d octets is shorter than the header", len(b))
	}
	if b[0] != Version {
		return nil, fail(ErrInvalidVersion, "version %d", b[0])
	}
	m := &Message{Class: Class(b[2]), Type: b[3]}
	// §3.1.4 — the length may leave out the last padding, which may or may not
	// have been sent; nothing else may follow.
	n := int(binary.BigEndian.Uint32(b[4:8]))
	if n < headerLen || n > len(b) || len(b)-n > 3 {
		return nil, fail(ErrProtocolError, "message length %d with %d octets received", n, len(b))
	}
	seen := map[Tag]bool{}
	for pos := headerLen; pos < n; {
		if n-pos < 4 {
			return nil, fail(ErrParameterField, "%d octets left after the parameters", n-pos)
		}
		tag := Tag(binary.BigEndian.Uint16(b[pos:]))
		l := int(binary.BigEndian.Uint16(b[pos+2:]))
		if l < 4 || pos+l > n {
			return nil, fail(ErrParameterField, "parameter 0x%04x has length %d", uint16(tag), l)
		}
		// §3.2 — only one parameter of each type unless stated; none of the
		// messages here repeats one.
		if seen[tag] {
			return nil, fail(ErrUnexpectedParameter, "parameter 0x%04x is repeated", uint16(tag))
		}
		seen[tag] = true
		m.Params = append(m.Params, Param{tag, append([]byte(nil), b[pos+4:pos+l]...)})
		pos += (l + 3) &^ 3 // past the padding, which may lie beyond n
	}
	return m, nil
}

// Encode writes the message with every parameter padded (RFC 4666 §3.2).
func (m *Message) Encode() []byte {
	n := headerLen
	for _, p := range m.Params {
		n += (4 + len(p.Value) + 3) &^ 3
	}
	b := make([]byte, n)
	b[0], b[2], b[3] = Version, byte(m.Class), m.Type
	binary.BigEndian.PutUint32(b[4:], uint32(n))
	pos := headerLen
	for _, p := range m.Params {
		binary.BigEndian.PutUint16(b[pos:], uint16(p.Tag))
		binary.BigEndian.PutUint16(b[pos+2:], uint16(4+len(p.Value)))
		copy(b[pos+4:], p.Value)
		pos += (4 + len(p.Value) + 3) &^ 3
	}
	return b
}

// Get returns a parameter's value.
func (m *Message) Get(t Tag) ([]byte, bool) {
	for _, p := range m.Params {
		if p.Tag == t {
			return p.Value, true
		}
	}
	return nil, false
}

// Add appends a parameter.
func (m *Message) Add(t Tag, v []byte) *Message {
	m.Params = append(m.Params, Param{t, v})
	return m
}

// AddUint32 appends a parameter holding one 32-bit value.
func (m *Message) AddUint32(t Tag, v uint32) *Message {
	return m.Add(t, binary.BigEndian.AppendUint32(nil, v))
}

// Uint32 reads a parameter holding one 32-bit value.
func (m *Message) Uint32(t Tag) (v uint32, ok bool, err error) {
	b, ok := m.Get(t)
	if !ok {
		return 0, false, nil
	}
	if len(b) != 4 {
		return 0, true, fail(ErrParameterField, "parameter 0x%04x has %d octets, not 4", uint16(t), len(b))
	}
	return binary.BigEndian.Uint32(b), true, nil
}

// Uint32s reads a parameter holding a list of 32-bit values, such as Routing
// Context (RFC 4666 §3.7.1: n x 32 bits).
func (m *Message) Uint32s(t Tag) ([]uint32, error) {
	b, ok := m.Get(t)
	if !ok {
		return nil, nil
	}
	if len(b) == 0 || len(b)%4 != 0 {
		return nil, fail(ErrParameterField, "parameter 0x%04x has %d octets", uint16(t), len(b))
	}
	var v []uint32
	for i := 0; i < len(b); i += 4 {
		v = append(v, binary.BigEndian.Uint32(b[i:]))
	}
	return v, nil
}

func (m *Message) String() string {
	return fmt.Sprintf("%s (class %d type %d)", m.Name(), m.Class, m.Type)
}

// Name is the message's short name, as in RFC 4666 §3.1.2.
func (m *Message) Name() string {
	names := map[Class][]string{
		ClassMGMT:     {"ERR", "NTFY"},
		ClassTransfer: {"", "DATA"},
		ClassSSNM:     {"", "DUNA", "DAVA", "DAUD", "SCON", "DUPU", "DRST"},
		ClassASPSM:    {"", "ASPUP", "ASPDN", "BEAT", "ASPUP ACK", "ASPDN ACK", "BEAT ACK"},
		ClassASPTM:    {"", "ASPAC", "ASPIA", "ASPAC ACK", "ASPIA ACK"},
		ClassRKM:      {"", "REG REQ", "REG RSP", "DEREG REQ", "DEREG RSP"},
	}
	if l, ok := names[m.Class]; ok && int(m.Type) < len(l) && l[m.Type] != "" {
		return l[m.Type]
	}
	return "unknown"
}

// Known tells whether the class and type are defined in RFC 4666 §3.1.2. When
// they are not, the answer is Error "Unsupported Message Class" or "Type".
func (m *Message) Known() (bool, ErrorCode) {
	max := map[Class]uint8{ClassMGMT: 1, ClassTransfer: 1, ClassSSNM: 6, ClassASPSM: 6, ClassASPTM: 4, ClassRKM: 4}
	hi, ok := max[m.Class]
	if !ok {
		return false, ErrUnsupportedClass
	}
	if m.Type > hi || m.Type == 0 && m.Class != ClassMGMT {
		return false, ErrUnsupportedType
	}
	return true, 0
}

// ProtocolData is the Protocol Data parameter, RFC 4666 §3.3.1: an MTP3
// message with its routing label.
type ProtocolData struct {
	OPC, DPC PointCode
	SI       uint8 // service indicator: 5 for ISUP (Q.704 §14.2.1)
	NI       uint8 // network indicator, 0 to 3 (Q.704 §14.2.2)
	MP       uint8 // message priority
	SLS      uint8
	Data     []byte // the user part's message, after the routing label
}

const protocolDataLen = 12

// DecodeProtocolData reads a Protocol Data value.
func DecodeProtocolData(b []byte) (ProtocolData, error) {
	if len(b) < protocolDataLen {
		return ProtocolData{}, fail(ErrParameterField, "protocol data of %d octets", len(b))
	}
	return ProtocolData{
		OPC: PointCode(binary.BigEndian.Uint32(b)), DPC: PointCode(binary.BigEndian.Uint32(b[4:])),
		SI: b[8], NI: b[9], MP: b[10], SLS: b[11],
		Data: append([]byte(nil), b[protocolDataLen:]...),
	}, nil
}

// Encode writes a Protocol Data value.
func (p ProtocolData) Encode() []byte {
	b := make([]byte, protocolDataLen, protocolDataLen+len(p.Data))
	binary.BigEndian.PutUint32(b, uint32(p.OPC))
	binary.BigEndian.PutUint32(b[4:], uint32(p.DPC))
	b[8], b[9], b[10], b[11] = p.SI, p.NI, p.MP, p.SLS
	return append(b, p.Data...)
}

// Affected is one entry of the Affected Point Code parameter, RFC 4666
// §3.4.1: the Mask is how many low bits of the point code are wildcards.
type Affected struct {
	Mask uint8
	PC   PointCode
}

// Covers tells whether pc is in the range. RFC 4666 §3.4.1 — a mask as large
// as the point code (or larger) covers the whole network appearance.
func (a Affected) Covers(pc PointCode) bool {
	if a.Mask >= 24 {
		return true
	}
	return uint32(a.PC)>>a.Mask == uint32(pc)>>a.Mask
}

// Contains tells whether every point code of b is in a.
func (a Affected) Contains(b Affected) bool {
	return a.Mask >= b.Mask && a.Covers(b.PC)
}

// AffectedList reads the Affected Point Code parameter, which is mandatory in
// SSNM messages.
func (m *Message) AffectedList() ([]Affected, error) {
	b, ok := m.Get(TagAffectedPointCode)
	if !ok {
		return nil, fail(ErrMissingParameter, "no affected point code")
	}
	if len(b) == 0 || len(b)%4 != 0 {
		return nil, fail(ErrParameterField, "affected point code of %d octets", len(b))
	}
	var l []Affected
	for i := 0; i < len(b); i += 4 {
		v := binary.BigEndian.Uint32(b[i:])
		l = append(l, Affected{Mask: uint8(v >> 24), PC: PointCode(v & 0xffffff)})
	}
	return l, nil
}

// EncodeAffected writes the Affected Point Code value.
func EncodeAffected(l ...Affected) []byte {
	var b []byte
	for _, a := range l {
		b = binary.BigEndian.AppendUint32(b, uint32(a.Mask)<<24|uint32(a.PC)&0xffffff)
	}
	return b
}

// Errors from the m3ua package's own checks.
var (
	ErrUnavailable = errors.New("m3ua: destination unavailable")
	ErrNotActive   = errors.New("m3ua: no active link")
)
