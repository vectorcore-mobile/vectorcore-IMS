package isup

import (
	"errors"
	"fmt"
	"strings"
)

// ErrValue is a parameter whose content does not follow its format.
var ErrValue = errors.New("isup: bad parameter content")

// Nature of address indicators (Q.763 §3.9 b).
const (
	NatureSubscriber    = 1 // subscriber number (national use)
	NatureUnknown       = 2 // unknown (national use)
	NatureNational      = 3 // national (significant) number
	NatureInternational = 4 // international number
)

// PlanE164 is the ISDN (telephony) numbering plan (Q.763 §3.9 d).
const PlanE164 = 1

// Address presentation restricted indicators (Q.763 §3.10 e).
const (
	PresentationAllowed    = 0
	PresentationRestricted = 1
	AddressNotAvailable    = 2
)

// Screening indicators (Q.763 §3.10 f, §3.26 g).
const (
	UserNotVerified = 0 // user provided, not verified
	UserPassed      = 1 // user provided, verified and passed
	UserFailed      = 2 // user provided, verified and failed
	NetworkProvided = 3
)

// Number is the content of the number parameters that share the layout of Q.763
// figures 10, 11, 17, 30 and 40: called party, calling party, connected,
// location, redirecting, redirection, original called number and, after its
// qualifier, generic number.
type Number struct {
	Nature uint8 // nature of address indicator, 7 bits
	Plan   uint8 // numbering plan indicator, 3 bits
	// Flag is bit 8 of the second octet. In the called party number and the
	// location number it is INN, "routing to internal network number not
	// allowed"; in the calling party number and the generic number it is NI,
	// "number incomplete"; elsewhere it is spare.
	Flag         bool
	Presentation uint8 // spare in the called party and redirection numbers
	Screening    uint8 // spare in all but calling party, connected, location and generic number
	Digits       string
}

// DecodeNumber reads a number parameter other than the generic and subsequent
// numbers.
func DecodeNumber(b []byte) (Number, error) {
	if len(b) < 2 {
		return Number{}, fmt.Errorf("%w: number with %d octets", ErrValue, len(b))
	}
	n := Number{
		Nature: b[0] & 0x7F, Flag: b[1]&0x80 != 0, Plan: b[1] >> 4 & 7,
		Presentation: b[1] >> 2 & 3, Screening: b[1] & 3,
	}
	var err error
	n.Digits, err = digits(b[2:], b[0]&0x80 != 0)
	return n, err
}

// Encode writes the number parameter's content.
func (n Number) Encode() ([]byte, error) {
	if n.Nature > 0x7F || n.Plan > 7 || n.Presentation > 3 || n.Screening > 3 {
		return nil, fmt.Errorf("%w: number indicator out of range", ErrValue)
	}
	d, odd, err := signals(n.Digits)
	if err != nil {
		return nil, err
	}
	return append([]byte{n.Nature | bit(odd, 7),
		bit(n.Flag, 7) | n.Plan<<4 | n.Presentation<<2 | n.Screening}, d...), nil
}

// Number qualifier indicators of the generic number (Q.763 §3.26 a).
const (
	AdditionalConnected = 5 // additional connected number
	AdditionalCalling   = 6 // additional calling party number
)

// DecodeGeneric reads a generic number (Q.763 §3.26): its qualifier, then the
// number.
func DecodeGeneric(b []byte) (qualifier uint8, n Number, err error) {
	if len(b) < 1 {
		return 0, n, fmt.Errorf("%w: empty generic number", ErrValue)
	}
	n, err = DecodeNumber(b[1:])
	return b[0], n, err
}

// EncodeGeneric writes a generic number.
func EncodeGeneric(qualifier uint8, n Number) ([]byte, error) {
	b, err := n.Encode()
	return append([]byte{qualifier}, b...), err
}

// DecodeSubsequent reads the digits of a subsequent number (Q.763 §3.51).
func DecodeSubsequent(b []byte) (string, error) {
	if len(b) < 1 {
		return "", fmt.Errorf("%w: empty subsequent number", ErrValue)
	}
	return digits(b[1:], b[0]&0x80 != 0)
}

// EncodeSubsequent writes a subsequent number.
func EncodeSubsequent(s string) ([]byte, error) {
	d, odd, err := signals(s)
	if err != nil {
		return nil, err
	}
	return append([]byte{bit(odd, 7)}, d...), nil
}

// The address signals (Q.763 §3.9 e) are written as hexadecimal digits: 0 to 9,
// "B" for code 11, "C" for code 12, "F" for ST; "A", "D" and "E" are spare.
const signalDigits = "0123456789ABCDEF"

// digits reads address signals, the first in the low half of an octet. With an
// odd number, the last half octet is a filler (§3.9 f); its value is not
// checked (Q.763 annex A: the default, 0000, is assumed).
func digits(b []byte, odd bool) (string, error) {
	if odd && len(b) == 0 {
		return "", fmt.Errorf("%w: odd number of digits, but none", ErrValue)
	}
	s := make([]byte, 0, 2*len(b))
	for _, o := range b {
		s = append(s, signalDigits[o&15], signalDigits[o>>4])
	}
	if odd {
		s = s[:len(s)-1]
	}
	return string(s), nil
}

func signals(s string) (b []byte, odd bool, err error) {
	for i := 0; i < len(s); i++ {
		d := strings.IndexByte(signalDigits, s[i])
		if d < 0 {
			return nil, false, fmt.Errorf("%w: %q is not an address signal", ErrValue, s[i])
		}
		if i%2 == 0 {
			b = append(b, byte(d))
		} else {
			b[i/2] |= byte(d) << 4
		}
	}
	return b, len(s)%2 == 1, nil
}

func bit(set bool, n uint) byte {
	if set {
		return 1 << n
	}
	return 0
}

// Cause is the cause indicators parameter (Q.763 §3.12, Q.850 §6).
type Cause struct {
	Location   uint8 // Q.850 §6.2.3
	Standard   uint8 // coding standard, Q.850 §6.2.2: 0 is ITU-T
	Value      uint8 // Q.850 table 1
	Diagnostic []byte
}

// Locations (Q.850 §6.2.3).
const (
	LocationUser               = 0
	LocationLocalPrivate       = 1 // private network serving the local user
	LocationLocalPublic        = 2 // public network serving the local user
	LocationTransit            = 3
	LocationRemotePublic       = 4 // public network serving the remote user
	LocationRemotePrivate      = 5 // private network serving the remote user
	LocationInternational      = 7
	LocationBeyondInterworking = 10 // network beyond interworking point
)

// DecodeCause reads cause indicators.
func DecodeCause(b []byte) (Cause, error) {
	i := 1
	// Q.850 §6.2.1, figure 1 — with bit 8 clear an octet 1a follows, the
	// recommendation. ISUP does not use it (figure 1 note 2), so it is skipped.
	if len(b) > 0 && b[0]&0x80 == 0 {
		i = 2
	}
	if len(b) <= i {
		return Cause{}, fmt.Errorf("%w: cause with %d octets", ErrValue, len(b))
	}
	c := Cause{Location: b[0] & 15, Standard: b[0] >> 5 & 3, Value: b[i] & 0x7F}
	if len(b) > i+1 {
		c.Diagnostic = append([]byte(nil), b[i+1:]...)
	}
	return c, nil
}

// Encode writes the cause indicators' content.
func (c Cause) Encode() ([]byte, error) {
	if c.Location > 15 || c.Standard > 3 || c.Value > 0x7F {
		return nil, fmt.Errorf("%w: cause field out of range", ErrValue)
	}
	return append([]byte{0x80 | c.Standard<<5 | c.Location, 0x80 | c.Value}, c.Diagnostic...), nil
}

// BackwardCall is the backward call indicators parameter (Q.763 §3.5).
type BackwardCall struct {
	Charge         uint8 // bits BA
	CalledStatus   uint8 // bits DC: 1 is subscriber free
	CalledCategory uint8 // bits FE: 1 ordinary subscriber, 2 payphone
	EndToEnd       uint8 // bits HG
	Interworking   bool  // I
	EndToEndInfo   bool  // J (national use)
	ISUPAllTheWay  bool  // K
	Holding        bool  // L (national use)
	ISDNAccess     bool  // M: terminating access is ISDN
	EchoControl    bool  // N: incoming echo control device included
	SCCP           uint8 // bits PO
}

// SubscriberFree is the called party's status indicator of a phone that rings.
const SubscriberFree = 1

func DecodeBackwardCall(b []byte) (BackwardCall, error) {
	if err := size(b, 2, "backward call indicators"); err != nil {
		return BackwardCall{}, err
	}
	return BackwardCall{
		Charge: b[0] & 3, CalledStatus: b[0] >> 2 & 3, CalledCategory: b[0] >> 4 & 3, EndToEnd: b[0] >> 6,
		Interworking: b[1]&1 != 0, EndToEndInfo: b[1]&2 != 0, ISUPAllTheWay: b[1]&4 != 0, Holding: b[1]&8 != 0,
		ISDNAccess: b[1]&16 != 0, EchoControl: b[1]&32 != 0, SCCP: b[1] >> 6,
	}, nil
}

// Encode writes the parameter's content. Two-bit fields keep their low bits.
func (c BackwardCall) Encode() []byte {
	return []byte{
		c.Charge&3 | c.CalledStatus&3<<2 | c.CalledCategory&3<<4 | c.EndToEnd&3<<6,
		bit(c.Interworking, 0) | bit(c.EndToEndInfo, 1) | bit(c.ISUPAllTheWay, 2) | bit(c.Holding, 3) |
			bit(c.ISDNAccess, 4) | bit(c.EchoControl, 5) | c.SCCP&3<<6,
	}
}

// ForwardCall is the forward call indicators parameter (Q.763 §3.23).
type ForwardCall struct {
	International bool  // A
	EndToEnd      uint8 // bits CB
	Interworking  bool  // D
	EndToEndInfo  bool  // E (national use)
	ISUPAllTheWay bool  // F
	Preference    uint8 // bits HG: ISUP 0 preferred, 1 not required, 2 required all the way
	ISDNAccess    bool  // I: originating access is ISDN
	SCCP          uint8 // bits KJ
	Rest          uint8 // bits P to L in bits 5 to 1: spare and national use
}

func DecodeForwardCall(b []byte) (ForwardCall, error) {
	if err := size(b, 2, "forward call indicators"); err != nil {
		return ForwardCall{}, err
	}
	return ForwardCall{
		International: b[0]&1 != 0, EndToEnd: b[0] >> 1 & 3, Interworking: b[0]&8 != 0, EndToEndInfo: b[0]&16 != 0,
		ISUPAllTheWay: b[0]&32 != 0, Preference: b[0] >> 6, ISDNAccess: b[1]&1 != 0, SCCP: b[1] >> 1 & 3, Rest: b[1] >> 3,
	}, nil
}

// Encode writes the parameter's content. Fields keep their low bits.
func (c ForwardCall) Encode() []byte {
	return []byte{
		bit(c.International, 0) | c.EndToEnd&3<<1 | bit(c.Interworking, 3) | bit(c.EndToEndInfo, 4) |
			bit(c.ISUPAllTheWay, 5) | c.Preference&3<<6,
		bit(c.ISDNAccess, 0) | c.SCCP&3<<1 | c.Rest<<3,
	}
}

// Connection is the nature of connection indicators parameter (Q.763 §3.35).
type Connection struct {
	Satellites      uint8 // bits BA: satellite circuits in the connection
	ContinuityCheck uint8 // bits DC: 1 required on this circuit, 2 performed on a previous one
	EchoControl     bool  // E: outgoing echo control device included
}

func DecodeConnection(b []byte) (Connection, error) {
	if err := size(b, 1, "nature of connection indicators"); err != nil {
		return Connection{}, err
	}
	return Connection{b[0] & 3, b[0] >> 2 & 3, b[0]&16 != 0}, nil
}

// Encode writes the parameter's content. Fields keep their low bits.
func (c Connection) Encode() []byte {
	return []byte{c.Satellites&3 | c.ContinuityCheck&3<<2 | bit(c.EchoControl, 4)}
}

// Event indicators of the call progress message (Q.763 §3.21).
const (
	EventAlerting   = 1
	EventProgress   = 2
	EventInBand     = 3 // in-band information or an appropriate pattern is now available
	EventRestricted = 0x80
)

// Calling party's categories (Q.763 §3.11).
const (
	CategoryUnknown  = 0x00
	CategoryOrdinary = 0x0A
	CategoryPriority = 0x0B
	CategoryData     = 0x0C // voice band data
	CategoryTest     = 0x0D
	CategoryPayphone = 0x0F
)

// Transmission medium requirements (Q.763 §3.54).
const (
	MediumSpeech       = 0
	MediumUnrestricted = 2 // 64 kbit/s unrestricted
	MediumAudio        = 3 // 3.1 kHz audio
)

// Redirection is the redirection information parameter (Q.763 §3.45).
type Redirection struct {
	Indicator      uint8 // bits CBA: 3 call diverted, 4 the same with presentation restricted
	OriginalReason uint8 // bits HGFE
	Counter        uint8 // bits KJI: 1 to 5
	Reason         uint8 // bits PONM: 1 busy, 2 no reply, 3 unconditional, 4 and 5 deflection, 6 not reachable
}

func DecodeRedirection(b []byte) (Redirection, error) {
	if len(b) < 1 {
		return Redirection{}, fmt.Errorf("%w: empty redirection information", ErrValue)
	}
	r := Redirection{Indicator: b[0] & 7, OriginalReason: b[0] >> 4}
	// Q.763 §3.45 NOTE — ISUP'88 sends only the first octet.
	if len(b) > 1 {
		r.Counter, r.Reason = b[1]&7, b[1]>>4
	}
	return r, nil
}

// Encode writes the parameter's content. Fields keep their low bits.
func (r Redirection) Encode() []byte {
	return []byte{r.Indicator&7 | r.OriginalReason<<4, r.Counter&7 | r.Reason<<4}
}

// Range is the range and status parameter (Q.763 §3.43). Circuits is the number
// of circuits it covers, range + 1. Status has a bit per circuit, or is nil in
// the messages that have no status subfield (GRS, CQM, CQR).
type Range struct {
	Circuits int
	Status   []bool
}

func DecodeRange(b []byte) (Range, error) {
	if len(b) < 1 {
		return Range{}, fmt.Errorf("%w: empty range and status", ErrValue)
	}
	r := Range{Circuits: int(b[0]) + 1}
	if len(b) == 1 {
		return r, nil
	}
	if len(b)-1 < (r.Circuits+7)/8 {
		return Range{}, fmt.Errorf("%w: status of %d octets for %d circuits", ErrValue, len(b)-1, r.Circuits)
	}
	r.Status = make([]bool, r.Circuits)
	for i := range r.Status {
		r.Status[i] = b[1+i/8]>>(i%8)&1 != 0
	}
	return r, nil
}

// Encode writes the parameter's content.
func (r Range) Encode() ([]byte, error) {
	if r.Circuits < 1 || r.Circuits > 256 || r.Status != nil && len(r.Status) != r.Circuits {
		return nil, fmt.Errorf("%w: range of %d circuits with %d status bits", ErrValue, r.Circuits, len(r.Status))
	}
	b := []byte{byte(r.Circuits - 1)}
	if r.Status != nil {
		b = append(b, make([]byte, (r.Circuits+7)/8)...)
		for i, s := range r.Status {
			b[1+i/8] |= bit(s, uint(i%8))
		}
	}
	return b, nil
}

func size(b []byte, n int, what string) error {
	if len(b) < n {
		return fmt.Errorf("%w: %s with %d octets", ErrValue, what, len(b))
	}
	return nil
}
