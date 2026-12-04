// Package stun is the small STUN server that SIP keep-alives need: it answers
// Binding requests (RFC 5626 §8, RFC 8489).
package stun

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	headerLen      = 20
	magicCookie    = 0x2112A442 // RFC 8489 §5
	bindingRequest = 0x0001
	bindingSuccess = 0x0101
	bindingError   = 0x0111
	xorMapped      = 0x0020 // §14.2
	errorCode      = 0x0009 // §14.8
	unknownAttrs   = 0x000A // §14.9
)

// ErrNotSTUN means the packet is not a STUN message we answer.
var ErrNotSTUN = errors.New("stun: not a binding request")

// Looks reports whether a packet on a SIP port is STUN: its first byte is 0 or
// 1, which never starts a SIP message (RFC 5626 §8 note).
func Looks(b []byte) bool { return len(b) > 0 && b[0] < 2 }

// Answer returns the reply to a Binding request that came from from.
func Answer(req []byte, from netip.AddrPort) ([]byte, error) {
	// RFC 8489 §6.3 — the checks a server makes before it answers.
	if len(req) < headerLen || req[0]&0xc0 != 0 || binary.BigEndian.Uint32(req[4:]) != magicCookie {
		return nil, ErrNotSTUN
	}
	n := int(binary.BigEndian.Uint16(req[2:]))
	if n%4 != 0 || headerLen+n != len(req) || binary.BigEndian.Uint16(req) != bindingRequest {
		return nil, ErrNotSTUN
	}
	// §6.3.1 — unknown attributes that must be understood get a 420.
	var unknown []uint16
	for a := req[headerLen:]; len(a) > 0; {
		if len(a) < 4 {
			return nil, ErrNotSTUN
		}
		typ, l := binary.BigEndian.Uint16(a), int(binary.BigEndian.Uint16(a[2:]))
		pad := (l + 3) &^ 3 // §14: values are padded to 4 bytes
		if 4+pad > len(a) {
			return nil, ErrNotSTUN
		}
		if typ < 0x8000 {
			unknown = append(unknown, typ)
		}
		a = a[4+pad:]
	}
	id := req[8:headerLen]
	if len(unknown) > 0 {
		v := []byte{0, 0, 4, 20} // class 4, number 20: 420 Unknown Attribute
		attrs := attr(nil, errorCode, append(v, "Unknown Attribute"...))
		u := make([]byte, 2*len(unknown))
		for i, t := range unknown {
			binary.BigEndian.PutUint16(u[2*i:], t)
		}
		return message(bindingError, id, attr(attrs, unknownAttrs, u)), nil
	}
	// §14.2 — the address is XOR'ed with the cookie, and for IPv6 with the
	// transaction ID too.
	addr := from.Addr().Unmap()
	key := binary.BigEndian.AppendUint32(nil, magicCookie)
	family, raw := byte(1), addr.AsSlice()
	if addr.Is6() {
		family, key = 2, append(key, id...)
	}
	v := []byte{0, family, 0, 0}
	binary.BigEndian.PutUint16(v[2:], from.Port()^uint16(magicCookie>>16))
	for i := range raw {
		raw[i] ^= key[i]
	}
	return message(bindingSuccess, id, attr(nil, xorMapped, append(v, raw...))), nil
}

func attr(b []byte, typ uint16, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	b = append(b, v...)
	for len(v)%4 != 0 {
		b, v = append(b, 0), append(v, 0)
	}
	return b
}

func message(typ uint16, id, attrs []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(attrs)))
	b = binary.BigEndian.AppendUint32(b, magicCookie)
	return append(append(b, id...), attrs...)
}
