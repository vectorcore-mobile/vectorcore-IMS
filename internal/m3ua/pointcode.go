package m3ua

import (
	"fmt"
	"strconv"
	"strings"
)

// PointCode is an SS7 signalling point code, right-justified (RFC 4666 §3.3.1).
type PointCode uint32

// Format is how point codes of a variant are written and how many bits they have.
type Format uint8

const (
	// ITU is 14 bits (Q.704 §2.2.2), written zone-region-point in 3-8-3 bits
	// as in the RFC 4666 §3.4.1 figure.
	ITU Format = iota
	// ANSI is 24 bits, written network-cluster-member in 8-8-8 bits (RFC 4666
	// §3.4.1 figure). OPEN: T1.111 not available to us; lab use only.
	ANSI
)

func (f Format) bits() []uint {
	if f == ANSI {
		return []uint{8, 8, 8}
	}
	return []uint{3, 8, 3}
}

// Bits is the point code size.
func (f Format) Bits() uint8 {
	if f == ANSI {
		return 24
	}
	return 14
}

func (f Format) String() string {
	if f == ANSI {
		return "ANSI"
	}
	return "ITU"
}

// ParseFormat reads "itu" or "ansi".
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(s) {
	case "itu":
		return ITU, nil
	case "ansi":
		return ANSI, nil
	}
	return 0, fmt.Errorf("point code format %q: want itu or ansi", s)
}

// ParsePointCode reads a point code written in the format's parts ("2-100-1")
// or as one decimal number ("1825").
func ParsePointCode(f Format, s string) (PointCode, error) {
	parts := strings.Split(s, "-")
	if len(parts) == 1 {
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil || v >= 1<<f.Bits() {
			return 0, fmt.Errorf("point code %q: not a %d-bit number", s, f.Bits())
		}
		return PointCode(v), nil
	}
	bits := f.bits()
	if len(parts) != len(bits) {
		return 0, fmt.Errorf("point code %q: want %d parts for %s", s, len(bits), f)
	}
	var pc uint32
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil || v >= 1<<bits[i] {
			return 0, fmt.Errorf("point code %q: part %q does not fit in %d bits", s, p, bits[i])
		}
		pc = pc<<bits[i] | uint32(v)
	}
	return PointCode(pc), nil
}

// Format writes the point code in the format's parts.
func (pc PointCode) Format(f Format) string {
	bits := f.bits()
	parts := make([]string, len(bits))
	v := uint32(pc)
	for i := len(bits) - 1; i >= 0; i-- {
		parts[i] = strconv.FormatUint(uint64(v&(1<<bits[i]-1)), 10)
		v >>= bits[i]
	}
	return strings.Join(parts, "-")
}
