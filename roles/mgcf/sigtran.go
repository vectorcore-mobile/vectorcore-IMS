package mgcf

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"

	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/m3ua"
)

// Signalling is ISUP over M3UA to signalling gateways (TS 29.163 §7.2.2): the
// MGCF is an ASP and the SGs carry its ISUP to the SS7 network.
//
// OPEN, not built: calls. A call over SS7 needs circuits (CIC choice, blocking,
// reset, the ISUP timers of Q.764) and a media gateway (MGCP or H.248) for its
// speech. Until then ISUP received here is read, counted and logged, and
// nothing is answered: the far exchange's own timers end what it started.
type Signalling struct {
	node    *m3ua.Node
	variant isup.Variant
	format  m3ua.Format
	log     *slog.Logger

	Counters SignallingCounters
}

// SignallingCounters count what came in over M3UA.
type SignallingCounters struct {
	ISUP      atomic.Uint64 // ISUP messages read
	BadISUP   atomic.Uint64 // ISUP messages that could not be read
	OtherUser atomic.Uint64 // messages for other user parts (SCCP, ...), dropped
}

// Q.704 §14.2.1 — service indicator of ISUP.
const siISUP = 5

// NewSignalling makes the M3UA side from its settings.
func NewSignalling(cfg m3ua.Config, variant isup.Variant, log *slog.Logger) (*Signalling, error) {
	s := &Signalling{variant: variant, format: cfg.Format, log: log.With("part", "sigtran")}
	cfg.OnTransfer = s.transfer
	cfg.Log = s.log
	n, err := m3ua.New(cfg)
	if err != nil {
		return nil, err
	}
	s.node = n
	return s, nil
}

// Run keeps the links up until ctx ends.
func (s *Signalling) Run(ctx context.Context) { s.node.Run(ctx) }

// Status is the links' and destinations' state.
func (s *Signalling) Status() m3ua.Status { return s.node.Status() }

// cic reads the circuit identification code that starts an ISUP message in
// MTP3 user data. ITU: 12 bits in 2 octets, least significant first (Q.763
// §1.2). ANSI: 14 bits (OPEN: T1.113 not available; Wireshark reads it so).
func (s *Signalling) cic(b []byte) (uint16, error) {
	if len(b) < 3 {
		return 0, errors.New("shorter than a CIC and a message type")
	}
	v := uint16(b[0]) | uint16(b[1])<<8
	if s.variant == isup.ANSI {
		return v & 0x3fff, nil
	}
	return v & 0x0fff, nil
}

func (s *Signalling) transfer(link string, pd m3ua.ProtocolData) {
	if pd.SI != siISUP {
		s.Counters.OtherUser.Add(1)
		s.log.Info("m3ua: message for another user part dropped", "link", link, "si", pd.SI)
		return
	}
	cic, err := s.cic(pd.Data)
	var m *isup.Message
	if err == nil {
		m, err = isup.Decode(s.variant, pd.Data[2:])
	}
	if err != nil && !errors.Is(err, isup.ErrUnrecognized) {
		s.Counters.BadISUP.Add(1)
		s.log.Info("m3ua: unreadable ISUP", "link", link, "opc", pd.OPC.Format(s.format), "error", err)
		return
	}
	s.Counters.ISUP.Add(1)
	s.log.Info("m3ua: ISUP received, not handled: no circuits yet", "link", link,
		"opc", pd.OPC.Format(s.format), "cic", cic, "message", m.Type.String())
}
