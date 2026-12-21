package mgcf

import (
	"context"
	"log/slog"
	"sync/atomic"

	"vectorcore-ims/internal/circuit"
	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/m3ua"
)

// Signalling is ISUP over M3UA to signalling gateways (TS 29.163 §7.2.2): the
// MGCF is an ASP and the SGs carry its ISUP to the SS7 network. Its circuits
// are kept by the circuit package: blocking, reset and the rest of Q.764
// circuit supervision.
//
// Calls on the circuits are SS7's (ss7.go), when a trunk is over circuits;
// otherwise call messages are counted and logged, and nothing is answered:
// the far exchange's own timers end what it started.
type Signalling struct {
	node     *m3ua.Node
	circuits *circuit.Manager
	format   m3ua.Format
	log      *slog.Logger
	calls    atomic.Pointer[func(opc uint32, cic uint16, m *isup.Message)] // SS7, when calls go over circuits

	Counters SignallingCounters
}

// SignallingCounters count what came in over M3UA.
type SignallingCounters struct {
	ISUP      atomic.Uint64 // ISUP messages read
	BadISUP   atomic.Uint64 // ISUP messages that could not be read
	Calls     atomic.Uint64 // call messages
	OtherUser atomic.Uint64 // messages for other user parts (SCCP, ...), dropped
}

// Q.704 §14.2.1 — service indicator of ISUP.
const siISUP = 5

// NewSignalling makes the M3UA side and the circuits from their settings.
func NewSignalling(cfg m3ua.Config, cc circuit.Config, log *slog.Logger) (*Signalling, error) {
	s := &Signalling{format: cfg.Format, log: log.With("part", "sigtran")}
	cc.Send = func(dpc uint32, sls uint8, data []byte) error {
		return s.node.Send(m3ua.PointCode(dpc), siISUP, sls, data)
	}
	cc.OnMessage = s.callMessage
	cc.FormatPC = func(v uint32) string { return m3ua.PointCode(v).Format(s.format) }
	cc.Log = s.log
	mgr, err := circuit.New(cc)
	if err != nil {
		return nil, err
	}
	s.circuits = mgr
	cfg.OnTransfer = s.transfer
	cfg.OnEvent = s.mtpEvent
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

// Circuits is the circuit manager.
func (s *Signalling) Circuits() *circuit.Manager { return s.circuits }

// mtpEvent passes MTP-PAUSE, MTP-RESUME and MTP-STATUS (user part) to ISUP.
func (s *Signalling) mtpEvent(e m3ua.Event) {
	switch e.Kind {
	case m3ua.EventPause:
		s.circuits.Pause(uint32(e.PC))
	case m3ua.EventResume:
		s.circuits.Resume(uint32(e.PC))
	case m3ua.EventUserPart:
		if e.User == siISUP {
			s.circuits.UserPart(uint32(e.PC), int(e.Cause))
		}
	}
}

func (s *Signalling) transfer(link string, pd m3ua.ProtocolData) {
	if pd.SI != siISUP {
		s.Counters.OtherUser.Add(1)
		s.log.Info("m3ua: message for another user part dropped", "link", link, "si", pd.SI)
		return
	}
	if err := s.circuits.Receive(uint32(pd.OPC), pd.Data); err != nil {
		s.Counters.BadISUP.Add(1)
		s.log.Info("isup: unreadable message", "link", link, "opc", pd.OPC.Format(s.format), "error", err)
		return
	}
	s.Counters.ISUP.Add(1)
}

func (s *Signalling) callMessage(opc uint32, cic uint16, m *isup.Message) {
	s.Counters.Calls.Add(1)
	if f := s.calls.Load(); f != nil {
		(*f)(opc, cic, m)
		return
	}
	s.log.Info("isup: call message not handled: no trunk takes calls over circuits",
		"opc", m3ua.PointCode(opc).Format(s.format), "cic", cic, "message", m.Type.String())
}
