package mgcf

import (
	"context"
	"log/slog"
	"sync/atomic"

	"vectorcore-ims/internal/h248"
)

// Media is H.248 toward media gateways, the Mn interface (TS 29.332): the
// gateways register here and stay under our control. TS 29.163 §4: the IM-MGW
// carries a call's speech; the MGCF tells it what to connect.
// Calls through it are SS7's (ss7.go). The gateway's Notify requests are
// answered and counted: we ask for no events (see ss7.go).
type Media struct {
	ctrl  *h248.Controller
	log   *slog.Logger
	calls atomic.Pointer[func(h248.Event)] // SS7, when calls go over circuits

	Notifies   atomic.Uint64 // Notify requests from gateways, answered
	Terminated atomic.Uint64 // termination service changes received
}

// NewMedia makes the controller from its settings (Config.H248).
func NewMedia(cfg h248.Config, log *slog.Logger) (*Media, error) {
	m := &Media{log: log.With("part", "megaco")}
	cfg.Handler = m.handle
	cfg.OnEvent = m.event
	cfg.Log = m.log
	c, err := h248.New(cfg)
	if err != nil {
		return nil, err
	}
	m.ctrl = c
	return m, nil
}

// Run accepts gateways until ctx ends.
func (m *Media) Run(ctx context.Context) error { return m.ctrl.Run(ctx) }

// Controller is the H.248 controller, for status and operator actions.
func (m *Media) Controller() *h248.Controller { return m.ctrl }

func (m *Media) event(e h248.Event) {
	if e.Kind == h248.EventTermination {
		m.Terminated.Add(1)
	}
	if f := m.calls.Load(); f != nil {
		(*f)(e)
	}
}

// handle answers a gateway's requests other than ServiceChange, which the
// controller answers itself.
func (m *Media) handle(_ context.Context, gw *h248.Gateway, t *h248.Transaction) ([]*h248.Action, *h248.Error) {
	var out []*h248.Action
	for _, a := range t.Actions {
		ra := &h248.Action{Context: a.Context}
		for _, c := range a.Commands {
			if !c.Type.Is(h248.NotifyToken.Long) {
				// TS 29.332 §A.2: an element we do not implement gets an error
				// such as 501 "Not Implemented". Commands after it are not run
				// (H.248.1 §8.2.2) unless it was optional.
				ra.Commands = nil
				ra.Error = &h248.Error{Code: 501, Text: "Not Implemented: " + c.Type.Long}
				if c.Optional {
					ra.Error = nil
					continue
				}
				break
			}
			m.Notifies.Add(1)
			m.log.Info("megaco: notify not used: no calls yet", "gateway", gw.Name(), "terminations", c.Terms)
			ra.Commands = append(ra.Commands, &h248.Command{Type: h248.NotifyToken, Wildcard: c.Wildcard, Terms: c.Terms})
		}
		out = append(out, ra)
	}
	return out, nil
}
