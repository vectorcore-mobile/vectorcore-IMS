package ecscf

import (
	"context"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// Heartbeat: an OPTIONS to the first hop of every route target, every
// emergency.heartbeat. 911 service providers ask the network that hands
// them calls for it (ref: Motorola VESTA Router i3 SIP and Basic SIP OSP
// interface specifications v3.0, assumption 12: "maintain the connection via
// heartbeat mechanism using SIP OPTIONS (during periods of inactivity)").
// RFC 3261 §11 — any final response shows the far end is there, whatever its
// code; a timeout or transport error shows it is not.
//
// The result is shown (API /status) and logged when it changes; it does not
// change routing: a PSAP that does not answer is tried anyway, then the next
// one (§5.11.3). OPEN: whether a PSAP whose heartbeat fails is to be skipped
// is a question for the 911 service provider; no clause covers it.
//
// OPEN: "during periods of inactivity" — sent at a fixed interval, calls or
// not, until the provider says otherwise.

// Beat is the heartbeat state of one first hop.
type Beat struct {
	URI      string    // first hop: the PSAP, IBCF or BGCF URI of a target
	Up       bool      // the last OPTIONS was answered
	Code     int       // its final response; 0 for none
	LastSent time.Time // zero before the first
	LastOK   time.Time // last time one was answered
	tried    bool
}

// Beats returns the heartbeat state, in route order.
func (e *ECSCF) Beats() []Beat {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Beat
	for _, u := range e.beatURIs() {
		if b := e.beats[u]; b != nil {
			out = append(out, *b)
		}
	}
	return out
}

// beatURIs lists each target's first hop once (§5.11.2 steps 6 a), 6 b), 8:
// the PSAP, the BGCF or the IBCF is the top Route entry). Routes are taken
// in URN order so the list is stable.
func (e *ECSCF) beatURIs() []string {
	var urns []string
	for u := range e.cfg().Routes {
		urns = append(urns, u)
	}
	slices.Sort(urns)
	var out []string
	for _, urn := range urns {
		for _, t := range e.cfg().Routes[urn] {
			first := t.PSAP
			switch {
			case t.BGCF != "":
				first = t.BGCF
			case t.IBCF != "":
				first = t.IBCF
			}
			if !slices.Contains(out, first) {
				out = append(out, first)
			}
		}
	}
	return out
}

// Start sends the heartbeat until ctx ends. It does nothing with
// emergency.heartbeat 0s or before Attach.
func (e *ECSCF) Start(ctx context.Context) {
	if e.cfg().Heartbeat <= 0 || e.layer == nil {
		return
	}
	e.mu.Lock()
	for _, u := range e.beatURIs() {
		e.beats[u] = &Beat{URI: u}
	}
	e.mu.Unlock()
	go func() {
		t := time.NewTicker(e.cfg().Heartbeat)
		defer t.Stop()
		for {
			for _, u := range e.beatURIs() {
				e.beat(u)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

var beatSeq atomic.Uint32

// options builds the OPTIONS of one heartbeat (RFC 3261 §11.1). The
// Request-URI is the hop's URI without "lr": it addresses that element.
func (e *ECSCF) optionsTo(hop string) *sip.Message {
	u, err := sip.ParseURI(hop)
	if err != nil {
		return nil
	}
	u.Params.Del("lr")
	m := &sip.Message{Method: "OPTIONS", RequestURI: u.String()}
	m.Add("Max-Forwards", "70")
	m.Add("From", "<sip:"+e.cfg().Host+">;tag="+sip.NewTag())
	m.Add("To", "<"+u.String()+">")
	m.Add("Call-ID", newICID()+"@"+e.cfg().Host)
	m.Add("CSeq", strconv.FormatUint(uint64(beatSeq.Add(1)), 10)+" OPTIONS")
	// §11.1 — Accept is included so the answer is about what we can take.
	m.Add("Accept", "application/sdp")
	m.Add("Content-Length", "0")
	return m
}

// beat sends one OPTIONS, to each address of the hop in turn until one gives
// a final response (RFC 3263 §4.3: 503 means the next address).
func (e *ECSCF) beat(hop string) {
	m := e.optionsTo(hop)
	if m == nil {
		return
	}
	dests := e.dests(m)
	e.mu.Lock()
	b := e.beats[hop]
	if b == nil { // a route added since start
		b = &Beat{URI: hop}
		e.beats[hop] = b
	}
	b.LastSent = time.Now()
	e.mu.Unlock()
	var send func(rest []transport.Dest)
	send = func(rest []transport.Dest) {
		if len(rest) == 0 {
			e.beatResult(hop, 0)
			return
		}
		out := m.Clone()
		out.Prepend("Via", e.layer.Via(rest[0], sip.NewBranch()).String())
		_, err := e.layer.Send(out, rest[0], e.cfg().Timers, txn.Callbacks{
			Response: func(r *sip.Message) {
				switch {
				case r.StatusCode == 503 && len(rest) > 1:
					send(rest[1:])
				case r.StatusCode >= 200:
					e.beatResult(hop, r.StatusCode)
				}
			},
			Failed: func(error) { send(rest[1:]) },
		})
		if err != nil {
			send(rest[1:])
		}
	}
	send(dests)
}

func (e *ECSCF) beatResult(hop string, code int) {
	e.mu.Lock()
	b := e.beats[hop]
	if b == nil {
		e.mu.Unlock()
		return
	}
	was, first := b.Up, b.Code == 0 && b.LastOK.IsZero() && !b.tried
	b.tried = true
	b.Code, b.Up = code, code != 0
	if b.Up {
		b.LastOK = time.Now()
	}
	up := b.Up
	e.mu.Unlock()
	switch {
	case up && !was:
		e.log.Info("heartbeat answered", "hop", hop, "code", code)
	case !up && (was || first):
		e.log.Warn("heartbeat not answered", "hop", hop)
	}
}
