// Package rtpengine controls rtpengine media servers with the ng protocol.
//
// ref: rtpengine 13.2.1.1 docs/ng_control_protocol.md (the protocol's only definition)
package rtpengine

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrNoAnswer means that no server answered in time.
var ErrNoAnswer = errors.New("rtpengine: no answer")

// ErrEnded means that the call is over.
var ErrEnded = errors.New("rtpengine: call has ended")

// Refused is an error reply.
type Refused struct{ Reason string }

func (r *Refused) Error() string { return "rtpengine: refused: " + r.Reason }

// Exchanger sends one command and returns the reply, without cookies.
type Exchanger interface {
	Exchange(ctx context.Context, server netip.AddrPort, payload []byte) ([]byte, error)
}

// Config configures a Client. Every field except Codecs is required.
type Config struct {
	Servers      []netip.AddrPort // in order of preference
	Timeout      time.Duration    // wait this long for one server
	Retransmit   time.Duration    // repeat a command this often
	PingInterval time.Duration    // look this often whether a server works
	Codecs       []string         // codecs to test at every server
}

// Validate reports every problem at once.
func (c Config) Validate() error {
	var errs []error
	if len(c.Servers) == 0 {
		errs = append(errs, errors.New("rtpengine.servers must name at least one server"))
	}
	seen := map[netip.AddrPort]bool{}
	for _, s := range c.Servers {
		if !s.IsValid() || s.Port() == 0 || s.Addr().IsUnspecified() || seen[s] {
			errs = append(errs, fmt.Errorf("rtpengine.servers: %v is not usable, or is there twice", s))
		}
		seen[s] = true
	}
	if c.Retransmit <= 0 || c.Timeout <= c.Retransmit {
		errs = append(errs, errors.New("rtpengine.retransmit must be positive and less than rtpengine.timeout"))
	}
	names := map[string]bool{}
	for _, n := range c.Codecs {
		if !validCodec(n) || names[strings.ToLower(n)] {
			errs = append(errs, fmt.Errorf("rtpengine.codecs: %q is not a codec name, or is there twice", n))
		}
		names[strings.ToLower(n)] = true
	}
	if c.PingInterval <= 0 {
		errs = append(errs, errors.New("rtpengine.ping_interval must be positive"))
	}
	return errors.Join(errs...)
}

type server struct {
	addr  netip.AddrPort
	state atomic.Int32

	mu     sync.Mutex
	codecs map[string]string // tested, by name
}

// States of a server.
const (
	unknown int32 = iota
	up
	down
)

// Status is what is known about one server.
type Status struct {
	Addr   netip.AddrPort
	State  string // unknown, up or down
	Codecs []Codec
}

// Client talks to the servers.
type Client struct {
	cfg     Config
	ex      Exchanger
	log     *slog.Logger
	servers []*server
	ending  sync.WaitGroup
	open    atomic.Int64

	// Counters are totals since start. Failed counts calls and changes that no
	// server handled, DeleteFailed calls that could not be deleted.
	Counters struct{ Commands, Failed, DeleteFailed atomic.Uint64 }
}

// New creates a Client. Nothing is sent yet.
func New(cfg Config, ex Exchanger, log *slog.Logger) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	c := &Client{cfg: cfg, ex: ex, log: log}
	for _, a := range cfg.Servers {
		c.servers = append(c.servers, &server{addr: a, codecs: map[string]string{}})
	}
	return c, nil
}

// Start pings every server until ctx ends.
func (c *Client) Start(ctx context.Context) {
	for _, s := range c.servers {
		go func() {
			t := time.NewTicker(c.cfg.PingInterval)
			defer t.Stop()
			tested := false
			for {
				_, err := c.command(ctx, s, dict{"command": "ping"}, "pong")
				if ctx.Err() != nil {
					return
				}
				c.mark(s, err)
				if err != nil {
					// It may come back with other codecs.
					tested = false
					s.mu.Lock()
					clear(s.codecs)
					s.mu.Unlock()
				} else if !tested {
					tested = c.testCodecs(ctx, s)
				}
				select {
				case <-t.C:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
}

func (c *Client) mark(s *server, err error) {
	now := up
	if err != nil {
		now = down
	}
	if s.state.Swap(now) == now {
		return
	}
	if err != nil {
		c.log.Error("rtpengine does not work", "server", s.addr, "err", err)
	} else {
		c.log.Info("rtpengine works", "server", s.addr)
	}
}

// Status lists the servers.
func (c *Client) Status() (out []Status) {
	for _, s := range c.servers {
		x := Status{Addr: s.addr, State: [...]string{"unknown", "up", "down"}[s.state.Load()]}
		s.mu.Lock()
		for _, n := range c.cfg.Codecs {
			state := s.codecs[n]
			if state == "" {
				state = codecUntested
			}
			x.Codecs = append(x.Codecs, Codec{n, state})
		}
		s.mu.Unlock()
		out = append(out, x)
	}
	return out
}

// Open returns how many calls use a server.
func (c *Client) Open() int { return int(c.open.Load()) }

// Wait waits until every ended call is deleted.
func (c *Client) Wait(ctx context.Context) {
	done := make(chan struct{})
	go func() { c.ending.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (c *Client) command(ctx context.Context, s *server, d dict, want string) (dict, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	b, err := c.ex.Exchange(ctx, s.addr, encode(nil, d))
	if err != nil {
		return nil, fmt.Errorf("%w from %v: %v", ErrNoAnswer, s.addr, err)
	}
	r, err := decode(b)
	if err != nil {
		return nil, err
	}
	if got, _ := r["result"].(string); got != want {
		why, _ := r["error-reason"].(string)
		if why == "" {
			why = got
		}
		return nil, &Refused{why}
	}
	return r, nil
}

// Call is one call at a server.
type Call struct {
	c     *Client
	id    string
	ended atomic.Bool

	// lock is held while a command waits for its reply: a later offer or answer
	// must not overtake an earlier one. The rest is guarded by it.
	lock   chan struct{}
	server *server   // the one that handles the call
	tried  []*server // those that may know the call
	// Results of the latest offer and of the one before, with their answers.
	cur, old map[[32]byte][]byte
}

// NewCall creates a call. id must not be used by any other call.
func (c *Client) NewCall(id string) *Call {
	return &Call{c: c, id: id, lock: make(chan struct{}, 1), cur: map[[32]byte][]byte{}}
}

// Media is a session description to change.
type Media struct {
	Answer bool
	// From is the tag of the side that made the offer and To that of the other,
	// "" if not known. In an answer too.
	From, To string
	// Trans names the SIP transaction. The same description seen again in it is
	// a repeat and gets the same result, without asking the server.
	Trans  string
	SDP    []byte
	Crypto Crypto
}

// Crypto are the SRTP options of one description: ng protocol keys
// "transport-protocol", "SDES", "DTLS" and "OSRTP"
// (ref: rtpengine docs/ng_control_protocol.md, informational).
type Crypto struct {
	// Protocol replaces the transport protocol toward the receiver, e.g.
	// "RTP/SAVP" (the server encrypts toward it) or "RTP/AVP" (decrypts).
	// "" keeps the one received.
	Protocol string
	// SDESOnly offers no DTLS-SRTP.
	SDESOnly bool
	// NoNewSuites adds no crypto suites to those received: with the same
	// suite chosen on both sides, the server passes the packets unchanged.
	NoNewSuites bool
	// NoSDES offers no SDES toward the receiver.
	NoSDES bool
	// NoSuites are crypto suites neither offered nor taken, e.g.
	// "NULL_HMAC_SHA1_80".
	NoSuites []string
	// OSRTP options (RFC 8643): "offer" makes a plain offer an
	// opportunistic one; "accept" takes a plain answer to one.
	OSRTP []string
}

// Transcode asks for codecs to be added to an offer.
type Transcode struct {
	Offered []string // codecs in the offer
	Add     []string // codecs to add, in order
}

// Turn sends the commands for one description.
type Turn struct {
	x *Call
	m Media
}

// Offer sends an offer. Codecs are added only as far as the server supports
// them, and only if it also supports one that is offered.
func (t *Turn) Offer(sdp []byte, tr Transcode) ([]byte, error) {
	return t.x.send(t.dict("offer", sdp), tr)
}

// OfferAgain sends an earlier offer of this call again, with the tags it had:
// to is the other side's tag as it was then, "" if it was not yet known. With
// another to-tag than the first time, the server (13.2.1.1 and 13.5.1) takes it
// for a new side with new ports, and the ports already sent are left unused.
func (t *Turn) OfferAgain(to string, sdp []byte, tr Transcode) ([]byte, error) {
	d := t.dict("offer", sdp)
	delete(d, "to-tag")
	if to != "" {
		d["to-tag"] = to
	}
	return t.x.send(d, tr)
}

// Answer sends an answer.
func (t *Turn) Answer(sdp []byte) ([]byte, error) {
	return t.x.send(t.dict("answer", sdp), Transcode{})
}

func (t *Turn) dict(command string, sdp []byte) dict {
	d := dict{"command": command, "call-id": t.x.id, "from-tag": t.m.From, "sdp": string(sdp),
		"replace": []string{"origin"}, "ICE": "remove"}
	if t.m.To != "" {
		d["to-tag"] = t.m.To
	}
	c := t.m.Crypto
	if c.Protocol != "" {
		d["transport-protocol"] = c.Protocol
	}
	if c.SDESOnly {
		d["DTLS"] = "off"
	}
	var sdes []string
	if c.NoSDES {
		sdes = append(sdes, "off")
	}
	if c.NoNewSuites {
		sdes = append(sdes, "nonew")
	}
	for _, n := range c.NoSuites {
		sdes = append(sdes, "no-"+n)
	}
	if len(sdes) > 0 {
		d["SDES"] = sdes
	}
	if len(c.OSRTP) > 0 {
		d["OSRTP"] = c.OSRTP
	}
	return d
}

// codec returns the codec option for a server, or nil.
func (tr Transcode) codec(s *server) dict {
	s.mu.Lock()
	defer s.mu.Unlock()
	can := func(name string) bool {
		for n, state := range s.codecs {
			if state == codecSupported && strings.EqualFold(n, name) {
				return true
			}
		}
		return false
	}
	var add []string
	for _, n := range tr.Add {
		if can(n) {
			add = append(add, n)
		}
	}
	for _, n := range tr.Offered {
		if len(add) > 0 && can(n) {
			return dict{"transcode": add}
		}
	}
	return nil
}

// Change lets the server put itself into a session description.
func (x *Call) Change(m Media) ([]byte, error) {
	return x.Do(m, func(t *Turn) ([]byte, error) {
		if m.Answer {
			return t.Answer(m.SDP)
		}
		return t.Offer(m.SDP, Transcode{})
	})
}

// Do runs f for a description that is not a repeat, one at a time for a call,
// and remembers what it returns.
func (x *Call) Do(m Media, f func(*Turn) ([]byte, error)) ([]byte, error) {
	x.lock <- struct{}{}
	defer func() { <-x.lock }()
	key := sha256.Sum256(fmt.Appendf(nil, "%t %q %q %q %q %+v", m.Answer, m.From, m.To, m.Trans, m.SDP, m.Crypto))
	for _, seen := range []map[[32]byte][]byte{x.cur, x.old} {
		if out, ok := seen[key]; ok {
			return out, nil
		}
	}
	if x.ended.Load() {
		return nil, ErrEnded
	}
	out, err := f(&Turn{x, m})
	if err != nil {
		x.c.Counters.Failed.Add(1)
		return nil, err
	}
	if !m.Answer {
		x.old, x.cur = x.cur, map[[32]byte][]byte{}
	}
	x.cur[key] = out
	return out, nil
}

// Started reports whether a server handles the call.
func (x *Call) Started() bool {
	x.lock <- struct{}{}
	defer func() { <-x.lock }()
	return x.server != nil
}

// send uses the call's server, or looks for one at the first offer.
func (x *Call) send(d dict, tr Transcode) ([]byte, error) {
	if x.server != nil {
		if c := tr.codec(x.server); c != nil {
			d["codec"] = c
		}
		return x.ask(x.server, d)
	}
	if d["command"] != "offer" {
		return nil, errors.New("rtpengine: answer without an offer")
	}
	var last error
	for _, skipped := range []bool{false, true} { // those that are down come last
		for _, s := range x.c.servers {
			if (s.state.Load() == down) != skipped {
				continue
			}
			if len(x.tried) == 0 {
				x.c.open.Add(1)
			}
			x.tried = append(x.tried, s)
			delete(d, "codec")
			if c := tr.codec(s); c != nil {
				d["codec"] = c
			}
			out, err := x.ask(s, d)
			if err == nil {
				x.server = s
				return out, nil
			}
			x.c.log.Error("rtpengine did not take a call", "server", s.addr, "call", x.id, "err", err)
			last = err
		}
	}
	// A repeat of the request starts again with every server.
	return nil, last
}

func (x *Call) ask(s *server, d dict) ([]byte, error) {
	x.c.Counters.Commands.Add(1)
	r, err := x.c.command(context.Background(), s, d, "ok")
	if err != nil {
		return nil, err
	}
	if w, _ := r["warning"].(string); w != "" {
		x.c.log.Warn("rtpengine warning", "server", s.addr, "call", x.id, "warning", w)
	}
	out, _ := r["sdp"].(string)
	if out == "" {
		return nil, &Refused{"no sdp in the reply"}
	}
	return []byte(out), nil
}

// End deletes the call. It does not wait, and may be called more than once.
func (x *Call) End() {
	if x.ended.Swap(true) {
		return
	}
	x.c.ending.Add(1)
	go func() {
		defer x.c.ending.Done()
		x.lock <- struct{}{}
		defer func() { <-x.lock }()
		if len(x.tried) == 0 {
			return
		}
		x.c.open.Add(-1)
		seen := map[*server]bool{}
		for _, s := range x.tried {
			if seen[s] {
				continue
			}
			seen[s] = true
			// Without from-tag the whole call goes, with every fork.
			// ref: rtpengine 13.2.1.1 daemon/call.c call_delete_branch
			x.c.Counters.Commands.Add(1)
			if _, err := x.c.command(context.Background(), s, dict{"command": "delete", "call-id": x.id}, "ok"); err != nil {
				// The server removes it by its own timeout.
				x.c.Counters.DeleteFailed.Add(1)
				x.c.log.Warn("call not deleted at rtpengine", "server", s.addr, "call", x.id, "err", err)
			}
		}
	}()
}
