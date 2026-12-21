package m3ua

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

// Config is one ASP: our point code and the links to signalling gateways.
type Config struct {
	PointCode PointCode
	Format    Format
	// NI is the network indicator put in what we send (Q.704 §14.2.2).
	NI    uint8
	Links []LinkConfig
	// Destinations are the point codes we audit when a link becomes active
	// (RFC 4666 §4.5.3) and report on.
	Destinations []PointCode
	Timers       Timers
	// Streams is the number of SCTP streams asked for each way. Stream 0 is for
	// management, so DATA needs at least 2 (RFC 4666 §1.4.7).
	Streams uint16

	// OnTransfer gets every DATA message received on an active link for our
	// point code: the MTP-TRANSFER indication (RFC 4666 §5.5.1.1.2). It runs on
	// the link's own goroutine; it must not block.
	OnTransfer func(link string, pd ProtocolData)
	// OnEvent gets changes of state; it must not block either. May be nil.
	OnEvent func(Event)
	Log     *slog.Logger
}

// LinkConfig is one SCTP association to one SGP.
type LinkConfig struct {
	Name      string
	Remote    []netip.Addr // several addresses: SCTP multihoming
	Port      uint16
	Local     []netip.Addr // empty: the address of the route to Remote[0]
	LocalPort uint16       // 0: any
	// RoutingContext is sent in ASP Active and DATA when set (RFC 4666 §3.3.1:
	// needed when an association carries several routing keys).
	RoutingContext    *uint32
	NetworkAppearance *uint32
	ASPIdentifier     *uint32
	TrafficMode       TrafficMode
}

// Timers are the M3UA timers.
type Timers struct {
	// Ack is T(ack), RFC 4666 §4.3.4.1: how long to wait for an
	// acknowledgement before sending again (the RFC's default is 2 s).
	Ack time.Duration
	// Connect is how long an SCTP association may take to come up.
	Connect time.Duration
	// Reconnect is the wait after a lost association, and after an Error that
	// refused ASP Up or ASP Active, before trying again.
	Reconnect time.Duration
	// Beat is T(beat), RFC 4666 §4.3.4.6; 0 sends no BEAT (SCTP has its own
	// heartbeat). BEAT from the SGP is always answered.
	Beat time.Duration
}

// Check says what is wrong with the configuration.
func (c *Config) Check() error {
	var errs []error
	if c.PointCode >= 1<<c.Format.Bits() {
		errs = append(errs, fmt.Errorf("point code %d is more than %d bits", c.PointCode, c.Format.Bits()))
	}
	if c.NI > 3 {
		errs = append(errs, fmt.Errorf("network indicator %d: 0 to 3", c.NI))
	}
	if len(c.Links) == 0 {
		errs = append(errs, errors.New("no links"))
	}
	names := map[string]bool{}
	for _, l := range c.Links {
		if l.Name == "" || names[l.Name] {
			errs = append(errs, fmt.Errorf("link name %q is empty or used twice", l.Name))
		}
		names[l.Name] = true
		if len(l.Remote) == 0 || l.Port == 0 {
			errs = append(errs, fmt.Errorf("link %q: no remote address or port", l.Name))
		}
		if l.TrafficMode < Override || l.TrafficMode > Broadcast {
			errs = append(errs, fmt.Errorf("link %q: traffic mode %d", l.Name, l.TrafficMode))
		}
	}
	for _, d := range c.Destinations {
		if d >= 1<<c.Format.Bits() {
			errs = append(errs, fmt.Errorf("destination %d is more than %d bits", d, c.Format.Bits()))
		}
	}
	if c.Streams < 2 {
		errs = append(errs, fmt.Errorf("streams %d: at least 2", c.Streams))
	}
	if c.Timers.Ack <= 0 || c.Timers.Connect <= 0 || c.Timers.Reconnect <= 0 || c.Timers.Beat < 0 {
		errs = append(errs, errors.New("timers: ack, connect and reconnect must be more than 0, beat 0 or more"))
	}
	if c.OnTransfer == nil {
		errs = append(errs, errors.New("no OnTransfer"))
	}
	return errors.Join(errs...)
}

// EventKind is what an Event is about.
type EventKind uint8

const (
	// EventLink is a change of a link's ASP state.
	EventLink EventKind = iota
	// EventPause is MTP-PAUSE: a destination can no longer be reached through
	// any link (RFC 4666 §4.5.2.2).
	EventPause
	// EventResume is MTP-RESUME: a destination can be reached again.
	EventResume
	// EventCongestion is MTP-STATUS for congestion (SCON).
	EventCongestion
	// EventUserPart is MTP-STATUS for an unavailable user part (DUPU).
	EventUserPart
	// EventError is an Error message from the SGP.
	EventError
	// EventNotify is a Notify message from the SGP.
	EventNotify
)

// Event is a change the user may act on or log.
type Event struct {
	Kind  EventKind
	Link  string
	State ASPState  // EventLink
	PC    PointCode // Pause, Resume, Congestion, UserPart
	Level uint8     // Congestion
	User  uint16    // UserPart: the MTP3 user, 5 for ISUP
	Cause uint16    // UserPart: RFC 4666 §3.4.5
	Error ErrorCode // Error
	Text  string
}

// Node is the ASP: its links and what they can reach.
type Node struct {
	cfg   Config
	log   *slog.Logger
	links []*link

	mu        sync.Mutex
	available map[PointCode]bool // the configured destinations, last told to the user
}

// New makes a node; Run starts it.
func New(cfg Config) (*Node, error) {
	if err := cfg.Check(); err != nil {
		return nil, err
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	n := &Node{cfg: cfg, log: log, available: map[PointCode]bool{}}
	for _, lc := range cfg.Links {
		n.links = append(n.links, newLink(n, lc))
	}
	for _, d := range cfg.Destinations {
		n.available[d] = false
	}
	return n, nil
}

// Run keeps every link up until ctx ends, then takes them down (RFC 4666 §4.9 a)
// and returns.
func (n *Node) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, l := range n.links {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.run(ctx)
		}()
	}
	wg.Wait()
}

// Send is the MTP-TRANSFER request (RFC 4666 §5.5.1.1.1): it sends a user
// part's message to dpc through a link that is active and has not been told
// that dpc is unavailable. Links are chosen by SLS, so messages with one SLS
// keep their order. For ISUP the SLS is the low 4 bits of the CIC (Q.763
// §1.1 NOTE, Q.704 §2.2.4).
func (n *Node) Send(dpc PointCode, si, sls uint8, data []byte) error {
	var usable []*link
	for _, l := range n.links {
		if l.usable(dpc) {
			usable = append(usable, l)
		}
	}
	if len(usable) == 0 {
		return fmt.Errorf("%w: %s", ErrUnavailable, dpc.Format(n.cfg.Format))
	}
	pd := ProtocolData{OPC: n.cfg.PointCode, DPC: dpc, SI: si, NI: n.cfg.NI, SLS: sls, Data: data}
	return usable[int(sls)%len(usable)].sendData(pd)
}

// Available tells whether dpc can be reached through some active link.
func (n *Node) Available(dpc PointCode) bool {
	for _, l := range n.links {
		if l.usable(dpc) {
			return true
		}
	}
	return false
}

// recheck tells the user about configured destinations whose availability
// changed (RFC 4666 §4.5.2.2: only when the overall status changes).
func (n *Node) recheck() {
	n.mu.Lock()
	var events []Event
	for _, d := range n.cfg.Destinations {
		now := n.Available(d)
		if now != n.available[d] {
			n.available[d] = now
			k := EventPause
			if now {
				k = EventResume
			}
			events = append(events, Event{Kind: k, PC: d})
		}
	}
	n.mu.Unlock()
	for _, e := range events {
		n.event(e)
	}
}

func (n *Node) event(e Event) {
	switch e.Kind {
	case EventPause, EventResume:
		n.log.Info("m3ua: destination", "point_code", e.PC.Format(n.cfg.Format), "available", e.Kind == EventResume)
	}
	if n.cfg.OnEvent != nil {
		n.cfg.OnEvent(e)
	}
}

// Status is the node's state, for the API.
type Status struct {
	PointCode    string              `json:"point_code"`
	Links        []LinkStatus        `json:"links"`
	Destinations []DestinationStatus `json:"destinations"`
}

// LinkStatus is one link's state.
type LinkStatus struct {
	Name        string   `json:"name"`
	Remote      string   `json:"remote"`
	State       string   `json:"state" enum:"down,inactive,active"`
	ASState     string   `json:"as_state,omitempty"`
	Standby     bool     `json:"standby"`
	OutStreams  uint16   `json:"out_streams"`
	LastError   string   `json:"last_error,omitempty"`
	Since       string   `json:"since,omitempty"`
	DataIn      uint64   `json:"data_in"`
	DataOut     uint64   `json:"data_out"`
	Discarded   uint64   `json:"discarded"`
	ErrorsSent  uint64   `json:"errors_sent"`
	Unavailable []string `json:"unavailable,omitempty"`
	Congested   []string `json:"congested,omitempty"`
}

// DestinationStatus is one configured destination.
type DestinationStatus struct {
	PointCode string `json:"point_code"`
	Available bool   `json:"available"`
	// UserPartUnavailable is the last DUPU for it, if any.
	UserPartUnavailable string `json:"user_part_unavailable,omitempty"`
}

// Status returns the node's state.
func (n *Node) Status() Status {
	s := Status{PointCode: n.cfg.PointCode.Format(n.cfg.Format)}
	for _, l := range n.links {
		s.Links = append(s.Links, l.status())
	}
	for _, d := range n.cfg.Destinations {
		ds := DestinationStatus{PointCode: d.Format(n.cfg.Format), Available: n.Available(d)}
		for _, l := range n.links {
			if u := l.userPart(d); u != "" {
				ds.UserPartUnavailable = u
			}
		}
		s.Destinations = append(s.Destinations, ds)
	}
	return s
}
