package diameter

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"

	"vectorcore-ims/internal/diameter/codec"
)

// Policy says how a Pool chooses among working peers.
type Policy string

const (
	// Backup uses the first working peer, in the given order.
	Backup Policy = "backup"
	// RoundRobin takes the working peers in turn, one request each.
	RoundRobin Policy = "round_robin"
)

// Pool sends requests through several peers.
//
// With RoundRobin, requests of one Diameter session may use different peers.
// OPEN: do the DRAs need all requests of one Rx session (AAR, STR) on the same
// DRA? Check before RoundRobin is used with more than one DRA.
type Pool struct {
	peers  []*Peer
	policy Policy
	next   atomic.Uint64
	log    *slog.Logger
}

// NewPool creates a pool. Names and peer FQDNs must be unique.
func NewPool(log *slog.Logger, policy Policy, peers ...*Peer) (*Pool, error) {
	if len(peers) == 0 {
		return nil, errors.New("diameter: at least one peer is required")
	}
	if policy != Backup && policy != RoundRobin {
		return nil, errors.New("diameter: policy must be backup or round_robin")
	}
	seen := map[string]bool{}
	for _, p := range peers {
		for _, k := range []string{"name " + p.cfg.Name, "fqdn " + strings.ToLower(p.cfg.PeerFQDN)} {
			if seen[k] {
				return nil, errors.New("diameter: duplicate peer " + k)
			}
			seen[k] = true
		}
	}
	return &Pool{peers: peers, policy: policy, log: log}, nil
}

// Start runs every peer until ctx ends. It blocks.
func (p *Pool) Start(ctx context.Context) {
	var wg sync.WaitGroup
	for _, peer := range p.peers {
		wg.Go(func() { peer.Start(ctx) })
	}
	wg.Wait()
}

// Up reports whether at least one peer is open.
func (p *Pool) Up() bool {
	for _, x := range p.peers {
		if x.Status().State == StateOpen.String() {
			return true
		}
	}
	return false
}

// Status returns every peer's status in order of preference.
func (p *Pool) Status() []Status {
	out := make([]Status, len(p.peers))
	for i, peer := range p.peers {
		out[i] = peer.Status()
	}
	return out
}

// pick returns the first OPEN peer not yet tried, looking in the given order
// but starting at first. If none is OPEN it returns a
// REOPEN one.
//
// RFC 3539 §3.4.1 [5] keeps a REOPEN peer out of service until it has answered
// three watchdogs. That protects traffic when there is an alternate. With no
// alternate it would only fail requests, so the peer is used as a last resort.
func (p *Pool) pick(first int, tried map[*Peer]bool) (peer *Peer, lastResort bool) {
	for _, want := range []State{StateOpen, StateReopen} {
		for i := range p.peers {
			peer := p.peers[(first+i)%len(p.peers)]
			peer.mu.Lock()
			st := peer.state
			peer.mu.Unlock()
			if st == want && !tried[peer] {
				return peer, want == StateReopen
			}
		}
	}
	return nil, false
}

// Request sends req and waits for its answer. If the connection fails or turns
// SUSPECT first, the request goes to another peer (RFC 6733 §5.5.4). Each peer
// is tried at most once.
func (p *Pool) Request(ctx context.Context, req *codec.Message) (*codec.Message, error) {
	tried := map[*Peer]bool{}
	lastErr := ErrNotOpen
	first := 0
	if p.policy == RoundRobin {
		first = int((p.next.Add(1) - 1) % uint64(len(p.peers)))
	}
	for sent := false; ; {
		peer, lastResort := p.pick(first, tried)
		if peer == nil {
			return nil, lastErr
		}
		tried[peer] = true
		m := req
		if sent {
			// RFC 6733 §5.5.4, §3 — T flag set; End-to-End Identifier kept;
			// Hop-by-Hop Identifier new on the new connection.
			c := *req
			c.Header.Flags |= codec.FlagRetransmit
			c.Header.HopByHop = codec.NextHopByHop()
			m = &c
		}
		final := isFinal(req, peer)
		ans, err := peer.request(ctx, m, lastResort, func() bool {
			next, _ := p.pick(first, tried)
			return next != nil && !final
		})
		switch {
		case err == nil:
			return ans, nil
		case errors.Is(err, ErrClosed), errors.Is(err, ErrSuspect):
			// It may have been sent.
			sent = true
		case errors.Is(err, ErrNotOpen), errors.Is(err, ErrBusy):
			// Not sent on this peer.
		default:
			return nil, err
		}
		if final {
			// RFC 6733 §5.5.4 — the failed peer was the fixed destination.
			return nil, err
		}
		lastErr = err
		p.log.Warn("diameter failover", "from", peer.cfg.Name, "err", err)
	}
}

func isFinal(req *codec.Message, peer *Peer) bool {
	dh := req.FindAVP(codec.CodeDestinationHost, 0)
	return dh != nil && strings.EqualFold(string(dh.Data), peer.cfg.PeerFQDN)
}
