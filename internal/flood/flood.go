// Package flood bans a source address that sends more than a set number of
// messages within a time window.
//
// Counting is per address, so the table is keyed by address: this is flood
// accounting, not the state of a registration or dialog. An entry lives for
// one window, or until its ban ends, so the table holds at most the addresses
// seen in the last window plus those banned.
package flood

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

// Config sets the limit. All fields are required.
type Config struct {
	Window time.Duration // length of one counting window
	Limit  int           // messages allowed in one window; one more bans
	Ban    time.Duration // how long a banned address is refused
}

func (c Config) validate() error {
	if c.Window <= 0 || c.Limit < 1 || c.Ban <= 0 {
		return errors.New("flood: window, limit and ban must be positive")
	}
	return nil
}

type entry struct {
	start  time.Time // of the current window
	count  int
	banned time.Time // end of the ban; zero if none
}

// Limiter counts messages per address.
type Limiter struct {
	cfg   Config
	mu    sync.Mutex
	seen  map[netip.Addr]*entry
	swept time.Time
}

func New(cfg Config) (*Limiter, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &Limiter{cfg: cfg, seen: map[netip.Addr]*entry{}}, nil
}

// Verdict is the result of counting one message.
type Verdict int

const (
	Allowed     Verdict = iota
	NewBan              // this message went over the limit: the address is now banned
	StillBanned         // the address was already banned
)

// Count counts one message from a and says whether it may pass.
func (l *Limiter) Count(a netip.Addr) Verdict {
	a = a.Unmap()
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)
	e := l.seen[a]
	if e == nil {
		e = &entry{start: now}
		l.seen[a] = e
	}
	if !e.banned.IsZero() {
		if now.Before(e.banned) {
			return StillBanned
		}
		*e = entry{start: now}
	}
	if now.Sub(e.start) >= l.cfg.Window {
		e.start, e.count = now, 0
	}
	e.count++
	if e.count > l.cfg.Limit {
		e.banned = now.Add(l.cfg.Ban)
		return NewBan
	}
	return Allowed
}

// Banned lists the addresses banned now, with the end of each ban.
func (l *Limiter) Banned() map[netip.Addr]time.Time {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[netip.Addr]time.Time{}
	for a, e := range l.seen {
		if now.Before(e.banned) {
			out[a] = e.banned
		}
	}
	return out
}

// sweep drops entries whose window and ban are over, at most once a window.
func (l *Limiter) sweep(now time.Time) {
	if now.Sub(l.swept) < l.cfg.Window {
		return
	}
	l.swept = now
	for a, e := range l.seen {
		if now.Sub(e.start) >= l.cfg.Window && !now.Before(e.banned) {
			delete(l.seen, a)
		}
	}
}
