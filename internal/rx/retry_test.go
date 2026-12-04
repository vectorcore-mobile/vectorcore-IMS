package rx

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/diameter/codec"
)

// script answers each request with the next result; 0 means no answer.
type script struct {
	mu      sync.Mutex
	results []uint32
	got     []*codec.Message
	down    bool
	extra   []*codec.AVP // added to every answer
}

func (s *script) Up() bool { s.mu.Lock(); defer s.mu.Unlock(); return !s.down }

func (s *script) Request(_ context.Context, m *codec.Message) (*codec.Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := *m
	s.got = append(s.got, &c)
	code := uint32(2001)
	if len(s.results) > 0 {
		code, s.results = s.results[0], s.results[1:]
	}
	if code == 0 {
		return nil, errors.New("no peer")
	}
	return codec.NewAnswer(m).Add(u32(codec.CodeResultCode, 0, code)).Add(s.extra...).Build(), nil
}

// opened returns a session the server knows, with the script reset.
func opened(t *testing.T, cfg Config, s *script) (*Client, *Session) {
	c, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	c.Attach(s)
	ses := c.NewSession(nil)
	if err := ses.Authorize(Request{Media: []Media{{Number: 1}}}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.got = nil
	s.mu.Unlock()
	return c, ses
}

func retryConfig() Config {
	return Config{LocalFQDN: "p", LocalRealm: "r", DestinationRealm: "d", AnswerTimeout: time.Second,
		RetryInterval: 30 * time.Second, RetryFor: 10 * time.Minute}
}

// RFC 6733 §3, §5.5.4 — a Session-Termination with no answer is sent again
// with the T flag, the same End-to-End Identifier and a new Hop-by-Hop one.
func TestTerminationSentAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &script{}
		c, ses := opened(t, retryConfig(), s)
		s.mu.Lock()
		s.results = []uint32{0, 3002, 4001, 2001} // nothing, not delivered, busy, done
		s.mu.Unlock()
		ses.End()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.got) != 4 {
			t.Fatalf("%d tries, want 4", len(s.got))
		}
		first := s.got[0].Header
		if first.Flags&codec.FlagRetransmit != 0 {
			t.Error("T flag on the first try")
		}
		for _, m := range s.got[1:] {
			h := m.Header
			if h.Flags&codec.FlagRetransmit == 0 || h.EndToEnd != first.EndToEnd || h.HopByHop == first.HopByHop {
				t.Errorf("retry header %+v, first %+v", h, first)
			}
		}
		if c.Open() != 0 || c.TerminateFailed.Load() != 0 {
			t.Error("session still counted, or counted as failed")
		}
	})
}

// A permanent failure is not tried again; nor is anything with RetryFor 0; and
// tries stop after RetryFor.
func TestTerminationGivesUp(t *testing.T) {
	for _, c := range []struct {
		name    string
		results []uint32
		retry   time.Duration
		tries   int
	}{
		{"permanent", []uint32{5002}, 10 * time.Minute, 1},
		{"no retry", []uint32{0}, 0, 1},
		{"no retry, no interval", []uint32{0, 0}, -1, 1},                // the hang found 2026-12-04
		{"time is up", []uint32{0, 0, 0, 0, 0, 0}, 90 * time.Second, 4}, // at 0, 30, 60 and 90 s
	} {
		synctest.Test(t, func(t *testing.T) {
			s := &script{}
			cfg := retryConfig()
			cfg.RetryFor = c.retry
			if c.retry < 0 {
				cfg.RetryFor, cfg.RetryInterval = 0, 0
			}
			cl, ses := opened(t, cfg, s)
			s.mu.Lock()
			s.results = c.results
			s.mu.Unlock()
			ses.End()
			time.Sleep(20 * time.Minute)
			synctest.Wait()
			s.mu.Lock()
			defer s.mu.Unlock()
			if len(s.got) != c.tries || cl.TerminateFailed.Load() != 1 || cl.Open() != 0 {
				t.Errorf("%s: %d tries, %d failed", c.name, len(s.got), cl.TerminateFailed.Load())
			}
		})
	}
}

func TestReachable(t *testing.T) {
	s := &script{}
	c, _ := New(retryConfig(), slog.New(slog.DiscardHandler))
	c.Attach(s)
	if !c.Reachable() {
		t.Error("up but not reachable")
	}
	s.down = true
	if c.Reachable() {
		t.Error("down but reachable")
	}
}
