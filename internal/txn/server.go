package txn

import (
	"sync"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// Server is a server transaction.
type Server struct {
	// Req is the request. It must not be changed.
	Req *sip.Message
	Src transport.Source
	// Tag is the To tag for responses made here (RFC 3261 §8.2.6.2).
	Tag string
	// Arrival counts requests in the order they came from the network. Core
	// gets them on goroutines of their own, where that order can be lost.
	Arrival uint64
	// OnAckTimeout, if set before a final response, is called when no ACK came.
	OnAckTimeout func()

	l      *Layer
	key    string
	dest   transport.Dest
	timers Timers
	invite bool

	mu          sync.Mutex
	st          state
	last        []byte
	cancelled   bool
	interval    time.Duration
	retry, life *time.Timer // G or the RFC 4320 timer; H, I, J or L
}

func newServer(l *Layer, key string, src transport.Source, m *sip.Message) *Server {
	via, _ := m.TopVia()
	return &Server{Req: m, Src: src, Arrival: l.arrivals.Add(1), Tag: sip.NewTag(), l: l, key: key, dest: l.respDest(src, via),
		timers: l.cfg.ServerTimers(src), invite: m.Method == "INVITE"}
}

func (s *Server) start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.invite {
		// RFC 3261 §17.2.1
		s.st = proceeding
		s.send(sip.NewResponse(s.Req, 100, "").Bytes())
		return
	}
	// RFC 4320 §4.1 — 100 only after the time timer E needs to reach T2.
	var wait time.Duration
	for d := s.timers.T1; d < s.timers.T2; d = s.timers.next(d) {
		wait += d
	}
	s.retry = time.AfterFunc(wait, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.st == trying {
			s.st = proceeding
			s.send(sip.NewResponse(s.Req, 100, "").Bytes())
		}
	})
}

func (s *Server) reliable() bool { return s.dest.Network != "udp" }

func (s *Server) send(b []byte) {
	s.last = b
	s.l.tr.Send(s.dest, b, func(error) {
		// RFC 6026 §7.1 — an INVITE transaction stays, to absorb retransmissions.
		// RFC 3261 §17.2.4 — others end.
		if !s.invite {
			s.Terminate()
		}
	})
}

// ForwardLate sends a 2xx to an INVITE that comes after a final response
// that was not a 2xx. RFC 3261 §16.7 step 5 — "After a final response has
// been sent on the server transaction, the following responses MUST be
// forwarded immediately: Any 2xx response to an INVITE request". It goes
// where the transaction's responses go and does not change its state: a
// retransmitted INVITE still gets the earlier final response.
func (s *Server) ForwardLate(m *sip.Message) {
	s.l.tr.Send(s.dest, m.Bytes(), func(error) {})
}

// Reply answers with a response made here.
func (s *Server) Reply(code int) { s.Respond(sip.NewResponse(s.Req, code, s.Tag)) }

// Respond sends a response. It reports whether the state allowed it.
func (s *Server) Respond(m *sip.Message) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	code := m.StatusCode
	if s.st == accepted && code >= 200 && code < 300 {
		s.send(m.Bytes())
		return true
	}
	if s.st != trying && s.st != proceeding {
		return false
	}
	// RFC 4320 §4.1, §4.2
	if !s.invite && (code > 100 && code < 200 || code == 408) {
		return false
	}
	if code < 200 {
		s.st = proceeding
		s.send(m.Bytes())
		return true
	}
	if s.retry != nil {
		s.retry.Stop()
	}
	s.send(m.Bytes())
	switch {
	case !s.invite:
		s.st = completed
		s.linger(s.unreliable(s.timers.t64())) // J
	case code < 300:
		s.st = accepted
		s.linger(s.timers.t64()) // L, RFC 6026 §7.1
	default:
		s.st = completed
		if !s.reliable() {
			s.interval = s.timers.T1
			s.retry = time.AfterFunc(s.interval, s.timerG)
		}
		s.linger(s.timers.t64()) // H
	}
	return true
}

func (s *Server) timerG() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st != completed {
		return
	}
	s.send(s.last)
	s.interval = s.timers.next(s.interval)
	s.retry.Reset(s.interval)
}

func (s *Server) retransmit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Not in Trying (nothing sent yet), Confirmed or Accepted (RFC 6026 §7.1).
	if (s.st == proceeding || s.st == completed) && s.last != nil {
		s.send(s.last)
	}
}

// ack reports whether the ACK was absorbed. RFC 6026 §7.1 — in Accepted it
// goes to the core.
func (s *Server) ack() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch s.st {
	case completed:
		s.st = confirmed
		if s.retry != nil {
			s.retry.Stop()
		}
		s.linger(s.unreliable(s.timers.T4)) // I
		return true
	case accepted, terminated:
		return false
	}
	return true // Proceeding: nothing to acknowledge; Confirmed: repeated
}

func (s *Server) unreliable(d time.Duration) time.Duration {
	if s.reliable() {
		return 0
	}
	return d
}

func (s *Server) linger(d time.Duration) {
	if s.life != nil {
		s.life.Stop()
	}
	if d == 0 {
		s.terminate()
		return
	}
	s.life = time.AfterFunc(d, func() {
		s.mu.Lock()
		noAck := s.invite && s.st == completed
		s.terminate()
		s.mu.Unlock()
		if noAck && s.OnAckTimeout != nil {
			s.OnAckTimeout()
		}
	})
}

// Terminate ends the transaction without a response.
func (s *Server) Terminate() {
	s.mu.Lock()
	s.terminate()
	s.mu.Unlock()
}

func (s *Server) terminate() {
	if s.st == terminated {
		return
	}
	s.st = terminated
	if s.retry != nil {
		s.retry.Stop()
	}
	if s.life != nil {
		s.life.Stop()
	}
	s.l.mu.Lock()
	delete(s.l.servers, s.key)
	s.l.mu.Unlock()
}

// CancelEarly marks an unanswered request as cancelled, for a CANCEL that
// arrives before the owner knows the request. It reports false if a final
// response was already sent.
func (s *Server) CancelEarly() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st != trying && s.st != proceeding {
		return false
	}
	s.cancelled = true
	return true
}

// CancelledEarly reports whether CancelEarly was called.
func (s *Server) CancelledEarly() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancelled
}
