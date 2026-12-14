package sipreg

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

var timers = txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 33 * time.Second}

// registrar is a fake transaction layer: it keeps each REGISTER and its
// callbacks for the test to answer.
type registrar struct {
	mu   sync.Mutex
	sent []sent
	down bool // Send fails
}

type sent struct {
	req *sip.Message
	cb  txn.Callbacks
}

func (f *registrar) Via(d transport.Dest, branch string) sip.Via {
	return sip.Via{Transport: "UDP", Host: "192.0.2.1", Port: 5060, Params: sip.Params{{Name: "branch", Value: branch, HasValue: true}}}
}

func (f *registrar) Send(req *sip.Message, _ transport.Dest, _ txn.Timers, cb txn.Callbacks) (*txn.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errors.New("down")
	}
	f.sent = append(f.sent, sent{req, cb})
	return &txn.Client{}, nil
}

// next returns the oldest REGISTER not yet taken.
func (f *registrar) next(t *testing.T) sent {
	t.Helper()
	synctest.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) == 0 {
		t.Fatal("no REGISTER sent")
	}
	s := f.sent[0]
	f.sent = f.sent[1:]
	return s
}

func (f *registrar) none(t *testing.T) {
	t.Helper()
	synctest.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) != 0 {
		t.Fatalf("unexpected REGISTER:\n%s", f.sent[0].req.Bytes())
	}
}

// answer responds to s with code and extra header fields.
func answer(s sent, code int, extra ...string) {
	r := sip.NewResponse(s.req, code, "reg1")
	for _, h := range extra {
		n, v, _ := strings.Cut(h, ": ")
		r.Add(n, v)
	}
	s.cb.Response(r)
	synctest.Wait()
}

func config() Config {
	return Config{Registrar: "sip:carrier.example", AOR: "sip:trunk1@carrier.example", Contact: "sip:trunk1@192.0.2.1:5060",
		User: "trunk1", Password: "secret", Expires: time.Hour, RefreshBefore: time.Minute,
		Retry: 30 * time.Second, RetryMax: 5 * time.Minute, Timers: timers,
		Resolve: func() []transport.Dest {
			return []transport.Dest{{Network: "udp", Addr: netip.MustParseAddrPort("198.51.100.1:5060")}}
		}}
}

func TestRegister(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &registrar{}
		c := Start(config(), f, slog.New(slog.DiscardHandler))
		s := f.next(t)
		m := s.req
		if m.RequestURI != "sip:carrier.example" || m.Get("To") != "<sip:trunk1@carrier.example>" ||
			m.Get("Contact") != "<sip:trunk1@192.0.2.1:5060>" || m.Get("Expires") != "3600" || tagOf(m.Get("From")) == "" {
			t.Errorf("REGISTER:\n%s", m.Bytes())
		}
		if c.Valid() || c.Status().State != Registering {
			t.Errorf("status %+v", c.Status())
		}
		// §22.2 — the challenge is answered once.
		answer(s, 401, `WWW-Authenticate: Digest realm="carrier.example", nonce="n1", qop="auth"`)
		s2 := f.next(t)
		if n, _, _ := s2.req.CSeq(); n != 2 || s2.req.Get("Call-ID") != m.Get("Call-ID") ||
			!strings.Contains(s2.req.Get("Authorization"), `username="trunk1"`) ||
			!strings.Contains(s2.req.Get("Authorization"), `uri="sip:carrier.example"`) {
			t.Errorf("answer:\n%s", s2.req.Bytes())
		}
		// The registrar grants less than asked, on our Contact.
		answer(s2, 200, "Contact: <sip:other@192.0.2.9>;expires=3600", "Contact: <sip:trunk1@192.0.2.1:5060>;expires=600")
		st := c.Status()
		if !c.Valid() || st.State != Registered || st.Until.Sub(time.Now()) != 10*time.Minute {
			t.Errorf("status %+v", st)
		}
		// §10.2.4 — refreshed RefreshBefore ahead, same Call-ID.
		time.Sleep(9*time.Minute - time.Second)
		f.none(t)
		time.Sleep(time.Second)
		r := f.next(t)
		if r.req.Get("Call-ID") != m.Get("Call-ID") || r.req.Get("Authorization") != "" {
			t.Errorf("refresh:\n%s", r.req.Bytes())
		}
		// The refresh fails: still valid until the binding expires.
		answer(r, 500, "Retry-After: 45")
		if st := c.Status(); !c.Valid() || st.State != Failed || st.Code != 500 {
			t.Errorf("status %+v", st)
		}
		time.Sleep(44 * time.Second)
		f.none(t)
		time.Sleep(time.Second)
		r = f.next(t)
		answer(r, 403)
		time.Sleep(time.Minute)
		if c.Valid() {
			t.Error("valid after expiry")
		}
		// Retry doubled: 30 s, then 60 s.
		r = f.next(t)
		// Stop with no binding: nothing sent.
		r.cb.Failed(errors.New("timeout"))
		synctest.Wait()
		c.Stop(context.Background())
		f.none(t)
		if c.Status().State != Unregistered {
			t.Errorf("status %+v", c.Status())
		}
	})
}

func TestUnregister(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &registrar{}
		c := Start(config(), f, slog.New(slog.DiscardHandler))
		answer(f.next(t), 200, "Expires: 3600")
		done := make(chan struct{})
		go func() { c.Stop(context.Background()); close(done) }()
		s := f.next(t)
		if s.req.Get("Expires") != "0" {
			t.Errorf("removal:\n%s", s.req.Bytes())
		}
		// A challenge to the removal is answered, still with Expires 0.
		answer(s, 407, `Proxy-Authenticate: Digest realm="carrier.example", nonce="n2"`)
		s = f.next(t)
		if s.req.Get("Expires") != "0" || s.req.Get("Proxy-Authorization") == "" {
			t.Errorf("removal again:\n%s", s.req.Bytes())
		}
		answer(s, 200)
		<-done
		if c.Valid() || c.Status().State != Unregistered {
			t.Errorf("status %+v", c.Status())
		}
	})
}

func TestIntervalTooBrief(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &registrar{}
		cfg := config()
		cfg.Expires = 60 * time.Second
		c := Start(cfg, f, slog.New(slog.DiscardHandler))
		defer func() {
			// The removal is never answered here: Stop gives up at ctx.
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			c.Stop(ctx)
		}()
		answer(f.next(t), 423, "Min-Expires: 1800")
		s := f.next(t)
		if s.req.Get("Expires") != "1800" {
			t.Errorf("after 423:\n%s", s.req.Bytes())
		}
		answer(s, 200)
		if !c.Valid() {
			t.Error("not valid")
		}
		// Granted 1800 s with no expires anywhere: what was asked.
		if d := time.Until(c.Status().Until); d != 30*time.Minute {
			t.Errorf("until %v", d)
		}
	})
}

func TestNoAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &registrar{down: true}
		c := Start(config(), f, slog.New(slog.DiscardHandler))
		synctest.Wait()
		if st := c.Status(); st.State != Failed || !strings.Contains(st.Reason, "no address") {
			t.Errorf("status %+v", st)
		}
		c.Stop(context.Background())
	})
}

func tagOf(v string) string {
	n, err := sip.ParseNameAddr(v)
	if err != nil {
		return ""
	}
	return n.Tag()
}
