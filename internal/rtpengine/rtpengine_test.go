package rtpengine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

var one, two = netip.MustParseAddrPort("192.0.2.1:2223"), netip.MustParseAddrPort("192.0.2.2:2223")

type fake struct {
	mu   sync.Mutex
	got  []string // server and command
	fail map[netip.AddrPort]bool
	bad  bool
}

func (f *fake) Exchange(_ context.Context, s netip.AddrPort, b []byte) ([]byte, error) {
	d, err := decode(b)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, s.Addr().String()+" "+d["command"].(string))
	if f.fail[s] {
		return nil, errors.New("silent")
	}
	if f.bad {
		return encode(nil, dict{"result": "error", "error-reason": "no ports"}), nil
	}
	r := dict{"result": "ok"}
	if v, ok := d["sdp"].(string); ok {
		r["sdp"] = "new " + v
	}
	return encode(nil, r), nil
}

func client(t *testing.T, f *fake) *Client {
	c, err := New(Config{Servers: []netip.AddrPort{one, two}, Timeout: time.Second, Retransmit: 100 * time.Millisecond, PingInterval: time.Hour}, f, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fake) expect(t *testing.T, want ...string) {
	t.Helper()
	if g := strings.Join(f.got, ", "); g != strings.Join(want, ", ") {
		t.Errorf("sent %s", g)
	}
	f.got = nil
}

func TestCall(t *testing.T) {
	f := &fake{}
	c := client(t, f)
	x := c.NewCall("a")
	offer := Media{From: "p", Trans: "1", SDP: []byte("o")}
	ans := Media{Answer: true, From: "p", To: "q", Trans: "1", SDP: []byte("a")}
	if _, err := x.Change(ans); err == nil {
		t.Error("answer first accepted")
	}
	for range 2 { // the repeats are not sent
		if b, err := x.Change(offer); err != nil || string(b) != "new o" {
			t.Fatal(string(b), err)
		}
		if b, err := x.Change(ans); err != nil || string(b) != "new a" {
			t.Fatal(string(b), err)
		}
	}
	f.expect(t, "192.0.2.1 offer", "192.0.2.1 answer")
	offer.Trans = "2" // a later offer with the same text is sent
	_, _ = x.Change(offer)
	_, _ = x.Change(ans) // a late repeat is not
	f.expect(t, "192.0.2.1 offer")
	if c.Open() != 1 {
		t.Error("not counted")
	}
	x.End()
	x.End()
	c.Wait(t.Context())
	f.expect(t, "192.0.2.1 delete")
	offer.Trans = "3"
	if _, err := x.Change(offer); !errors.Is(err, ErrEnded) || c.Open() != 0 {
		t.Error("change after the end", err)
	}
	f.expect(t)
}

// The SRTP options become the ng keys of the command.
func TestCrypto(t *testing.T) {
	var sent dict
	c, err := New(Config{Servers: []netip.AddrPort{one}, Timeout: time.Second, Retransmit: 100 * time.Millisecond, PingInterval: time.Hour},
		exchangeFunc(func(b []byte) []byte {
			sent, _ = decode(b)
			return encode(nil, dict{"result": "ok", "sdp": "x"})
		}), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	x := c.NewCall("c")
	_, _ = x.Change(Media{From: "p", Trans: "1", SDP: []byte("o"),
		Crypto: Crypto{Protocol: "RTP/SAVP", SDESOnly: true, NoNewSuites: true, NoSDES: true, NoSuites: []string{"NULL_HMAC_SHA1_80"}, OSRTP: []string{"offer"}}})
	want := map[string]string{"transport-protocol": "RTP/SAVP", "DTLS": "off", "SDES": "[off nonew no-NULL_HMAC_SHA1_80]", "OSRTP": "[offer]"}
	for k, v := range want {
		if got := fmt.Sprint(sent[k]); got != v {
			t.Errorf("%s = %s, want %s", k, got, v)
		}
	}
	_, _ = x.Change(Media{From: "p", Trans: "2", SDP: []byte("o")})
	for k := range want {
		if _, ok := sent[k]; ok {
			t.Errorf("%s sent without being asked", k)
		}
	}
}

type exchangeFunc func([]byte) []byte

func (f exchangeFunc) Exchange(_ context.Context, _ netip.AddrPort, b []byte) ([]byte, error) {
	d, _ := decode(b)
	if d["command"] == "ping" {
		return encode(nil, dict{"result": "pong"}), nil
	}
	return f(b), nil
}

func TestNextServer(t *testing.T) {
	f := &fake{fail: map[netip.AddrPort]bool{one: true}}
	c := client(t, f)
	x := c.NewCall("a")
	if _, err := x.Change(Media{From: "p", SDP: []byte("o")}); err != nil {
		t.Fatal(err)
	}
	x.End()
	c.Wait(t.Context())
	f.expect(t, "192.0.2.1 offer", "192.0.2.2 offer", "192.0.2.1 delete", "192.0.2.2 delete")
	if c.Counters.DeleteFailed.Load() != 1 {
		t.Error("failed delete not counted")
	}
	c.mark(c.servers[0], errors.New("x")) // down: comes last
	x = c.NewCall("b")
	_, _ = x.Change(Media{From: "p", SDP: []byte("o")})
	f.expect(t, "192.0.2.2 offer")
	f.fail[two] = true // a call never moves
	if _, err := x.Change(Media{From: "p", Trans: "2", SDP: []byte("o")}); !errors.Is(err, ErrNoAnswer) {
		t.Error(err)
	}
	f.expect(t, "192.0.2.2 offer")
	f.bad, f.fail = true, nil
	var no *Refused
	if _, err := c.NewCall("c").Change(Media{From: "p", SDP: []byte("o")}); !errors.As(err, &no) || no.Reason != "no ports" {
		t.Error(err)
	}
}

// The first two datagrams are lost; the repeats carry the same cookie.
func TestUDP(t *testing.T) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := l.LocalAddr().(*net.UDPAddr).AddrPort()
	go func() {
		buf := make([]byte, 2000)
		first := ""
		for i := 0; ; i++ {
			n, from, err := l.ReadFrom(buf)
			if err != nil {
				return
			}
			cookie, _, _ := strings.Cut(string(buf[:n]), " ")
			if i == 0 {
				first = cookie
			}
			if i >= 2 && cookie == first {
				_, _ = l.WriteTo([]byte("other d6:result3:bade"), from)
				_, _ = l.WriteTo([]byte(cookie+" d6:result4:ponge"), from)
			}
		}
	}()
	u, err := NewUDP([]netip.AddrPort{s}, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	c, err := New(Config{Servers: []netip.AddrPort{s}, Timeout: 5 * time.Second, Retransmit: 20 * time.Millisecond, PingInterval: time.Hour}, u, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	c.Start(t.Context())
	for i := 0; c.Status()[0].State != "up"; i++ {
		if i > 200 {
			t.Fatal("not up")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte("d6:result2:ok3:sdp3:v=04:listl1:ai-5ed1:bi1eeee"))
	f.Add([]byte("llllllllllllllllllllllllllllllllllllllllll"))
	f.Add([]byte("99999999999:a"))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := decode(b)
		if (err == nil) != (d != nil) {
			t.Error("result and error do not agree")
		}
	})
}
