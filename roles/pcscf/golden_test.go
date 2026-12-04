package pcscf

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sip"
)

const goldenRTP = "volte-iphone-mo-transcoded-rtpengine.pcap"

// ngPair is one command to rtpengine and its reply, as captured.
type ngPair struct {
	frame      int
	cmd, reply string // without the cookie
}

// loadNG returns the captured control messages, pings left out.
func loadNG(t *testing.T, name string) []ngPair {
	b, err := os.ReadFile("../../testdata/pcaps/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out []ngPair
	frame := 0
	for b = b[24:]; len(b) >= 16; {
		frame++
		n := int(binary.LittleEndian.Uint32(b[8:]))
		ip := b[16 : 16+n]
		b = b[16+n:]
		if ip[9] != 17 {
			continue
		}
		_, msg, _ := strings.Cut(string(ip[28:]), " ")
		switch {
		case binary.BigEndian.Uint16(ip[22:24]) == ngPort && !strings.Contains(msg, "4:ping"):
			out = append(out, ngPair{frame: frame, cmd: msg})
		case binary.BigEndian.Uint16(ip[20:22]) == ngPort && !strings.Contains(msg, "4:pong"):
			out[len(out)-1].reply = msg
		}
	}
	return out
}

var (
	callIDRE = regexp.MustCompile(`7:call-id(\d+):`)
	testRE   = regexp.MustCompile(`9:transcodel\d+:([^e]+)e`)
)

// sameCall replaces the call-id, whose second half is a random token.
func sameCall(s string) string {
	m := callIDRE.FindStringSubmatchIndex(s)
	if m == nil {
		return s
	}
	n, _ := strconv.Atoi(s[m[2]:m[3]])
	return s[:m[0]] + "7:call-id1:X" + s[m[1]+n:]
}

// golden answers like the captured rtpengine and checks that each command is
// the one the lab build sent.
type golden struct {
	t     *testing.T
	mu    sync.Mutex
	tests map[string]ngPair // codec tests by codec, and their deletes by call-id
	calls []ngPair
	next  int
}

func newGolden(t *testing.T, all []ngPair) *golden {
	g := &golden{t: t, tests: map[string]ngPair{}}
	for _, p := range all {
		if !strings.Contains(p.cmd, "codec-test-") {
			g.calls = append(g.calls, p)
		} else if m := testRE.FindStringSubmatch(p.cmd); m != nil {
			g.tests[m[1]] = p
		} else {
			g.tests["delete"] = p
		}
	}
	return g
}

func (g *golden) Exchange(_ context.Context, _ netip.AddrPort, b []byte) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := string(b) // the client adds the cookie
	if strings.Contains(s, "4:ping") {
		return []byte("d6:result4:ponge"), nil
	}
	if strings.Contains(s, "codec-test-") {
		key := "delete"
		if m := testRE.FindStringSubmatch(s); m != nil {
			key = m[1]
		}
		p, ok := g.tests[key]
		if !ok {
			g.t.Errorf("codec test not in the capture: %s", s)
			return nil, context.DeadlineExceeded
		}
		return []byte(p.reply), nil
	}
	if g.next >= len(g.calls) {
		g.t.Errorf("command not in the capture: %.200s", s)
		return nil, context.DeadlineExceeded
	}
	p := g.calls[g.next]
	g.next++
	if sameCall(s) != sameCall(p.cmd) {
		g.t.Errorf("command differs from frame %d:\ngot  %q\nwant %q", p.frame, sameCall(s), sameCall(p.cmd))
	}
	return []byte(p.reply), nil
}

// Replays a captured call that rtpengine transcoded, AMR-WB on the phone's side
// and PCMU on the other: every SIP body and rtpengine command must be as captured.
// pcap: testdata/pcaps/volte-iphone-mo-transcoded-rtpengine.pcap frames 3-34
// (codec tests), 37-46 (registration), 61-84 (call).
func TestReplayTranscodedCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		all := []string{"AMR-WB", "AMR", "EVS", "PCMA", "PCMU", "G722", "opus", "G729"}
		r := newRig(t, func(s *Settings) { s.RelayNoAnswer, s.Transcode = rxReject, all })
		msgs, src, network := load(t, goldenRTP)
		g := newGolden(t, loadNG(t, goldenRTP))
		c, err := rtpengine.New(rtpengine.Config{Servers: []netip.AddrPort{netip.MustParseAddrPort("198.18.25.60:2223")},
			Timeout: time.Second, Retransmit: 250 * time.Millisecond, PingInterval: 10 * time.Second, Codecs: all}, g, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if err := r.p.UseRTPEngine(c); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c.Start(ctx)
		synctest.Wait()

		play := func(frame int) []sent { return r.in(src[frame-1], network[frame-1], msgs[frame-1]) }
		// reply plays a captured response to req, as we sent req this time.
		reply := func(frame int, req *sip.Message) []sent {
			m := msgs[frame-1].Clone()
			v, _ := req.List("Via")
			m.SetList("Via", v)
			return r.in(src[frame-1], network[frame-1], m)
		}
		iphone := src[36]
		body := func(got *sip.Message, frame int) {
			t.Helper()
			if want := msgs[frame-1].Body; !bytes.Equal(got.Body, want) {
				t.Errorf("body differs from frame %d:\ngot\n%s\nwant\n%s", frame, got.Body, want)
			}
		}

		first := r.to(play(37), icscf1)
		r.to(reply(40, first), iphone)
		second := r.to(play(42), icscf1)
		if r.to(reply(45, second), iphone).StatusCode != 200 {
			t.Fatal("not registered")
		}

		inv := r.to(play(61), sAddr)
		// The capture has the lab run's Record-Route; each run makes its own.
		ours := inv.Get("Record-Route")
		mine := func(m *sip.Message) *sip.Message {
			rr, _ := m.List("Record-Route")
			for i, v := range rr {
				if strings.Contains(v, "@"+self.Addr().String()) {
					rr[i] = ours
				}
			}
			m.SetList("Record-Route", rr)
			return m
		}
		body(inv, 65)
		r.to(reply(67, inv), iphone)
		ok := mine(msgs[68].Clone())
		v, _ := inv.List("Via")
		ok.SetList("Via", v)
		out := r.to(r.in(src[68], network[68], ok), iphone)
		body(out, 72)
		if l := r.p.Calls(); len(l) != 1 || !l[0].Transcoded || l[0].PhoneCodec != "AMR-WB" || l[0].FarCodec != "PCMU" {
			t.Errorf("calls: %+v", l)
		}

		rr, _ := out.List("Record-Route")
		slices.Reverse(rr)
		ack := msgs[72].Clone()
		ack.SetList("Route", rr)
		r.to(r.in(src[72], network[72], ack), sAddr)
		bye := msgs[78].Clone()
		bye.Set("Route", ours)
		b := r.to(r.in(src[78], network[78], bye), iphone)
		r.in(src[80], network[80], sip.NewResponse(b, 200, "OK"))
		if len(r.p.Calls()) != 0 {
			t.Error("call not ended")
		}
		synctest.Wait()
		g.mu.Lock()
		if g.next != 3 {
			t.Errorf("%d of the call's 3 commands sent", g.next)
		}
		g.mu.Unlock()
		cancel()
	})
}
