package pcscf

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sip"
)

// engine answers like rtpengine: its address in c=, a new port in each m=.
type engine struct {
	mu   sync.Mutex
	got  []string
	sdp  []string // descriptions received
	fail string   // command that gets no reply
	port int
}

var (
	cmdRE   = regexp.MustCompile(`7:command\d+:(offer|answer|delete)`)
	connRE  = regexp.MustCompile(`(?m)^c=IN IP4 [0-9.]+`)
	mediaRE = regexp.MustCompile(`(?m)^m=audio \d+`)
	codecRE = regexp.MustCompile(`(?m)^a=(rtpmap|fmtp):.*\r\n`)
	rtcpRE  = regexp.MustCompile(`(?m)^a=rtcp:.*\r\n`)
)

func (e *engine) Exchange(_ context.Context, _ netip.AddrPort, b []byte) ([]byte, error) {
	s := string(b)
	e.mu.Lock()
	defer e.mu.Unlock()
	cmd := cmdRE.FindStringSubmatch(s)[1]
	e.got = append(e.got, cmd)
	if cmd == e.fail {
		return nil, errors.New("silent")
	}
	i := strings.Index(s, "v=0")
	if i < 0 {
		return []byte("d6:result2:oke"), nil
	}
	colon := strings.LastIndex(s[:i], ":")
	start := colon
	for start > 0 && s[start-1] >= '0' && s[start-1] <= '9' {
		start--
	}
	n, _ := strconv.Atoi(s[start:colon])
	e.sdp = append(e.sdp, s[i:i+n])
	e.port += 2
	body := connRE.ReplaceAllString(s[i:i+n], "c=IN IP4 198.18.9.9")
	body = rtcpRE.ReplaceAllString(body, "")
	body = codecRE.ReplaceAllString(body, "") // edits codecs
	body = mediaRE.ReplaceAllString(body, "m=audio "+strconv.Itoa(30000+e.port))
	return []byte("d6:result2:ok3:sdp" + strconv.Itoa(len(body)) + ":" + body + "e"), nil
}

func (e *engine) expect(t *testing.T, want string) {
	t.Helper()
	synctest.Wait()
	e.mu.Lock()
	defer e.mu.Unlock()
	if g := strings.Join(e.got, " "); g != want {
		t.Errorf("rtpengine got %q, want %q", g, want)
	}
}

func relayRig(t *testing.T, policy string, withRx bool) (*rig, *pcrf, *engine) {
	var r *rig
	f := &pcrf{code: 2001}
	change := func(s *Settings) { s.RxNoAnswer, s.RelayNoAnswer = rxReject, policy }
	if withRx {
		r, f = rxRig(t, change, f)
	} else {
		r = newRig(t, change)
		r.register()
	}
	e := &engine{}
	c, err := rtpengine.New(rtpengine.Config{Servers: []netip.AddrPort{netip.MustParseAddrPort("198.18.9.9:2223")},
		Timeout: time.Second, Retransmit: 100 * time.Millisecond, PingInterval: time.Hour}, e, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.p.UseRTPEngine(c); err != nil {
		t.Fatal(err)
	}
	return r, f, e
}

func through(t *testing.T, m *sip.Message, port string) {
	t.Helper()
	if s := string(m.Body); !strings.Contains(s, "c=IN IP4 198.18.9.9") || !strings.Contains(s, "m=audio "+port+" ") {
		t.Errorf("media does not use rtpengine:\n%s", s)
	}
	if !strings.Contains(string(m.Body), "a=rtpmap:104 AMR-WB") {
		t.Error("codecs are not as sent")
	}
	if m.Get("Content-Length") != strconv.Itoa(len(m.Body)) {
		t.Error("wrong Content-Length")
	}
}

// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frames 1-33
func TestRelayOutgoing(t *testing.T) {
	for _, withRx := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			r, f, e := relayRig(t, rxReject, withRx)
			inv := outgoing(r)
			through(t, inv, "30002")
			ring := withSDP(answer(inv, 183, "Contact", "<sip:198.18.25.105:5060>"), farSDP)
			through(t, r.to(r.in(sAddr, "tcp", ring), phone), "30004")
			out := r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
			through(t, out, "30004")
			r.to(r.in(sAddr, "tcp", okFor(inv)), phone) // sent again
			e.expect(t, "offer answer")                 // the same answer is asked for once
			if withRx {
				want := "permit in 17 from 198.18.3.50 to 198.18.9.9 30004|permit out 17 from 198.18.9.9 to 198.18.3.50 49120"
				if got := flows(f.got[0]); !strings.HasPrefix(strings.Join(got, "|"), want) {
					t.Errorf("flows are not those of the phone's bearer: %q", got)
				}
			}
			r.p.Close()
			e.expect(t, "offer answer delete")
		})
	}
}

// pcap: testdata/pcaps/volte-iphone-nokia-calls.pcap frames 28-40
func TestRelayIncoming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, e := relayRig(t, rxReject, true)
		msgs, _, _ := load(t, "volte-iphone-nokia-calls.pcap")
		inv := withSDP(msgs[27].Clone(), farSDP)
		inv.Set("Route", r.path())
		to := r.to(r.in(sAddr, "udp", inv), phone)
		through(t, to, "30002")
		ok := withSDP(answer(to, 200, "Contact", "<sip:198.18.3.50:5060>"), strings.NewReplacer("198.18.25.105", "198.18.3.50", "11760", "49120").Replace(farSDP))
		ok.Set("To", to.Get("To")+";tag=ue")
		through(t, r.to(r.in(phone, "tcp", ok), sAddr), "30004")
		want := "permit in 17 from 198.18.3.50 to 198.18.9.9 30002|permit out 17 from 198.18.9.9 to 198.18.3.50 49120"
		if got := flows(f.got[0]); !strings.HasPrefix(strings.Join(got, "|"), want) {
			t.Errorf("flows are not those of the phone's bearer: %q", got)
		}
		e.expect(t, "offer answer")
	})
}

func TestRelayNoAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // the offer: rejected
		r, _, e := relayRig(t, rxReject, false)
		e.fail = "offer"
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		if m := r.to(r.in(phone, "tcp", msgs[19]), phone); m.StatusCode != 500 {
			t.Errorf("got %d", m.StatusCode)
		}
		e.expect(t, "offer delete")
	})
	synctest.Test(t, func(t *testing.T) { // the offer: goes on
		r, _, e := relayRig(t, rxContinue, false)
		e.fail = "offer"
		inv := outgoing(r)
		e.fail = ""
		out := r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		if strings.Contains(string(inv.Body)+string(out.Body), "198.18.9.9") {
			t.Error("half of the call uses rtpengine")
		}
		e.expect(t, "offer")
	})
	synctest.Test(t, func(t *testing.T) { // the answer: always rejected
		r, _, e := relayRig(t, rxContinue, false)
		inv := outgoing(r)
		e.fail = "answer"
		out := r.in(sAddr, "tcp", okFor(inv))
		if m := r.to(out, phone); m.StatusCode != 500 {
			t.Errorf("got %d", m.StatusCode)
		}
		var ended []string
		for _, s := range out {
			if s.d.Addr == sAddr {
				ended = append(ended, s.m.Method)
			}
		}
		if strings.Join(ended, " ") != "ACK BYE" {
			t.Errorf("far side got %v", ended)
		}
		e.expect(t, "offer answer delete")
	})
}

// A call that starts without an offer: it comes in the 200, the answer in the
// ACK. A lost ACK comes again.
func TestRelayLateOffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, e := relayRig(t, rxReject, false)
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		first := msgs[19].Clone()
		phoneSDP := first.Body
		first.Body = nil
		first.Del("Content-Type")
		inv := r.to(r.in(phone, "tcp", first), sAddr)
		out := r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		through(t, out, "30002")
		rr, _ := uris(out, "Record-Route")
		for range 2 {
			ack := first.Clone()
			ack.Method = "ACK"
			n, _, _ := ack.CSeq()
			ack.Set("CSeq", strconv.Itoa(int(n))+" ACK")
			ack.Set("To", out.Get("To"))
			rev := []string{}
			for i := len(rr) - 1; i >= 0; i-- {
				rev = append(rev, rr[i])
			}
			ack.SetList("Route", bracket(rev))
			ack.RequestURI = "sip:198.18.25.105:5060"
			through(t, r.to(r.in(phone, "tcp", withSDP(ack, string(phoneSDP))), sAddr), "30004")
		}
		e.expect(t, "offer answer")
	})
}
