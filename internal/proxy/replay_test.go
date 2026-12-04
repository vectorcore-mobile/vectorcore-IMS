package proxy

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

type packet struct {
	n        int
	at       time.Duration
	network  string
	src, dst netip.AddrPort
	data     []byte
}

// readPcap reads the output of tools/anonymize_pcap.py (raw IPv4).
func readPcap(t *testing.T, name string) (out []packet) {
	t.Helper()
	b, err := os.ReadFile("../../testdata/pcaps/" + name)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	for b = b[24:]; len(b) >= 16; {
		at := time.Duration(le.Uint32(b))*time.Second + time.Duration(le.Uint32(b[4:]))*time.Microsecond
		n := int(le.Uint32(b[8:]))
		ip := b[16 : 16+n]
		b = b[16+n:]
		l4 := ip[20:]
		p := packet{n: len(out) + 1, at: at, network: "udp", data: l4[8:]}
		if ip[9] == 6 {
			p.network, p.data = "tcp", l4[20:]
		}
		addr := func(ip, port []byte) netip.AddrPort {
			a, _ := netip.AddrFromSlice(ip)
			return netip.AddrPortFrom(a, binary.BigEndian.Uint16(port))
		}
		p.src, p.dst = addr(ip[12:16], l4[0:2]), addr(ip[16:20], l4[2:4])
		out = append(out, p)
	}
	return out
}

var captures = []string{"volte-iphone-nokia-calls.pcap", "volte-iphone-mo-remote-bye.pcap"}

// Every captured message must parse and survive being written again.
func TestCaptureCorpus(t *testing.T) {
	for _, name := range captures {
		for _, p := range readPcap(t, name) {
			m, err := sip.ParseDatagram(p.data)
			if err != nil {
				t.Errorf("%s %d: %v", name, p.n, err)
				continue
			}
			if _, err := m.TopVia(); err != nil {
				t.Errorf("%s %d: %v", name, p.n, err)
			}
			if _, _, err := m.CSeq(); err != nil {
				t.Errorf("%s %d: %v", name, p.n, err)
			}
			for _, h := range []string{"From", "To"} {
				if _, err := sip.ParseNameAddr(m.Get(h)); err != nil {
					t.Errorf("%s %d %s: %v", name, p.n, h, err)
				}
			}
			for _, h := range []string{"Route", "Record-Route", "Path", "Service-Route", "Contact", "P-Asserted-Identity", "P-Associated-URI"} {
				l, err := m.List(h)
				if err != nil {
					t.Errorf("%s %d %s: %v", name, p.n, h, err)
				}
				for _, v := range l {
					if _, err := sip.ParseNameAddr(v); err != nil {
						t.Errorf("%s %d %s %q: %v", name, p.n, h, v, err)
					}
				}
			}
			again, err := sip.ParseDatagram(m.Bytes())
			if err != nil || string(again.Bytes()) != string(m.Bytes()) || len(again.Headers) != len(m.Headers) {
				t.Errorf("%s %d: changed when written again (%v)", name, p.n, err)
			}
		}
	}
}

// replayRig routes by side only: from the S-CSCF to the phone and back.
type replayRig struct {
	t         *testing.T
	core, far netip.AddrPort
	mu        sync.Mutex
	sent      []out
}

func (r *replayRig) Local(u sip.URI) bool {
	return u.Host == "198.18.25.50" || u.Host == "pcscf.ims.mnc001.mcc001.3gppnetwork.org"
}
func (r *replayRig) Route(req *Request) Decision {
	to := r.core
	if req.Src.Remote.Addr() == r.core.Addr() {
		to = r.far
	}
	return Decision{Hops: []Hop{{Dest: transport.Dest{Network: "tcp", Addr: to}, Timers: timers}}}
}
func (r *replayRig) Send(d transport.Dest, b []byte, _ func(error)) {
	m, err := sip.ParseDatagram(b)
	if err != nil {
		r.t.Error(err)
	}
	r.mu.Lock()
	r.sent = append(r.sent, out{d, m})
	r.mu.Unlock()
}

func label(m *sip.Message) string {
	if m.IsRequest() {
		return m.Method
	}
	_, method, _ := m.CSeq()
	return fmt.Sprint(m.StatusCode, "/", method)
}

// Replays what reached Kamailio's P-CSCF and compares what each side gets.
func TestReplayCalls(t *testing.T) {
	pcscf := netip.MustParseAddr("198.18.25.50")
	core := netip.MustParseAddrPort("198.18.25.52:5060")
	phone := netip.MustParseAddrPort("198.18.3.50:5060")
	calls := 0
	for _, name := range captures {
		byCall := map[string][]packet{}
		var order []string
		for _, p := range readPcap(t, name) {
			m, _ := sip.ParseDatagram(p.data)
			id := m.Get("Call-ID")
			if m.Method == "INVITE" && byCall[id] == nil {
				order = append(order, id)
				byCall[id] = []packet{}
			}
			if byCall[id] != nil {
				byCall[id] = append(byCall[id], p)
			}
		}
		for _, id := range order {
			calls++
			t.Run(fmt.Sprintf("%s/%d", name, calls), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) { replay(t, byCall[id], pcscf, core, phone) })
			})
		}
	}
	if calls != 4 {
		t.Errorf("%d calls in the captures, want 4", calls)
	}
}

func replay(t *testing.T, packets []packet, pcscf netip.Addr, core, phone netip.AddrPort) {
	r := &replayRig{t: t, core: core, far: phone}
	log := slog.New(slog.DiscardHandler)
	p, err := New(Config{TimerC: timerC, Schemes: []string{"sip", "tel"}, Supported: []string{"sec-agree"}}, r, log)
	if err != nil {
		t.Fatal(err)
	}
	l, err := txn.New(txn.Config{SentBy: netip.AddrPortFrom(pcscf, 5060), MaxTransactions: 100,
		ServerTimers: func(transport.Source) txn.Timers { return timers }}, r, p, log)
	if err != nil {
		t.Fatal(err)
	}
	p.Attach(l, r)
	start, want := time.Now(), map[netip.Addr]string{}
	for _, pk := range packets {
		m, _ := sip.ParseDatagram(pk.data)
		if pk.src.Addr() == pcscf {
			want[pk.dst.Addr()] += label(m) + " "
			continue
		}
		time.Sleep(pk.at - packets[0].at - time.Since(start))
		if !m.IsRequest() {
			// The response answers Kamailio's Via; give it ours.
			_, method, _ := m.CSeq()
			found := false
			for _, o := range r.sent {
				if o.m.Method == method && o.dest.Addr.Addr() == pk.src.Addr() {
					v, _ := o.m.List("Via")
					m.SetList("Via", v)
					found = true
				}
			}
			if !found {
				t.Fatalf("packet %d answers a %s we did not send", pk.n, method)
			}
		}
		l.HandleSIP(transport.Source{Network: "tcp", Remote: pk.src, Local: netip.AddrPortFrom(pcscf, 5060)}, m)
		synctest.Wait()
	}
	got := map[netip.Addr]string{}
	for _, o := range r.sent {
		got[o.dest.Addr.Addr()] += label(o.m) + " "
	}
	for a := range want {
		if got[a] != want[a] {
			t.Errorf("to %s:\n got  %s\n want %s", a, got[a], want[a])
		}
	}
	for a := range got {
		if strings.TrimSpace(want[a]) == "" {
			t.Errorf("Kamailio sent nothing to %s, we sent %s", a, got[a])
		}
	}
	time.Sleep(10 * time.Minute)
	if c, s := l.Count(); c != 0 || s != 0 || p.Active() != 0 {
		t.Errorf("left behind: %d %d %d", c, s, p.Active())
	}
}
