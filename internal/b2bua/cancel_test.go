package b2bua

import (
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

func cancelReq() string {
	return strings.Replace(strings.Replace(invite("", ""), "INVITE sip", "CANCEL sip", 1), "10 INVITE", "10 CANCEL", 1)
}

// A call cancelled or released before the answer: the target gets a CANCEL
// once it sent any provisional response, a 100 too, and a call whose target
// sends no final response is given up after 64*T1, also when it goes on
// ringing after the CANCEL (RFC 3261 §9.1).
func TestCancelNoFinal(t *testing.T) {
	for _, release := range []bool{false, true} {
		for _, first := range []int{0, 100, 180} { // before the CANCEL; 0: none
			for _, later := range []int{100, 180} { // after it
				synctest.Test(t, func(t *testing.T) {
					r := newRig(t)
					defer r.e.Close()
					r.alice.send(inAddr, invite("", sdp))
					bInv := r.bob.expect("INVITE")
					ring := func(code int) {
						tag := "bob1"
						if code == 100 {
							tag = ""
						}
						r.bob.reply(outAddr, bInv, code, tag, "", "")
					}
					if first != 0 {
						ring(first)
					}
					if first == 180 {
						r.alice.expect("180 INVITE")
					}
					why := "cancelled"
					if release {
						why = "operator"
						r.e.Calls()[0].Release(why)
						r.alice.expect("480 INVITE")
					} else {
						r.alice.send(inAddr, cancelReq())
						r.alice.expect("200 CANCEL")
						r.alice.expect("487 INVITE")
					}
					if first == 0 {
						r.bob.none()
						ring(later)
					}
					r.bob.reply(outAddr, r.bob.expect("CANCEL"), 200, "bob1", "", "")
					time.Sleep(timers.T1)
					ring(later)
					if release {
						r.e.Calls()[0].Release("again")
					}
					time.Sleep(62 * timers.T1)
					synctest.Wait()
					if len(r.e.Calls()) != 1 {
						t.Errorf("release %v, %d, %d: ended before 64*T1", release, first, later)
					}
					time.Sleep(2 * timers.T1)
					if got := r.h.endedWith(); len(r.e.Calls()) != 0 || !slices.Equal(got, []string{why}) {
						t.Errorf("release %v, %d, %d: %d calls left, ended %v", release, first, later, len(r.e.Calls()), got)
					}
					r.alice.none()
					r.bob.none()
				})
			}
		}
	}
}

// A 200 that crosses the end of a call released here is acknowledged and
// ended (RFC 3261 §13.2.2.4).
func TestReleaseCrossing2xx(t *testing.T) {
	for _, first := range []int{0, 100, 180} {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t)
			defer r.e.Close()
			r.alice.send(inAddr, invite("", sdp))
			bInv := r.bob.expect("INVITE")
			switch first {
			case 100:
				r.bob.reply(outAddr, bInv, 100, "", "", "")
			case 180:
				r.bob.reply(outAddr, bInv, 180, "bob1", "", "")
				r.alice.expect("180 INVITE")
			}
			r.e.Calls()[0].Release("operator")
			r.alice.expect("480 INVITE")
			if first != 0 {
				r.bob.expect("CANCEL")
			}
			r.bob.reply(outAddr, bInv, 200, "bob1", "", sdp)
			r.bob.expect("ACK")
			r.bob.expect("BYE")
			r.alice.none()
			if got := r.h.endedWith(); len(r.e.Calls()) != 0 || !slices.Equal(got, []string{"operator"}) {
				t.Errorf("%d: ended %v", first, got)
			}
		})
	}
}

// A released call whose target answers the CANCEL as it should.
func TestReleaseBeforeAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("", sdp))
		bInv := r.bob.expect("INVITE")
		r.bob.reply(outAddr, bInv, 180, "bob1", "", "")
		r.alice.expect("180 INVITE")
		r.e.Calls()[0].Release("operator")
		r.alice.expect("480 INVITE")
		r.bob.reply(outAddr, r.bob.expect("CANCEL"), 200, "bob1", "", "")
		r.bob.reply(outAddr, bInv, 487, "bob1", "", "")
		r.bob.expect("ACK")
		r.alice.none()
		if got := r.h.endedWith(); len(r.e.Calls()) != 0 || !slices.Equal(got, []string{"operator"}) {
			t.Errorf("ended %v", got)
		}
	})
}

// lookLayer tells the test which INVITE a CANCEL was found to be for.
type lookLayer struct {
	Layer
	found func(*txn.Server)
}

func (l lookLayer) FindInvite(m *sip.Message) *txn.Server {
	inv := l.Layer.FindInvite(m)
	l.found(inv)
	return inv
}

// A CANCEL while the INVITE is being routed (RFC 3261 §9.2): the INVITE is
// marked before its call is looked for. The other way round, a call made in
// between would miss the CANCEL. The engine's lock is held here, so the
// lookup cannot finish before the mark was seen.
func TestCancelWhileRouted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		route, routed := r.h.route, make(chan struct{})
		r.h.route = func(in *Incoming) Decision {
			<-routed
			return route(in)
		}
		r.inside.Layer = lookLayer{r.inside.Layer, func(inv *txn.Server) {
			r.e.mu.Lock()
			go func() {
				defer close(routed)
				defer r.e.mu.Unlock()
				for range 1_000_000 {
					if inv.CancelledEarly() {
						return
					}
					runtime.Gosched()
				}
				t.Error("the call was looked for before the INVITE was marked")
			}()
		}}
		r.alice.send(inAddr, invite("", sdp))
		r.alice.send(inAddr, cancelReq())
		r.alice.expect("200 CANCEL")
		r.alice.expect("487 INVITE")
		r.bob.none()
		if got := r.h.endedWith(); len(r.e.Calls()) != 0 || !slices.Equal(got, []string{"cancelled"}) {
			t.Errorf("ended %v", got)
		}
	})
}

// A cancelled re-INVITE with no final response: 487 after 64*T1, and the
// call goes on (RFC 3261 §9.1, §14.1).
func TestCancelReinviteNoFinal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		_, ok := r.answered()
		tag := tagOf(ok.Get("To"))
		re := inDialogReq("INVITE", 11, tag, "Contact: <sip:alice@10.0.0.10:5060;transport=tcp>\r\n", "")
		r.alice.send(inAddr, re)
		bRe := r.bob.expect("INVITE")
		r.bob.reply(outAddr, bRe, 100, "", "", "")
		r.alice.send(inAddr, strings.Replace(strings.Replace(re, "INVITE sip", "CANCEL sip", 1), "11 INVITE", "11 CANCEL", 1))
		r.alice.expect("200 CANCEL")
		r.bob.reply(outAddr, r.bob.expect("CANCEL"), 200, "bob1", "", "")
		time.Sleep(63 * timers.T1)
		r.alice.none()
		time.Sleep(2 * timers.T1)
		r.alice.expect("487 INVITE")
		if len(r.e.Calls()) != 1 {
			t.Fatal("the call ended")
		}
		// The next re-INVITE is not held up by the old one.
		r.alice.send(inAddr, inDialogReq("INVITE", 12, tag, "Contact: <sip:alice@10.0.0.10:5060;transport=tcp>\r\n", ""))
		r.bob.reply(outAddr, r.bob.expect("INVITE"), 200, "bob1", "", "")
		r.alice.expect("200 INVITE")
		r.alice.send(inAddr, inDialogReq("ACK", 12, tag, "", ""))
		r.bob.expect("ACK")
	})
}

// requests is a txn.Core that only takes requests.
type requests func(*txn.Server)

func (f requests) Request(tx *txn.Server)           { f(tx) }
func (requests) ACK(transport.Source, *sip.Message) {}

// Two requests that came in order but reach the call the other way round are
// both relayed; one that came late is refused (RFC 3261 §12.2.2).
func TestCSeqArrival(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		_, ok := r.answered()
		tag := tagOf(ok.Get("To"))
		c := r.e.Calls()[0]
		server := func(cseq int, arrival uint64) *txn.Server {
			var tx *txn.Server
			l, err := txn.New(txn.Config{SentBy: inAddr, MaxTransactions: 10, ServerTimers: func(transport.Source) txn.Timers { return timers }},
				wire{r.n, inAddr}, requests(func(s *txn.Server) { tx = s }), c.e.log)
			if err != nil {
				t.Fatal(err)
			}
			m, err := sip.ParseDatagram([]byte(inDialogReq("INFO", cseq, tag, "", "")))
			if err != nil {
				t.Fatal(err)
			}
			l.HandleSIP(transport.Source{Network: "tcp", Remote: r.alice.addr, Local: inAddr}, m)
			synctest.Wait()
			tx.Arrival = arrival
			return tx
		}
		first, second := server(11, 101), server(12, 102)
		late := server(10, 103)
		for _, tx := range []*txn.Server{second, first} {
			c.post(func() { c.inDialog(r.inside, tx) })
			r.bob.reply(outAddr, r.bob.expect("INFO"), 200, "bob1", "", "")
			r.alice.expect("200 INFO")
		}
		c.post(func() { c.inDialog(r.inside, late) })
		r.alice.expect("500 INFO")
		r.bob.none()
	})
}
