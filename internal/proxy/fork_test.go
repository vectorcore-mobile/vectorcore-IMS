package proxy

import (
	"net/netip"
	"strings"
	"testing"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

var hopC = netip.MustParseAddrPort("192.0.2.5:5060")

func target(a netip.AddrPort, wave int) Target {
	return Target{Hops: []Hop{{Dest: transport.Dest{Network: "udp", Addr: a}, Timers: timers}}, Wave: wave}
}

// fork sets the decision to the targets given, and no Hops.
func (r *rig) fork(t ...Target) { r.d.Hops, r.d.Targets = nil, t }

// answerTag answers what was sent to a with the To tag given.
func (r *rig) answerTag(a netip.AddrPort, method string, code int, tag string, extra ...string) {
	m := sip.NewResponse(r.find(a, method), code, tag)
	for i := 0; i+1 < len(extra); i += 2 {
		m.Add(extra[i], extra[i+1])
	}
	r.in(a, m)
}

// last returns the last message sent to a.
func (r *rig) last(a netip.AddrPort) *sip.Message {
	_, m := r.to(a)
	return m
}

// RFC 3261 §16.6, §16.7 step 10; TS 24.229 §5.4.3.3 — both ring; the one that
// does not answer gets a CANCEL with "Call completed elsewhere".
func TestForkParallel(t *testing.T) {
	test(t, func(r *rig) {
		r.fork(target(hopA, 0), target(hopB, 0))
		r.in(ue, msg("INVITE", ""))
		a, _ := r.find(hopA, "INVITE").TopVia()
		b, _ := r.find(hopB, "INVITE").TopVia()
		if a.Branch() == b.Branch() {
			t.Error("same branch for both targets")
		}
		r.answerTag(hopA, "INVITE", 180, "a")
		r.answerTag(hopB, "INVITE", 180, "b")
		r.answerTag(hopA, "INVITE", 200, "a")
		r.want(ue, "100 180 180 200")
		c := r.want(hopB, "INVITE CANCEL")
		if got := reasons(c); len(got) != 1 || got[0] != completedElsewhere {
			t.Errorf("Reason = %q", got)
		}
		r.answerTag(hopB, "CANCEL", 200, "b")
		r.answerTag(hopB, "INVITE", 487, "b")
		r.want(ue, "100 180 180 200") // the 487 is not passed on
		r.want(hopB, "INVITE CANCEL ACK")
	})
	test(t, func(r *rig) { // two 2xx: both passed on (§16.7 step 5)
		r.fork(target(hopA, 0), target(hopB, 0))
		r.in(ue, msg("INVITE", ""))
		r.answerTag(hopA, "INVITE", 200, "a")
		r.answerTag(hopB, "INVITE", 200, "b")
		r.want(ue, "100 200 200")
		r.want(hopB, "INVITE") // a CANCEL waits for a provisional (§9.1)
	})
	test(t, func(r *rig) { // the other has sent nothing yet: CANCEL on its first provisional
		r.fork(target(hopA, 0), target(hopB, 0))
		r.in(ue, msg("INVITE", ""))
		r.answerTag(hopA, "INVITE", 200, "a")
		r.answerTag(hopB, "INVITE", 180, "b")
		r.want(hopB, "INVITE CANCEL")
		r.answerTag(hopB, "INVITE", 487, "b")
		r.want(ue, "100 200")
	})
}

// RFC 3261 §16.7 step 6 — the best final response once all have ended.
func TestForkBestResponse(t *testing.T) {
	test(t, func(r *rig) { // 503 (as 500) and 486: the lowest class
		r.fork(target(hopA, 0), target(hopB, 0))
		r.in(ue, msg("INVITE", ""))
		r.answerTag(hopA, "INVITE", 503, "a")
		r.want(ue, "100")
		r.answerTag(hopB, "INVITE", 486, "b")
		if r.want(ue, "100 486").Get("To") != "<sip:b@x>;tag=b" {
			t.Error("not the 486 received")
		}
		r.in(ue, msg("ACK", ""))
	})
	test(t, func(r *rig) { // 404 and 401: the 401, with every challenge (step 7)
		r.fork(target(hopA, 0), target(hopB, 0), target(hopC, 0))
		r.in(ue, msg("MESSAGE", ""))
		r.answerTag(hopA, "MESSAGE", 404, "a")
		r.answerTag(hopB, "MESSAGE", 401, "b", "WWW-Authenticate", `Digest realm="b"`)
		r.answerTag(hopC, "MESSAGE", 407, "c", "Proxy-Authenticate", `Digest realm="c"`)
		m := r.want(ue, "401")
		if m.Get("WWW-Authenticate") != `Digest realm="b"` || m.Get("Proxy-Authenticate") != `Digest realm="c"` {
			t.Errorf("%s", m.Bytes())
		}
	})
	test(t, func(r *rig) { // a 100 is not passed on; Timer C ends both later
		r.fork(target(hopA, 0), target(hopB, 0))
		r.in(ue, msg("INVITE", ""))
		r.answerTag(hopA, "INVITE", 100, "")
		r.answerTag(hopB, "INVITE", 100, "")
		r.want(ue, "100")
	})
}

// RFC 3261 §16.7 step 5 — a 6xx cancels the others and is sent once they
// have ended; TS 24.229 §5.4.3.3 — the CANCEL carries the 6xx as Reason.
func TestFork6xx(t *testing.T) {
	test(t, func(r *rig) {
		r.fork(target(hopA, 0), target(hopB, 0), target(hopC, 1))
		r.in(ue, msg("INVITE", ""))
		r.answerTag(hopA, "INVITE", 180, "a")
		r.answerTag(hopB, "INVITE", 180, "b")
		r.answerTag(hopA, "INVITE", 603, "a")
		c := r.want(hopB, "INVITE CANCEL")
		if got := reasons(c); len(got) != 1 || got[0] != `SIP;cause=603;text="Decline"` {
			t.Errorf("Reason = %q", got)
		}
		r.want(ue, "100 180 180")
		r.answerTag(hopB, "INVITE", 487, "b")
		r.want(ue, "100 180 180 603")
		r.want(hopC, "") // no new branches
		r.in(ue, msg("ACK", ""))
	})
}

// RFC 3261 §16.6 — waves: the next starts when the one before has failed.
func TestForkWaves(t *testing.T) {
	test(t, func(r *rig) {
		r.fork(target(hopB, 1), target(hopA, 0), target(hopC, 1))
		r.in(ue, msg("INVITE", ""))
		r.want(hopA, "INVITE")
		r.want(hopB, "")
		r.answerTag(hopA, "INVITE", 180, "a")
		r.answerTag(hopA, "INVITE", 480, "a")
		r.want(hopB, "INVITE")
		r.want(hopC, "INVITE")
		r.answerTag(hopB, "INVITE", 486, "b")
		r.answerTag(hopC, "INVITE", 200, "c")
		r.want(ue, "100 180 200")
	})
	test(t, func(r *rig) { // a target's own hops are tried in turn first
		r.fork(Target{Hops: []Hop{{Dest: transport.Dest{Network: "udp", Addr: hopA}, Timers: timers},
			{Dest: transport.Dest{Network: "udp", Addr: hopB}, Timers: timers}}}, target(hopC, 1))
		r.in(ue, msg("MESSAGE", ""))
		r.answerTag(hopA, "MESSAGE", 503, "a")
		r.want(hopB, "MESSAGE")
		r.want(hopC, "")
		r.answerTag(hopB, "MESSAGE", 503, "b")
		r.answerTag(hopC, "MESSAGE", 202, "c")
		r.want(ue, "202")
	})
}

// RFC 3261 §16.10 — the caller's CANCEL goes to every target.
func TestForkCancel(t *testing.T) {
	test(t, func(r *rig) {
		r.fork(target(hopA, 0), target(hopB, 0), target(hopC, 1))
		r.in(ue, msg("INVITE", ""))
		r.answerTag(hopA, "INVITE", 180, "a")
		r.answerTag(hopB, "INVITE", 180, "b")
		r.in(ue, msg("CANCEL", "Reason: SIP;cause=408\r\n"))
		for _, h := range []netip.AddrPort{hopA, hopB} {
			if c := r.want(h, "INVITE CANCEL"); c.Get("Reason") != "SIP;cause=408" {
				t.Errorf("Reason = %q", c.Get("Reason"))
			}
		}
		r.answerTag(hopA, "INVITE", 487, "a")
		r.want(ue, "100 180 180 200")
		r.answerTag(hopB, "INVITE", 487, "b")
		r.want(ue, "100 180 180 200 487")
		r.want(hopC, "")
		r.in(ue, msg("ACK", ""))
	})
}

// TS 24.229 §5.4.3.3 NOTE 29 — a non-INVITE returns one 2xx; no CANCEL.
func TestForkNonInvite(t *testing.T) {
	test(t, func(r *rig) {
		r.fork(target(hopA, 0), target(hopB, 0))
		r.in(ue, msg("MESSAGE", ""))
		r.answerTag(hopA, "MESSAGE", 200, "a")
		r.answerTag(hopB, "MESSAGE", 202, "b")
		r.want(ue, "200")
		r.want(hopB, "MESSAGE")
	})
}

// RFC 6228 §6, TS 24.229 §5.4.3.3 — a 199 for an early dialog whose final
// response is held.
func TestFork199(t *testing.T) {
	on := func(c *Config) { c.EarlyDialogTerminated = true }
	testCfg(t, on, func(r *rig) {
		r.fork(target(hopA, 0), target(hopB, 0))
		r.in(ue, msg("INVITE", "Supported: 100rel, 199\r\n"))
		r.answerTag(hopA, "INVITE", 180, "a")
		r.answerTag(hopB, "INVITE", 180, "b")
		r.answerTag(hopA, "INVITE", 486, "a")
		m := r.want(ue, "100 180 180 199")
		if m.Get("To") != "<sip:b@x>;tag=a" || m.Get("Reason") != `SIP;cause=486;text="Busy Here"` ||
			m.Get("Contact") != "" || m.Get("Supported") != "" {
			t.Errorf("%s", m.Bytes())
		}
		r.answerTag(hopB, "INVITE", 199, "b") // passed on
		r.answerTag(hopB, "INVITE", 480, "b") // the last: no 199 of our own
		r.want(ue, "100 180 180 199 199 486") // both 4xx: the first (§16.7 step 6)
		r.in(ue, msg("ACK", ""))
	})
	for name, extra := range map[string]string{
		"not supported":   "",
		"100rel required": "Supported: 199\r\nRequire: 100rel\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			testCfg(t, on, func(r *rig) {
				r.fork(target(hopA, 0), target(hopB, 0))
				r.in(ue, msg("INVITE", extra))
				r.answerTag(hopA, "INVITE", 180, "a")
				r.answerTag(hopA, "INVITE", 486, "a")
				r.answerTag(hopB, "INVITE", 486, "b")
				r.want(ue, "100 180 486")
				r.in(ue, msg("ACK", ""))
			})
		})
	}
	test(t, func(r *rig) { // off
		r.fork(target(hopA, 0), target(hopB, 0))
		r.in(ue, msg("INVITE", "Supported: 199\r\n"))
		r.answerTag(hopA, "INVITE", 180, "a")
		r.answerTag(hopA, "INVITE", 486, "a")
		r.answerTag(hopB, "INVITE", 486, "b")
		r.want(ue, "100 180 486")
		r.in(ue, msg("ACK", ""))
	})
	testCfg(t, on, func(r *rig) { // sequential: the next wave follows
		r.fork(target(hopA, 0), target(hopB, 1))
		r.in(ue, msg("INVITE", "Supported: 199\r\n"))
		r.answerTag(hopA, "INVITE", 183, "a")
		r.answerTag(hopA, "INVITE", 480, "a")
		r.want(ue, "100 183 199")
		r.answerTag(hopB, "INVITE", 200, "b")
		r.want(ue, "100 183 199 200")
	})
}

// RFC 5393 §5.3.3.
func TestMaxBreadth(t *testing.T) {
	on := func(c *Config) { c.MaxBreadth = 60 }
	for _, tc := range []struct {
		name, in string
		targets  int
		want     []string
	}{
		{"added", "", 2, []string{"30", "30"}},
		{"split", "Max-Breadth: 5\r\n", 3, []string{"2", "2", "1"}},
		{"capped", "Max-Breadth: 100\r\n", 1, []string{"60"}},
		{"not a number", "Max-Breadth: x\r\n", 1, []string{"60"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testCfg(t, on, func(r *rig) {
				all := []netip.AddrPort{hopA, hopB, hopC}[:tc.targets]
				var ts []Target
				for _, a := range all {
					ts = append(ts, target(a, 0))
				}
				r.fork(ts...)
				r.in(ue, msg("MESSAGE", tc.in))
				for i, a := range all {
					if got := r.find(a, "MESSAGE"); got.Get("Max-Breadth") != tc.want[i] || got.Count("Max-Breadth") != 1 {
						t.Errorf("target %d: Max-Breadth %q", i, got.Get("Max-Breadth"))
					}
					r.answerTag(a, "MESSAGE", 200, "x")
				}
			})
		})
	}
	testCfg(t, on, func(r *rig) { // not enough: 440
		r.fork(target(hopA, 0), target(hopB, 0))
		r.in(ue, msg("INVITE", "Max-Breadth: 1\r\n"))
		r.want(hopA, "")
		r.want(ue, "100 440")
		r.in(ue, msg("ACK", ""))
	})
	testCfg(t, on, func(r *rig) { // waves reuse it (§5.3.3.1)
		r.fork(target(hopA, 0), target(hopB, 1))
		r.in(ue, msg("MESSAGE", "Max-Breadth: 1\r\n"))
		r.answerTag(hopA, "MESSAGE", 404, "a")
		if got := r.find(hopB, "MESSAGE").Get("Max-Breadth"); got != "1" {
			t.Errorf("Max-Breadth %q", got)
		}
		r.answerTag(hopB, "MESSAGE", 200, "b")
	})
	test(t, func(r *rig) { // off: left as it is
		r.in(ue, msg("MESSAGE", "Max-Breadth: 100\r\n"))
		if got := r.find(hopA, "MESSAGE").Get("Max-Breadth"); got != "100" {
			t.Errorf("Max-Breadth %q", got)
		}
		r.answerTag(hopA, "MESSAGE", 200, "a")
	})
	if !strings.Contains(sip.ReasonPhrase(440), "Max-Breadth") {
		t.Error("no reason phrase for 440")
	}
}
