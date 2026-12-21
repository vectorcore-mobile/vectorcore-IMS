package circuit

import (
	"strings"
	"sync"
	"testing"
	"time"

	"vectorcore-ims/internal/isup"
)

const (
	us   uint32 = 9  // our point code
	them uint32 = 10 // higher: they control even codes, we odd ones
)

type sent struct {
	dpc uint32
	sls uint8
	cic uint16
	m   *isup.Message
}

type rig struct {
	t      *testing.T
	m      *Manager
	out    chan sent
	mu     sync.Mutex
	calls  []isup.Type
	events []Event
}

func (r *rig) alerts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var l []string
	for _, e := range r.events {
		if e.Alert {
			l = append(l, e.Text)
		}
	}
	return l
}

func fast() Timers {
	ms := time.Millisecond
	return Timers{T1: 60 * ms, T5: 250 * ms, T4: 300 * ms, T12: 60 * ms, T13: 250 * ms, T14: 60 * ms, T15: 250 * ms, T16: 60 * ms, T17: 250 * ms,
		T18: 60 * ms, T19: 250 * ms, T20: 60 * ms, T21: 250 * ms, T22: 60 * ms, T23: 250 * ms}
}

// newRig has group "g" with circuits 1-31 and 33 toward them; slow timers
// unless the test wants fast ones.
func newRig(t *testing.T, timers Timers, ucic bool) *rig {
	t.Helper()
	r := &rig{t: t, out: make(chan sent, 256)}
	m, err := build(Config{
		Variant: isup.ITU, OwnPC: us, UCIC: ucic, Timers: timers,
		Groups: []Group{{Name: "g", DPC: them, Ranges: []Range{{1, 31}, {33, 33}}}},
		Send: func(dpc uint32, sls uint8, data []byte) error {
			msg, err := isup.Decode(isup.ITU, data[2:])
			if err != nil {
				t.Errorf("we sent something unreadable: %x: %v", data, err)
				return nil
			}
			r.out <- sent{dpc, sls, uint16(data[0]) | uint16(data[1])<<8, msg}
			return nil
		},
		OnMessage: func(_ uint32, _ uint16, m *isup.Message) {
			r.mu.Lock()
			r.calls = append(r.calls, m.Type)
			r.mu.Unlock()
		},
		OnEvent: func(e Event) {
			r.mu.Lock()
			r.events = append(r.events, e)
			r.mu.Unlock()
		},
		FormatPC: func(v uint32) string { return string(rune('0' + v)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	r.m = m
	t.Cleanup(func() {
		m.mu.Lock()
		for _, p := range m.procs {
			m.done(p)
		}
		m.mu.Unlock()
	})
	return r
}

func slow() Timers {
	return Timers{T1: time.Hour, T5: time.Hour, T4: time.Hour, T12: time.Hour, T13: time.Hour, T14: time.Hour, T15: time.Hour, T16: time.Hour, T17: time.Hour,
		T18: time.Hour, T19: time.Hour, T20: time.Hour, T21: time.Hour, T22: time.Hour, T23: time.Hour}
}

func (r *rig) expect(typ isup.Type, cic uint16) sent {
	r.t.Helper()
	select {
	case s := <-r.out:
		if s.m.Type != typ || s.cic != cic || s.dpc != them || s.sls != uint8(cic&0x0f) {
			r.t.Fatalf("sent %s cic %d to %d sls %d, want %s cic %d", s.m.Type, s.cic, s.dpc, s.sls, typ, cic)
		}
		return s
	case <-time.After(2 * time.Second):
		r.t.Fatalf("nothing sent, want %s cic %d", typ, cic)
	}
	return sent{}
}

func (r *rig) quiet() {
	r.t.Helper()
	select {
	case s := <-r.out:
		r.t.Fatalf("unexpected %s cic %d", s.m.Type, s.cic)
	case <-time.After(30 * time.Millisecond):
	}
}

func (r *rig) recv(cic uint16, m *isup.Message) {
	r.t.Helper()
	b, err := isup.Encode(isup.ITU, m)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.m.Receive(them, append([]byte{byte(cic), byte(cic >> 8)}, b...)); err != nil {
		r.t.Fatal(err)
	}
}

func msg(t isup.Type) *isup.Message { return &isup.Message{Type: t} }

func iam() *isup.Message {
	m := &isup.Message{Type: isup.IAM}
	m.Set(isup.NatureOfConnectionIndicators, []byte{0})
	m.Set(isup.ForwardCallIndicators, []byte{0x60, 0x01})
	m.Set(isup.CallingPartysCategory, []byte{0x0a})
	m.Set(isup.TransmissionMediumRequirement, []byte{0})
	n, _ := isup.Number{Nature: 3, Plan: 1, Digits: "5551234"}.Encode()
	m.Set(isup.CalledPartyNumber, n)
	return m
}

// expectBoth takes the next two messages in either order.
func (r *rig) expectBoth() {
	r.t.Helper()
	got := map[isup.Type]bool{}
	for i := 0; i < 2; i++ {
		select {
		case s := <-r.out:
			got[s.m.Type] = true
		case <-time.After(2 * time.Second):
			r.t.Fatal("nothing sent")
		}
	}
	if !got[isup.GRS] || !got[isup.RSC] {
		r.t.Fatalf("got %v", got)
	}
}

func rangeMsg(t isup.Type, n int, status []bool, kind int) *isup.Message {
	m := &isup.Message{Type: t}
	if kind >= 0 {
		m.Set(isup.CircuitGroupSupervision, []byte{byte(kind)})
	}
	b, _ := isup.Range{Circuits: n, Status: status}.Encode()
	m.Set(isup.RangeAndStatus, b)
	return m
}

func rangeOf(t *testing.T, m *isup.Message) isup.Range {
	t.Helper()
	b, _ := m.Get(isup.RangeAndStatus)
	r, err := isup.DecodeRange(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func bits(n int, on ...int) []bool {
	b := make([]bool, n)
	for _, i := range on {
		b[i] = true
	}
	return b
}

// started brings the rig through the reset at start.
func (r *rig) started() {
	r.t.Helper()
	r.m.Resume(them)
	r.expect(isup.GRS, 1)
	r.expect(isup.RSC, 33)
	r.recv(1, rangeMsg(isup.GRA, 31, bits(31), -1))
	r.recv(33, msg(isup.RLC))
}

func TestResetAtStart(t *testing.T) {
	r := newRig(t, slow(), false)
	if _, ok := r.m.Seize(them); ok {
		t.Fatal("seized before the destination was available")
	}
	r.m.Resume(them)
	// Q.764 §2.9.3: 1-31 in one GRS (31 circuits: range 30), 33 alone with RSC.
	g := r.expect(isup.GRS, 1)
	if rg := rangeOf(t, g.m); rg.Circuits != 31 || rg.Status != nil {
		t.Fatalf("GRS range %+v", rg)
	}
	r.expect(isup.RSC, 33)
	if st := r.m.Status()[0]; st.Resetting != 32 || st.Idle != 0 {
		t.Fatalf("%+v", st)
	}
	// A GRA that does not match is discarded (§2.9.3.3 ii).
	r.recv(1, rangeMsg(isup.GRA, 30, bits(30), -1))
	if st := r.m.Status()[0]; st.Resetting != 32 {
		t.Fatalf("wrong GRA taken: %+v", st)
	}
	// Q.763 §3.43 — status 1 in GRA: blocked for maintenance by the far end.
	r.recv(1, rangeMsg(isup.GRA, 31, bits(31, 4), -1))
	r.recv(33, msg(isup.RLC))
	st := r.m.Status()[0]
	if st.Resetting != 0 || st.RemoteBlock != 1 || st.Idle != 31 || !st.Reachable {
		t.Fatalf("%+v", st)
	}
	cs, _ := r.m.Circuits("g")
	if cs[4].CIC != 5 || cs[4].State[0] != "remotely-blocked" {
		t.Fatalf("%+v", cs[4])
	}
	// A second Resume does not reset again.
	r.m.Pause(them)
	r.m.Resume(them)
	r.quiet()
}

func TestRepeatAndAlert(t *testing.T) {
	r := newRig(t, fast(), false)
	r.m.Resume(them)
	r.expect(isup.GRS, 1)
	r.expect(isup.RSC, 33)
	start := time.Now()
	// Repeated every T16/T22 (60 ms) until T17/T23 (250 ms)...
	for i := 0; i < 3; i++ {
		r.expectBoth()
	}
	for len(r.alerts()) < 2 {
		time.Sleep(10 * time.Millisecond)
		if time.Since(start) > 2*time.Second {
			t.Fatal("no alert")
		}
	}
	if !strings.Contains(r.alerts()[0], "no acknowledgement") {
		t.Fatal(r.alerts())
	}
	// ... then sent at once and every T23 after that.
	r.recv(33, msg(isup.RLC))
	r.recv(1, rangeMsg(isup.GRA, 31, bits(31), -1))
	for len(r.out) > 0 {
		<-r.out
	}
	r.quiet()
	if st := r.m.Status()[0]; st.Resetting != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestBlockingFromFarEnd(t *testing.T) {
	r := newRig(t, slow(), false)
	r.started()
	r.recv(3, msg(isup.BLO))
	r.expect(isup.BLA, 3)
	r.recv(3, msg(isup.BLO)) // §2.8.2.3 x)
	r.expect(isup.BLA, 3)
	if st := r.m.Status()[0]; st.RemoteBlock != 1 {
		t.Fatalf("%+v", st)
	}
	r.recv(3, msg(isup.UBL))
	r.expect(isup.UBA, 3)
	r.recv(3, msg(isup.UBL)) // xi)
	r.expect(isup.UBA, 3)

	// CGB, maintenance, for 10..17 with bits for 10, 12 and 17 of a range that
	// reaches code 32, which we do not have: no acknowledgement for it (iii).
	r.recv(10, rangeMsg(isup.CGB, 23, bits(23, 0, 2, 22), 0))
	a := r.expect(isup.CGBA, 10)
	if k, _ := a.m.Get(isup.CircuitGroupSupervision); k[0] != 0 {
		t.Errorf("type %x", k)
	}
	if got := rangeOf(t, a.m); got.Circuits != 23 || !got.Status[0] || !got.Status[2] || got.Status[22] || got.Status[1] {
		t.Fatalf("CGBA %+v", got)
	}
	// Hardware block of 12: not removed by a maintenance CGU (§2.8.2.2).
	r.recv(12, rangeMsg(isup.CGB, 2, bits(2, 0), 1))
	r.expect(isup.CGBA, 12)
	r.recv(10, rangeMsg(isup.CGU, 3, bits(3, 0, 2), 0))
	if a := r.expect(isup.CGUA, 10); !rangeOf(t, a.m).Status[2] {
		t.Fatal("CGUA")
	}
	cs, _ := r.m.Circuits("g")
	if strings.Join(cs[11].State, ",") != "remotely-hardware-blocked" || cs[9].State[0] != "idle" {
		t.Fatalf("12: %v, 10: %v", cs[11].State, cs[9].State)
	}
	// More than 32 status bits set: discarded (ix).
	r.recv(1, rangeMsg(isup.CGB, 40, bits(40, seq(33)...), 0))
	r.quiet()
}

func seq(n int) []int {
	l := make([]int, n)
	for i := range l {
		l[i] = i
	}
	return l
}

func TestResetFromFarEnd(t *testing.T) {
	r := newRig(t, slow(), false)
	r.started()
	if err := r.m.Block("g", 2, 1); err != nil {
		t.Fatal(err)
	}
	r.expect(isup.BLO, 2)
	r.recv(2, msg(isup.BLA))
	r.recv(3, msg(isup.BLO))
	r.expect(isup.BLA, 3)
	// GRS for 1..4: remote block of 3 removed, our block of 2 in the status.
	r.recv(1, rangeMsg(isup.GRS, 4, nil, -1))
	g := r.expect(isup.GRA, 1)
	if got := rangeOf(t, g.m); got.Circuits != 4 || !got.Status[1] || got.Status[2] {
		t.Fatalf("GRA %+v", got)
	}
	if st := r.m.Status()[0]; st.RemoteBlock != 0 || st.LocalBlock != 1 {
		t.Fatalf("%+v", st)
	}
	// GRS reaching code 32 (not ours): discarded (§2.9.3.3 iii); range 0 too.
	r.recv(30, rangeMsg(isup.GRS, 3, nil, -1))
	r.recv(30, rangeMsg(isup.GRS, 1, nil, -1))
	r.quiet()
	// RSC on an idle circuit: RLC. On our blocked one: BLO, then RLC (§2.9.3.1 c).
	r.recv(5, msg(isup.RSC))
	r.expect(isup.RLC, 5)
	r.recv(2, msg(isup.RSC))
	r.expect(isup.BLO, 2)
	r.expect(isup.RLC, 2)
}

func TestOperatorBlocking(t *testing.T) {
	r := newRig(t, fast(), false)
	r.started()
	if err := r.m.Block("g", 3, 4); err != nil {
		t.Fatal(err)
	}
	g := r.expect(isup.CGB, 3)
	if got := rangeOf(t, g.m); got.Circuits != 4 || !got.Status[0] || !got.Status[3] {
		t.Fatalf("CGB %+v", got)
	}
	if _, ok := r.m.Seize(them); !ok {
		t.Fatal("no circuit left")
	}
	// The acknowledgement leaves out circuit 5: maintenance told (§2.8.2.3 iv).
	r.recv(3, rangeMsg(isup.CGBA, 4, bits(4, 0, 1, 3), 0))
	if a := r.alerts(); len(a) != 1 || !strings.Contains(a[0], "without acknowledgement") {
		t.Fatal(a)
	}
	r.quiet() // acknowledged: not repeated
	if err := r.m.Unblock("g", 3, 4); err != nil {
		t.Fatal(err)
	}
	r.expect(isup.CGU, 3)
	r.recv(3, rangeMsg(isup.CGUA, 4, bits(4, 0, 1, 2, 3), 0))
	if err := r.m.Block("g", 33, 1); err != nil {
		t.Fatal(err)
	}
	r.expect(isup.BLO, 33)
	r.expect(isup.BLO, 33) // repeated at T12
	r.recv(33, msg(isup.BLA))
	// An IAM on our blocked circuit: BLO back, IAM not passed on (§2.8.2.1).
	r.recv(33, iam())
	r.expect(isup.BLO, 33)
	r.recv(33, msg(isup.BLA))
	if len(r.calls) != 0 {
		t.Fatal(r.calls)
	}
	for _, bad := range []struct {
		name  string
		first uint16
		n     int
	}{{"x", 1, 1}, {"g", 32, 1}, {"g", 30, 4}, {"g", 1, 0}} {
		if err := r.m.Block(bad.name, bad.first, bad.n); err == nil {
			t.Errorf("block %v accepted", bad)
		}
	}
}

func TestUnequipped(t *testing.T) {
	r := newRig(t, slow(), true)
	r.started()
	// §2.12 — a code we do not have: UCIC.
	r.recv(99, iam())
	r.expect(isup.UCIC, 99)
	rel := msg(isup.REL)
	cause, _ := isup.Cause{Value: 16}.Encode()
	rel.Set(isup.CauseIndicators, cause)
	r.recv(99, rel)
	r.quiet()
	// UCIC for a circuit in our reset: out of service, the rest reset again.
	if err := r.m.Reset("g", 6, 3); err != nil {
		t.Fatal(err)
	}
	r.expect(isup.GRS, 6)
	r.recv(6, msg(isup.UCIC))
	r.expect(isup.GRS, 7)
	r.recv(7, rangeMsg(isup.GRA, 2, bits(2), -1))
	st := r.m.Status()[0]
	if st.Unequipped != 1 || st.Resetting != 0 || len(r.alerts()) != 1 {
		t.Fatalf("%+v %v", st, r.alerts())
	}
	// Reset by the operator brings it back.
	_ = r.m.Reset("g", 6, 1)
	r.expect(isup.RSC, 6)
	r.recv(6, msg(isup.RLC))
	if st := r.m.Status()[0]; st.Unequipped != 0 || st.Idle != 32 {
		t.Fatalf("%+v", st)
	}

	q := newRig(t, slow(), false)
	q.started()
	q.recv(99, iam())
	q.quiet()
}

func TestUserPart(t *testing.T) {
	r := newRig(t, fast(), false)
	r.started()
	// §2.13.2 — inaccessible: UPT, again every T4; nothing seized meanwhile.
	r.m.UserPart(them, 2)
	r.expect(isup.UPT, 1)
	if _, ok := r.m.Seize(them); ok {
		t.Fatal("seized while ISUP unavailable")
	}
	r.m.UserPart(them, 2) // ignored while T4 runs
	r.expect(isup.UPT, 1) // at T4
	r.recv(1, msg(isup.UPA))
	if _, ok := r.m.Seize(them); !ok {
		t.Fatal("not available after UPA")
	}
	// Unequipped: no test, not cleared by messages, cleared by a reset.
	r.m.UserPart(them, 1)
	r.quiet()
	r.recv(5, msg(isup.UPT))
	r.expect(isup.UPA, 5) // we answer a test ourselves
	if st := r.m.Status()[0]; st.Reachable {
		t.Fatal("reachable after unequipped")
	}
	_ = r.m.Reset("g", 2, 1)
	r.expect(isup.RSC, 2)
	if st := r.m.Status()[0]; !st.Reachable {
		t.Fatal("still unreachable after reset")
	}
}

func TestSeize(t *testing.T) {
	r := newRig(t, slow(), false)
	r.started()
	// They have the higher point code: we control odd codes (§2.9.1.4 a).
	if r.m.Controls(them, 2) || !r.m.Controls(them, 3) {
		t.Fatal("control")
	}
	seen := map[uint16]bool{}
	for i := 0; i < 16; i++ {
		c, ok := r.m.Seize(them)
		if !ok || c%2 == 0 || seen[c] {
			t.Fatalf("seize %d: %d %v", i, c, ok)
		}
		seen[c] = true
	}
	// Only even ones left; the latest freed of them first (method 2).
	r.m.Free(them, 33)
	c, _ := r.m.Seize(them)
	if c != 33 {
		t.Fatalf("got %d, want our 33 back", c)
	}
	r.m.Free(them, 4)
	time.Sleep(time.Millisecond)
	r.m.Free(them, 33)
	r.m.Seize(them) // 33
	time.Sleep(time.Millisecond)
	c, _ = r.m.Seize(them)
	if c%2 != 0 {
		t.Fatalf("got %d", c)
	}
	r.m.Pause(them)
	if _, ok := r.m.Seize(them); ok {
		t.Fatal("seized while paused")
	}
	// IAM on a remotely blocked circuit removes the block and goes to the user.
	r.m.Resume(them)
	r.recv(8, msg(isup.BLO))
	r.expect(isup.BLA, 8)
	r.recv(8, iam())
	if st := r.m.Status()[0]; st.RemoteBlock != 0 || len(r.calls) != 1 || r.calls[0] != isup.IAM {
		t.Fatalf("%+v %v", st, r.calls)
	}
}

func TestConfig(t *testing.T) {
	good := Config{Send: func(uint32, uint8, []byte) error { return nil }, OnMessage: func(uint32, uint16, *isup.Message) {},
		FormatPC: func(uint32) string { return "" }, Timers: Timers{T1: 15 * time.Second, T5: 5 * time.Minute, T4: 5 * time.Minute, T12: 15 * time.Second, T13: 5 * time.Minute,
			T14: 15 * time.Second, T15: 5 * time.Minute, T16: 15 * time.Second, T17: 5 * time.Minute, T18: 15 * time.Second,
			T19: 5 * time.Minute, T20: 15 * time.Second, T21: 5 * time.Minute, T22: 15 * time.Second, T23: 5 * time.Minute},
		Groups: []Group{{Name: "a", DPC: 1, Ranges: []Range{{1, 31}}}}}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*Config){
		"t12 range":    func(c *Config) { c.Timers.T12 = time.Second },
		"overlap":      func(c *Config) { c.Groups = append(c.Groups, Group{Name: "b", DPC: 1, Ranges: []Range{{31, 40}}}) },
		"12 bits":      func(c *Config) { c.Groups[0].Ranges[0].Last = 4096 },
		"backwards":    func(c *Config) { c.Groups[0].Ranges[0] = Range{5, 1} },
		"name twice":   func(c *Config) { c.Groups = append(c.Groups, Group{Name: "a", DPC: 2, Ranges: []Range{{1, 1}}}) },
		"no callbacks": func(c *Config) { c.Send = nil },
	} {
		c := good
		c.Groups = append([]Group{}, good.Groups...)
		c.Groups[0].Ranges = append([]Range{}, good.Groups[0].Ranges...)
		f(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// The same codes toward another point code are fine.
	c := good
	c.Groups = append(append([]Group{}, good.Groups...), Group{Name: "b", DPC: 2, Ranges: []Range{{1, 31}}})
	if _, err := New(c); err != nil {
		t.Fatal(err)
	}
}

func TestSpareBits(t *testing.T) {
	r := newRig(t, slow(), false)
	r.started()
	b, _ := isup.Encode(isup.ITU, msg(isup.BLO))
	// Q.763 §1.2 — the four spare bits are not part of the code.
	if err := r.m.Receive(them, append([]byte{3, 0xf0}, b...)); err != nil {
		t.Fatal(err)
	}
	r.expect(isup.BLA, 3)
	if err := r.m.Receive(them, []byte{1, 0}); err == nil {
		t.Fatal("short message accepted")
	}
}

// Whatever the far end sends, nothing panics and what we send is readable
// (newRig's Send checks that).
func FuzzReceive(f *testing.F) {
	for _, m := range []*isup.Message{rangeMsg(isup.GRS, 4, nil, -1), rangeMsg(isup.CGB, 4, bits(4, 0, 3), 0),
		rangeMsg(isup.CGUA, 2, bits(2, 1), 1), rangeMsg(isup.GRA, 31, bits(31, 3), -1), msg(isup.BLO), msg(isup.UCIC), iam()} {
		b, _ := isup.Encode(isup.ITU, m)
		f.Add(append([]byte{1, 0}, b...))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r := newRig(t, slow(), true)
		r.m.Resume(them)
		_ = r.m.Receive(them, b)
		_ = r.m.Receive(us, b)
		r.m.Status()
	})
}

func TestCallCircuits(t *testing.T) {
	r := newRig(t, fast(), false)
	r.started()
	if r.m.Variant() != isup.ITU || r.m.GroupOf(them, 5) != "g" || r.m.GroupOf(them, 32) != "" {
		t.Fatal("variant or group")
	}
	// SeizeIn: ours (odd) first.
	dpc, cic, ok := r.m.SeizeIn("g")
	if !ok || dpc != them || cic%2 == 0 {
		t.Fatalf("%d %d %v", dpc, cic, ok)
	}
	if _, _, ok := r.m.SeizeIn("nope"); ok {
		t.Fatal("seized in no group")
	}
	// Their IAM on a circuit we seized and control: ignored (§2.9.1.4).
	if ok, dual := r.m.Incoming(them, cic); ok || !dual {
		t.Fatalf("dual on ours: %v %v", ok, dual)
	}
	// On one they control that we seized: theirs goes on.
	if ok, _ := r.m.Incoming(them, 2); !ok {
		t.Fatal("free circuit not taken")
	}
	if ok, dual := r.m.Incoming(them, 2); !ok || !dual {
		t.Fatalf("dual on theirs: %v %v", ok, dual)
	}
	if ok, _ := r.m.Incoming(them, 99); ok {
		t.Fatal("unknown circuit taken")
	}
	r.m.Send(them, cic, msg(isup.ANM))
	r.expect(isup.ANM, cic)

	// Release: REL now, again every T1; RLC makes it idle.
	r.m.Release(them, cic, relMsg())
	r.expect(isup.REL, cic)
	if !r.m.Released(them, cic) {
		t.Fatal("not waiting for RLC")
	}
	r.expect(isup.REL, cic) // T1
	r.recv(cic, msg(isup.RLC))
	if r.m.Released(them, cic) || !usable(r.m, cic) {
		t.Fatal("not idle after RLC")
	}
	r.mu.Lock()
	calls := len(r.calls)
	r.mu.Unlock()
	if calls != 0 {
		t.Fatal("the RLC went to the call layer")
	}

	// No RLC within T5: RSC, alert, out of service until acknowledged.
	_, cic, _ = r.m.SeizeIn("g")
	r.m.Release(them, cic, relMsg())
	rels := 0
	for {
		x := <-r.out
		if x.m.Type == isup.RSC && x.cic == cic {
			break // T5, at 250 ms
		}
		if x.m.Type != isup.REL || x.cic != cic {
			t.Fatalf("sent %s cic %d", x.m.Type, x.cic)
		}
		rels++
	}
	if rels < 4 { // at 0 and every T1 (60 ms)
		t.Fatalf("%d RELs before the reset", rels)
	}
	// The alert reaches the user after the RSC is sent (Manager.unlock).
	var a []string
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if a = r.alerts(); len(a) > 0 {
			break
		}
	}
	if len(a) != 1 || !strings.Contains(a[0], "T5") {
		t.Fatalf("alerts %v", a)
	}
	if r.m.Released(them, cic) || usable(r.m, cic) {
		t.Fatal("circuit usable before the reset is acknowledged")
	}
	r.recv(cic, msg(isup.RLC))
	if !usable(r.m, cic) {
		t.Fatal("not idle after the reset")
	}
}

func usable(m *Manager, cic uint16) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.circuit(them, cic).usable()
}

func relMsg() *isup.Message {
	m := &isup.Message{Type: isup.REL}
	m.Set(isup.CauseIndicators, []byte{0x80, 0x90})
	return m
}
