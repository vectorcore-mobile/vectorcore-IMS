// Package circuit keeps the state of ISUP circuits toward other exchanges and
// runs the circuit supervision procedures of ITU-T Q.764 (12/1999): blocking
// and unblocking (§2.8.2, §2.9.4), reset (§2.9.3), unequipped circuit codes
// (§2.12), user part availability (§2.13) and MTP pause/resume (§2.14). It
// chooses circuits for outgoing calls as §2.9.1.3 method 2 says.
//
// Calls are not here: messages about calls go to the user (Config.OnMessage).
// We never block for hardware reasons (we have no hardware); a hardware block
// from the far end is followed.
//
// The ANSI variant uses the same procedures. OPEN: T1.113 is not available to
// us; ANSI differences (e.g. its circuit validation and reset messages) are
// not known. Lab use only.
package circuit

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"time"

	"vectorcore-ims/internal/isup"
)

// Range is a run of circuit identification codes, both ends included.
type Range struct{ First, Last uint16 }

// Group is the circuits to one exchange (signalling point).
type Group struct {
	Name   string
	DPC    uint32
	Ranges []Range
}

// Timers are the Q.764 table A.1 timers this package runs.
type Timers struct {
	T1, T5   time.Duration // release: repeat REL, then reset (15-60 s, 5-15 min)
	T4       time.Duration // user part test repeat (5-15 min)
	T12, T13 time.Duration // blocking: repeat, alert (15-60 s, 5-15 min)
	T14, T15 time.Duration // unblocking
	T16, T17 time.Duration // reset circuit
	T18, T19 time.Duration // group blocking
	T20, T21 time.Duration // group unblocking
	T22, T23 time.Duration // group reset
}

// Check tells whether the timers are within Q.764 table A.1.
func (t Timers) Check() error {
	var errs []error
	short, long := [2]time.Duration{15 * time.Second, 60 * time.Second}, [2]time.Duration{5 * time.Minute, 15 * time.Minute}
	for _, c := range []struct {
		name string
		v    time.Duration
		r    [2]time.Duration
	}{
		{"t1", t.T1, short}, {"t5", t.T5, long},
		{"t4", t.T4, long}, {"t12", t.T12, short}, {"t13", t.T13, long}, {"t14", t.T14, short}, {"t15", t.T15, long},
		{"t16", t.T16, short}, {"t17", t.T17, long}, {"t18", t.T18, short}, {"t19", t.T19, long},
		{"t20", t.T20, short}, {"t21", t.T21, long}, {"t22", t.T22, short}, {"t23", t.T23, long},
	} {
		if c.v < c.r[0] || c.v > c.r[1] {
			errs = append(errs, fmt.Errorf("%s %s: Q.764 table A.1 allows %s to %s", c.name, c.v, c.r[0], c.r[1]))
		}
	}
	return errors.Join(errs...)
}

// Config is the circuits and how to reach their exchanges.
type Config struct {
	Variant isup.Variant
	OwnPC   uint32
	Groups  []Group
	Timers  Timers
	// UCIC answers messages for circuit codes we do not have with the
	// unequipped CIC message (Q.764 §2.12, national use); false drops them.
	UCIC bool
	// Send hands an ISUP message (CIC and message) to MTP for dpc. sls is the
	// low 4 bits of the CIC (Q.763 §1.1).
	Send func(dpc uint32, sls uint8, data []byte) error
	// OnMessage gets every message that is not circuit supervision: the call
	// layer's. It runs with no lock held and must not block.
	OnMessage func(opc uint32, cic uint16, m *isup.Message)
	// OnEvent gets what the maintenance system should know. May be nil.
	OnEvent func(Event)
	// FormatPC writes a point code for logs and status.
	FormatPC func(uint32) string
	Log      *slog.Logger
}

// Event is something the maintenance system is told about.
type Event struct {
	Alert bool // true when Q.764 says the maintenance system should be alerted or notified
	DPC   uint32
	CIC   uint16
	Text  string
}

// Max circuits in one group message: Q.764 §2.8.2.2, §2.9.3.2.
const maxGroup = 32

func (c *Config) check() error {
	var errs []error
	if c.Send == nil || c.OnMessage == nil || c.FormatPC == nil {
		errs = append(errs, errors.New("Send, OnMessage and FormatPC are required"))
	}
	// Q.763 §1.2 — ITU codes have 12 bits. OPEN: ANSI 14 bits (not in our documents).
	maxCIC := uint16(1<<12 - 1)
	if c.Variant == isup.ANSI {
		maxCIC = 1<<14 - 1
	}
	names := map[string]bool{}
	type key struct {
		dpc uint32
		cic uint16
	}
	seen := map[key]string{}
	for _, g := range c.Groups {
		if g.Name == "" || names[g.Name] {
			errs = append(errs, fmt.Errorf("circuit group name %q is empty or used twice", g.Name))
		}
		names[g.Name] = true
		if len(g.Ranges) == 0 {
			errs = append(errs, fmt.Errorf("circuit group %q has no circuits", g.Name))
		}
		for _, r := range g.Ranges {
			if r.First > r.Last || r.Last > maxCIC {
				errs = append(errs, fmt.Errorf("circuit group %q: range %d-%d (codes 0 to %d)", g.Name, r.First, r.Last, maxCIC))
				continue
			}
			for v := int(r.First); v <= int(r.Last); v++ {
				k := key{g.DPC, uint16(v)}
				if other, ok := seen[k]; ok {
					errs = append(errs, fmt.Errorf("circuit group %q: code %d is also in %q", g.Name, v, other))
					break
				}
				seen[k] = g.Name
			}
		}
	}
	return errors.Join(errs...)
}

type circuit struct {
	group  *group
	cic    uint16
	local  bool // blocked by us, for maintenance
	remote bool // blocked by the far end, for maintenance
	remHW  bool // blocked by the far end, hardware failure oriented
	reset  bool // we sent RSC or GRS: out of service until acknowledged
	unequ  bool // the far end does not have it (UCIC)
	busy   bool // seized for a call
	freed  time.Time
}

// usable: may be seized for a new call.
func (c *circuit) usable() bool {
	return !c.local && !c.remote && !c.remHW && !c.reset && !c.unequ && !c.busy
}

type group struct {
	name string
	dest *dest
	cics []*circuit
}

type dest struct {
	dpc      uint32
	groups   []*group
	paused   bool // MTP-PAUSE (§2.14)
	upu      bool // ISUP there is unavailable (§2.13)
	upuCause int  // its MTP3 cause
	upuTimer *time.Timer
	started  bool // the reset at start has been sent
}

// Manager holds every circuit.
type Manager struct {
	cfg Config
	log *slog.Logger

	mu    sync.Mutex
	dests map[uint32]*dest
	byCIC map[uint32]map[uint16]*circuit
	procs map[procKey]*proc
	out   []outgoing // sent once the lock is released
	notes []func()   // calls to the user, after the lock is released
}

type outgoing struct {
	dpc uint32
	cic uint16
	m   *isup.Message
}

// New makes a manager. Nothing is sent until Resume is called for a
// destination.
func New(cfg Config) (*Manager, error) {
	if err := errors.Join(cfg.check(), cfg.Timers.Check()); err != nil {
		return nil, err
	}
	return build(cfg)
}

func build(cfg Config) (*Manager, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	m := &Manager{cfg: cfg, log: log, dests: map[uint32]*dest{}, byCIC: map[uint32]map[uint16]*circuit{}, procs: map[procKey]*proc{}}
	for _, gc := range cfg.Groups {
		d := m.dests[gc.DPC]
		if d == nil {
			d = &dest{dpc: gc.DPC, paused: true}
			m.dests[gc.DPC] = d
			m.byCIC[gc.DPC] = map[uint16]*circuit{}
		}
		g := &group{name: gc.Name, dest: d}
		for _, r := range gc.Ranges {
			for v := int(r.First); v <= int(r.Last); v++ {
				c := &circuit{group: g, cic: uint16(v)}
				g.cics = append(g.cics, c)
				m.byCIC[gc.DPC][c.cic] = c
			}
		}
		d.groups = append(d.groups, g)
	}
	return m, nil
}

// Destinations are the point codes that have circuits.
func (m *Manager) Destinations() []uint32 {
	var l []uint32
	for dpc := range m.dests {
		l = append(l, dpc)
	}
	slices.Sort(l)
	return l
}

// unlock releases the lock, then sends what was queued and tells the user.
func (m *Manager) unlock() {
	out, notes := m.out, m.notes
	m.out, m.notes = nil, nil
	m.mu.Unlock()
	for _, o := range out {
		b, err := isup.Encode(m.cfg.Variant, o.m)
		if err != nil {
			m.log.Error("isup: cannot encode", "message", o.m.Type.String(), "error", err)
			continue
		}
		data := append([]byte{byte(o.cic), byte(o.cic >> 8)}, b...)
		if err := m.cfg.Send(o.dpc, uint8(o.cic&0x0f), data); err != nil {
			m.log.Info("isup: not sent", "dpc", m.cfg.FormatPC(o.dpc), "cic", o.cic, "message", o.m.Type.String(), "error", err)
		}
	}
	for _, f := range notes {
		f()
	}
}

func (m *Manager) send(dpc uint32, cic uint16, msg *isup.Message) {
	m.out = append(m.out, outgoing{dpc, cic, msg})
}

func (m *Manager) event(e Event) {
	if e.Alert {
		m.log.Warn("isup: maintenance: "+e.Text, "dpc", m.cfg.FormatPC(e.DPC), "cic", e.CIC)
	} else {
		m.log.Info("isup: "+e.Text, "dpc", m.cfg.FormatPC(e.DPC), "cic", e.CIC)
	}
	if m.cfg.OnEvent != nil {
		m.notes = append(m.notes, func() { m.cfg.OnEvent(e) })
	}
}

func (m *Manager) circuit(dpc uint32, cic uint16) *circuit {
	return m.byCIC[dpc][cic]
}

// Pause is MTP-PAUSE for dpc: Q.764 §2.14 — its circuits take no new calls.
func (m *Manager) Pause(dpc uint32) {
	m.mu.Lock()
	defer m.unlock()
	if d := m.dests[dpc]; d != nil {
		d.paused = true
	}
}

// Resume is MTP-RESUME for dpc: Q.764 §2.14 — idle circuits can be used again.
// The first time, every circuit is reset: we keep no circuit state over a
// restart, which is the "mutilated memory" of §2.9.3.
func (m *Manager) Resume(dpc uint32) {
	m.mu.Lock()
	defer m.unlock()
	d := m.dests[dpc]
	if d == nil {
		return
	}
	d.paused = false
	if !d.started {
		d.started = true
		m.event(Event{DPC: dpc, Text: "resetting every circuit (start)"})
		for _, g := range d.groups {
			m.resetCircuits(g.dest, g.cics)
		}
	}
}

// UserPart is MTP-STATUS "user part unavailable" for ISUP at dpc, with the
// MTP3 cause: 1 unequipped remote user, 2 inaccessible remote user (Q.704
// §15.17.5, RFC 4666 §3.4.5).
func (m *Manager) UserPart(dpc uint32, cause int) {
	m.mu.Lock()
	defer m.unlock()
	d := m.dests[dpc]
	if d == nil {
		return
	}
	// Q.764 §2.13.2 — inaccessible: block new calls and test with UPT every T4;
	// statuses while T4 runs are ignored. Unequipped: block and inform, no test.
	// Q.704 §11.2.7.4 — "unknown" is handled as inaccessible; for "unequipped"
	// availability is not looked for: it lasts until the circuits are reset
	// through the API.
	if d.upuTimer != nil {
		return
	}
	d.upu, d.upuCause = true, cause
	if cause != upuUnequipped {
		m.event(Event{Alert: true, DPC: dpc, Text: "ISUP at the destination is inaccessible: testing with UPT"})
		m.userPartTest(d)
		return
	}
	m.event(Event{Alert: true, DPC: dpc, Text: fmt.Sprintf("ISUP at the destination is unavailable (cause %d)", cause)})
}

func (m *Manager) userPartTest(d *dest) {
	// "using a circuit identification code that is equipped in both switches":
	// the first of ours the far end has not called unequipped.
	for _, g := range d.groups {
		for _, c := range g.cics {
			if !c.unequ {
				m.send(d.dpc, c.cic, &isup.Message{Type: isup.UPT})
				d.upuTimer = time.AfterFunc(m.cfg.Timers.T4, func() {
					m.mu.Lock()
					defer m.unlock()
					if d.upuTimer != nil {
						d.upuTimer = nil
						m.userPartTest(d)
					}
				})
				return
			}
		}
	}
}

// MTP3 user part unavailability causes, Q.704 §15.17.5.
const upuUnequipped = 1 // 0 unknown and 2 inaccessible are tested for

// heard: Q.764 §2.13.2 — a UPA or any other message makes the user part
// available again (not after "unequipped": Q.704 §11.2.7.4).
func (m *Manager) heard(d *dest) {
	if !d.upu || d.upuCause == upuUnequipped {
		return
	}
	d.upu = false
	if d.upuTimer != nil {
		d.upuTimer.Stop()
		d.upuTimer = nil
	}
	m.event(Event{DPC: d.dpc, Text: "ISUP at the destination is available again"})
}

// Receive handles one ISUP message (CIC and message) from opc.
func (m *Manager) Receive(opc uint32, data []byte) error {
	if len(data) < 3 {
		return fmt.Errorf("%w: %d octets", isup.ErrFormat, len(data))
	}
	cic := uint16(data[0]) | uint16(data[1])<<8
	if m.cfg.Variant == isup.ANSI {
		cic &= 1<<14 - 1
	} else {
		cic &= 1<<12 - 1 // Q.763 §1.2: four spare bits
	}
	msg, err := isup.Decode(m.cfg.Variant, data[2:])
	if err != nil && !errors.Is(err, isup.ErrUnrecognized) {
		return err
	}
	m.mu.Lock()
	defer m.unlock()
	d := m.dests[opc]
	c := m.circuit(opc, cic)
	if d != nil {
		m.heard(d)
	}
	if c == nil {
		m.unequipped(opc, cic, msg)
		return nil
	}
	if msg.Raw != nil {
		m.pass(opc, cic, msg)
		return nil
	}
	switch msg.Type {
	case isup.RSC:
		m.gotRSC(c)
	case isup.RLC:
		if p := m.procs[procKey{opc, isup.RSC, cic}]; p != nil {
			m.done(p)
			m.resetDone(c)
			return nil
		}
		if p := m.procs[procKey{opc, isup.REL, cic}]; p != nil {
			// Q.764 §2.3.1 a), e) — our release is complete: the circuit is
			// idle (an RLC for the far end's REL, in a collision, is the call
			// layer's, sent before).
			m.done(p)
			c.busy, c.freed = false, time.Now()
			return nil
		}
		m.pass(opc, cic, msg)
	case isup.GRS:
		m.gotGRS(d, c, msg)
	case isup.GRA:
		m.gotGRA(d, c, msg)
	case isup.BLO:
		c.remote = true
		m.event(Event{DPC: opc, CIC: cic, Text: "blocked by the far end"})
		// Q.764 §2.8.2.3 x) — answered even when already blocked.
		m.send(opc, cic, &isup.Message{Type: isup.BLA})
	case isup.UBL:
		if c.remote {
			m.event(Event{DPC: opc, CIC: cic, Text: "unblocked by the far end"})
		}
		c.remote = false
		m.send(opc, cic, &isup.Message{Type: isup.UBA}) // §2.8.2.3 xi)
	case isup.BLA:
		if p := m.procs[procKey{opc, isup.BLO, cic}]; p != nil {
			m.done(p)
		} else if !c.local {
			m.event(Event{Alert: true, DPC: opc, CIC: cic, Text: "unexpected BLA for a circuit not blocked by us"}) // §2.8.2.3 xii)
		}
	case isup.UBA:
		if p := m.procs[procKey{opc, isup.UBL, cic}]; p != nil {
			m.done(p)
		} else if c.local {
			m.event(Event{Alert: true, DPC: opc, CIC: cic, Text: "unexpected UBA for a circuit blocked by us"}) // §2.8.2.3 xiii)
		}
	case isup.CGB, isup.CGU:
		m.gotGroupBlock(d, c, msg)
	case isup.CGBA, isup.CGUA:
		m.gotGroupBlockAck(d, c, msg)
	case isup.UCIC:
		m.gotUCIC(c)
	case isup.UPT:
		// Q.764 §2.13.2 — the remote user part answers a test with UPA.
		m.send(opc, cic, &isup.Message{Type: isup.UPA})
	case isup.UPA:
	case isup.IAM:
		// Q.764 §2.8.2.3 xiv) — a non-test IAM removes the remote block. OPEN:
		// test calls (calling party's category "test call") are not told apart.
		c.remote, c.remHW = false, false
		if c.local {
			// §2.8.2.1 — BLO returned and the IAM discarded.
			m.startBlock(c, true)
			return nil
		}
		m.pass(opc, cic, msg)
	default:
		m.pass(opc, cic, msg)
	}
	return nil
}

func (m *Manager) pass(opc uint32, cic uint16, msg *isup.Message) {
	m.notes = append(m.notes, func() { m.cfg.OnMessage(opc, cic, msg) })
}

// unequipped: Q.764 §2.12 — UCIC for an IAM, a continuity check request and
// circuit or group supervision messages on a code we cannot translate.
func (m *Manager) unequipped(opc uint32, cic uint16, msg *isup.Message) {
	switch msg.Type {
	case isup.IAM, isup.CCR, isup.RSC, isup.BLO, isup.UBL, isup.BLA, isup.UBA,
		isup.GRS, isup.GRA, isup.CGB, isup.CGU, isup.CGBA, isup.CGUA, isup.CQM:
		if m.cfg.UCIC && m.dests[opc] != nil {
			m.send(opc, cic, &isup.Message{Type: isup.UCIC})
		}
	}
	m.log.Info("isup: message for a circuit code we do not have", "opc", m.cfg.FormatPC(opc), "cic", cic, "message", msg.Type.String())
}

// gotRSC: Q.764 §2.9.3.1.
func (m *Manager) gotRSC(c *circuit) {
	dpc := c.group.dest.dpc
	m.stop(c, isup.REL) // §2.9.3.1 a): a reset circuit is idle
	if c.busy {
		// a), e), g) — the call is released by the call layer.
		m.pass(dpc, c.cic, &isup.Message{Type: isup.RSC})
		c.busy, c.freed = false, time.Now()
	}
	if c.local {
		// c) — answer with BLO (its procedure runs again), then RLC.
		m.startBlock(c, true)
	}
	if c.remote {
		m.event(Event{DPC: dpc, CIC: c.cic, Text: "unblocked by a reset from the far end"})
	}
	c.remote = false // d)
	// f) — if we sent RSC ourselves, the circuit waits for our RLC.
	m.send(dpc, c.cic, &isup.Message{Type: isup.RLC})
}

// gotGRS: Q.764 §2.9.3.2.
func (m *Manager) gotGRS(d *dest, c *circuit, msg *isup.Message) {
	b, _ := msg.Get(isup.RangeAndStatus)
	r, err := isup.DecodeRange(b)
	// §2.9.3.3 i) — more than 32 circuits: discarded; Q.763 §3.43 — range 0 reserved.
	if err != nil || r.Circuits < 2 || r.Circuits > maxGroup {
		m.log.Info("isup: GRS with a bad range discarded", "dpc", m.cfg.FormatPC(d.dpc), "cic", c.cic)
		return
	}
	cics, ok := m.run(d.dpc, c.cic, r.Circuits)
	if !ok {
		// §2.9.3.3 iii) — circuits not ours: discarded.
		m.log.Info("isup: GRS for circuits we do not have discarded", "dpc", m.cfg.FormatPC(d.dpc), "cic", c.cic)
		return
	}
	status := make([]bool, r.Circuits)
	unblocked := 0
	for i, x := range cics {
		if x.busy {
			m.pass(d.dpc, x.cic, &isup.Message{Type: isup.GRS}) // f): the call layer releases it
			x.busy, x.freed = false, time.Now()
		}
		if x.remote || x.remHW {
			unblocked++
		}
		x.remote, x.remHW = false, false // d)
		status[i] = x.local              // c)
	}
	if unblocked > 0 {
		m.event(Event{DPC: d.dpc, CIC: c.cic, Text: fmt.Sprintf("%d circuits unblocked by a group reset from the far end", unblocked)})
	}
	rs, _ := isup.Range{Circuits: r.Circuits, Status: status}.Encode()
	gra := &isup.Message{Type: isup.GRA}
	gra.Set(isup.RangeAndStatus, rs)
	m.send(d.dpc, c.cic, gra)
}

// gotGRA: Q.764 §2.9.3.2, §2.9.3.3 ii).
func (m *Manager) gotGRA(d *dest, c *circuit, msg *isup.Message) {
	p := m.procs[procKey{d.dpc, isup.GRS, c.cic}]
	b, _ := msg.Get(isup.RangeAndStatus)
	r, err := isup.DecodeRange(b)
	if p == nil || err != nil || r.Circuits != len(p.cics) || len(r.Status) != r.Circuits {
		m.log.Info("isup: GRA that answers no GRS of ours discarded", "dpc", m.cfg.FormatPC(d.dpc), "cic", c.cic)
		return
	}
	m.done(p)
	for i, x := range p.cics {
		// Q.763 §3.43 — 1: blocked for maintenance reasons by the far end.
		if r.Status[i] && !x.remote {
			m.event(Event{DPC: d.dpc, CIC: x.cic, Text: "blocked by the far end (group reset acknowledgement)"})
		}
		x.remote = r.Status[i]
		m.resetDone(x)
	}
}

// resetDone: the circuit is back in service; a block of ours is sent again,
// as the reset removed it at the far end (§2.9.3.1 d), §2.9.3.2 d)).
func (m *Manager) resetDone(c *circuit) {
	c.reset = false
	if c.local {
		m.startBlock(c, true)
	}
}

// gotGroupBlock: CGB and CGU, Q.764 §2.8.2.2 and §2.8.2.3.
func (m *Manager) gotGroupBlock(d *dest, c *circuit, msg *isup.Message) {
	t, ok := msg.Get(isup.CircuitGroupSupervision)
	b, _ := msg.Get(isup.RangeAndStatus)
	r, err := isup.DecodeRange(b)
	if !ok || len(t) != 1 || err != nil || len(r.Status) != r.Circuits || r.Circuits < 2 {
		m.log.Info("isup: group blocking message with a bad range discarded", "dpc", m.cfg.FormatPC(d.dpc), "cic", c.cic)
		return
	}
	// Q.763 §3.13 — 0 maintenance, 1 hardware failure oriented. OPEN: the
	// national and spare codes are discarded.
	kind := t[0] & 0x03
	if kind > 1 {
		m.log.Info("isup: group blocking message of an unknown type discarded", "type", kind)
		return
	}
	set := 0
	for _, s := range r.Status {
		if s {
			set++
		}
	}
	if set > maxGroup {
		return // §2.8.2.3 ix)
	}
	block := msg.Type == isup.CGB
	ack := make([]bool, r.Circuits)
	n := 0
	for i, s := range r.Status {
		x := m.circuit(d.dpc, uint16(int(c.cic)+i))
		if !s || x == nil {
			continue // iii): no acknowledgement for codes we do not have
		}
		ack[i] = true
		n++
		switch {
		case block && kind == 0:
			x.remote = true
		case block:
			x.remHW = true
			if x.busy {
				// §2.8.2.2 — hardware blocking ends calls without REL.
				m.pass(d.dpc, x.cic, &isup.Message{Type: isup.CGB})
				x.busy, x.freed = false, time.Now()
			}
		case kind == 0:
			// §2.8.2.2 — maintenance CGU removes a maintenance block, however set.
			x.remote = false
		default:
			x.remHW = false
		}
	}
	verb := map[bool]string{true: "blocked", false: "unblocked"}[block]
	m.event(Event{DPC: d.dpc, CIC: c.cic, Text: fmt.Sprintf("%d circuits %s by the far end (%s)", n, verb, map[uint8]string{0: "maintenance", 1: "hardware failure"}[kind])})
	rs, _ := isup.Range{Circuits: r.Circuits, Status: ack}.Encode()
	a := &isup.Message{Type: isup.CGBA}
	if !block {
		a.Type = isup.CGUA
	}
	a.Set(isup.CircuitGroupSupervision, []byte{kind})
	a.Set(isup.RangeAndStatus, rs)
	m.send(d.dpc, c.cic, a)
}

// gotGroupBlockAck: CGBA and CGUA, Q.764 §2.8.2.2 and §2.8.2.3 iv) to viii).
func (m *Manager) gotGroupBlockAck(d *dest, c *circuit, msg *isup.Message) {
	block := msg.Type == isup.CGBA
	kind := isup.CGB
	if !block {
		kind = isup.CGU
	}
	t, _ := msg.Get(isup.CircuitGroupSupervision)
	b, _ := msg.Get(isup.RangeAndStatus)
	r, err := isup.DecodeRange(b)
	p := m.procs[procKey{d.dpc, kind, c.cic}]
	// §2.8.2.2 — the CIC, the type and the range must match what we sent.
	if p != nil && (err != nil || len(t) != 1 || t[0]&0x03 != 0 || r.Circuits != len(p.status) || len(r.Status) != r.Circuits) {
		p = nil
	}
	if p == nil {
		// vii), viii): unexpected.
		if err != nil || len(r.Status) != r.Circuits {
			return
		}
		for i, s := range r.Status {
			if x := m.circuit(d.dpc, uint16(int(c.cic)+i)); s && x != nil && x.local != block {
				m.event(Event{Alert: true, DPC: d.dpc, CIC: c.cic, Text: fmt.Sprintf("unexpected %s", msg.Type)})
				return
			}
		}
		return
	}
	m.done(p)
	for i, want := range p.status {
		x := m.circuit(d.dpc, uint16(int(c.cic)+i))
		switch {
		case want && !r.Status[i]:
			// iv)
			m.event(Event{Alert: true, DPC: d.dpc, CIC: x.cic, Text: fmt.Sprintf("%s without acknowledgement for this circuit", msg.Type)})
		case !want && r.Status[i] && x != nil && x.local != block:
			// v), vi)
			m.event(Event{Alert: true, DPC: d.dpc, CIC: x.cic, Text: fmt.Sprintf("%s acknowledges a circuit not asked for", msg.Type)})
		}
	}
}

// gotUCIC: Q.764 §2.12 — the far end does not have the circuit: out of
// service, maintenance told, our pending procedures on it are given up.
func (m *Manager) gotUCIC(c *circuit) {
	dpc := c.group.dest.dpc
	c.unequ, c.reset = true, false
	for k, p := range m.procs {
		if k.dpc != dpc || !slices.Contains(p.cics, c) {
			continue
		}
		m.done(p)
		// "treats the other circuits as though the responding exchange had not
		// taken the action": our choice is to start it again without this one.
		rest := slices.DeleteFunc(slices.Clone(p.cics), func(x *circuit) bool { return x == c })
		switch k.kind {
		case isup.RSC, isup.GRS:
			m.resetCircuits(c.group.dest, rest)
		case isup.CGB, isup.CGU:
			m.sendBlocking(dpc, rest, k.kind == isup.CGB)
		}
	}
	m.event(Event{Alert: true, DPC: dpc, CIC: c.cic, Text: "the far end does not have this circuit (UCIC): out of service"})
	if c.busy {
		m.pass(dpc, c.cic, &isup.Message{Type: isup.UCIC})
	}
}

// run returns n circuits from cic on, if every one of them is ours.
func (m *Manager) run(dpc uint32, cic uint16, n int) ([]*circuit, bool) {
	var l []*circuit
	for i := 0; i < n; i++ {
		x := m.circuit(dpc, uint16(int(cic)+i))
		if x == nil {
			return nil, false
		}
		l = append(l, x)
	}
	return l, true
}

// Seize takes a circuit to dpc for an outgoing call, by Q.764 §2.9.1.3
// method 2: first the circuits we control (§2.9.1.4 a): the exchange with the
// higher point code controls the even codes), the longest free first; then
// the others, the latest freed first. ok is false when none can be used.
func (m *Manager) Seize(dpc uint32) (cic uint16, ok bool) {
	m.mu.Lock()
	defer m.unlock()
	d := m.dests[dpc]
	if d == nil || d.paused || d.upu {
		return 0, false
	}
	var best *circuit
	bestOurs := false
	better := func(c *circuit, ours bool) bool {
		switch {
		case best == nil:
			return true
		case ours != bestOurs:
			return ours
		case ours:
			return c.freed.Before(best.freed) // first in, first out
		}
		return c.freed.After(best.freed) // last in, first out
	}
	for _, g := range d.groups {
		for _, c := range g.cics {
			if ours := m.Controls(dpc, c.cic); c.usable() && better(c, ours) {
				best, bestOurs = c, ours
			}
		}
	}
	if best == nil {
		return 0, false
	}
	best.busy = true
	return best.cic, true
}

// Controls tells whether we are the control exchange for the circuit in a dual
// seizure, Q.764 §2.9.1.4 a).
func (m *Manager) Controls(dpc uint32, cic uint16) bool {
	return (m.cfg.OwnPC > dpc) == (cic%2 == 0)
}

// Free returns a seized circuit to idle once its call has ended.
func (m *Manager) Free(dpc uint32, cic uint16) {
	m.mu.Lock()
	defer m.unlock()
	if c := m.circuit(dpc, cic); c != nil {
		c.busy, c.freed = false, time.Now()
	}
}

// Variant is the ISUP the circuits speak.
func (m *Manager) Variant() isup.Variant { return m.cfg.Variant }

// Incoming takes a circuit for a received IAM (Q.764 §2.1). If we had
// seized it ourselves, this is a dual seizure (§2.9.1.4): ok is true when the
// far end is the control exchange and its call goes on; our own call on the
// circuit must then be tried again on another (§2.9.1.4 b)). ok is false
// when we control the circuit: the IAM is ignored.
func (m *Manager) Incoming(dpc uint32, cic uint16) (ok, dual bool) {
	m.mu.Lock()
	defer m.unlock()
	c := m.circuit(dpc, cic)
	if c == nil {
		return false, false
	}
	if c.busy {
		return !m.Controls(dpc, cic), true
	}
	c.busy = true
	return true, false
}

// SeizeIn is Seize, limited to one group's circuits. ok is false when the
// group has none free (or does not exist).
func (m *Manager) SeizeIn(name string) (dpc uint32, cic uint16, ok bool) {
	m.mu.Lock()
	defer m.unlock()
	g := m.group(name)
	if g == nil || g.dest.paused || g.dest.upu {
		return 0, 0, false
	}
	dpc = g.dest.dpc
	var best *circuit
	bestOurs := false
	for _, c := range g.cics {
		if !c.usable() {
			continue
		}
		ours := m.Controls(dpc, c.cic)
		// As Seize: ours first, the longest free; then theirs, the latest freed.
		if best == nil || ours != bestOurs && ours || ours == bestOurs && (ours && c.freed.Before(best.freed) || !ours && c.freed.After(best.freed)) {
			best, bestOurs = c, ours
		}
	}
	if best == nil {
		return 0, 0, false
	}
	best.busy = true
	return dpc, best.cic, true
}

// GroupOf names the group of a circuit, "" if it is not ours.
func (m *Manager) GroupOf(dpc uint32, cic uint16) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.circuit(dpc, cic); c != nil {
		return c.group.name
	}
	return ""
}

// Send sends a call message on a circuit (the call layer's).
func (m *Manager) Send(dpc uint32, cic uint16, msg *isup.Message) {
	m.mu.Lock()
	defer m.unlock()
	m.send(dpc, cic, msg)
}

// Release sends rel on a busy circuit and waits for its RLC (Q.764 §2.3.1
// a)): the REL is sent again every T1; when T5 runs out maintenance is
// alerted, the REL stops and the circuit is reset (§2.9.6, table A.1). The
// circuit is idle once the RLC arrives.
func (m *Manager) Release(dpc uint32, cic uint16, rel *isup.Message) {
	m.mu.Lock()
	defer m.unlock()
	c := m.circuit(dpc, cic)
	if c == nil {
		return
	}
	m.start(dpc, isup.REL, []*circuit{c}, rel, nil)
}

// Released tells whether we wait for the RLC of a circuit.
func (m *Manager) Released(dpc uint32, cic uint16) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.procs[procKey{dpc, isup.REL, cic}] != nil
}

// Status of one group, for the API.
type Status struct {
	Name        string `json:"name"`
	PointCode   string `json:"point_code"`
	Circuits    int    `json:"circuits"`
	Idle        int    `json:"idle" doc:"Usable for a new call now."`
	Busy        int    `json:"busy"`
	LocalBlock  int    `json:"locally_blocked" doc:"Blocked by us."`
	RemoteBlock int    `json:"remotely_blocked" doc:"Blocked by the far end, for maintenance or hardware failure."`
	Resetting   int    `json:"resetting" doc:"Reset sent, not yet acknowledged."`
	Unequipped  int    `json:"unequipped" doc:"The far end said it does not have them."`
	Reachable   bool   `json:"reachable" doc:"The far end's ISUP can be reached (no MTP pause, user part available)."`
}

// CircuitStatus is one circuit, for the API.
type CircuitStatus struct {
	CIC   uint16   `json:"cic"`
	State []string `json:"state" doc:"idle, busy, locally-blocked, remotely-blocked, remotely-hardware-blocked, resetting, unequipped."`
}

// Status returns every group.
func (m *Manager) Status() []Status {
	m.mu.Lock()
	defer m.unlock()
	var l []Status
	for _, dpc := range m.Destinations() {
		d := m.dests[dpc]
		for _, g := range d.groups {
			s := Status{Name: g.name, PointCode: m.cfg.FormatPC(dpc), Circuits: len(g.cics), Reachable: !d.paused && !d.upu}
			for _, c := range g.cics {
				switch {
				case c.usable():
					s.Idle++
				case c.busy:
					s.Busy++
				}
				if c.local {
					s.LocalBlock++
				}
				if c.remote || c.remHW {
					s.RemoteBlock++
				}
				if c.reset {
					s.Resetting++
				}
				if c.unequ {
					s.Unequipped++
				}
			}
			l = append(l, s)
		}
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	return l
}

// Circuits returns the state of each circuit of a group.
func (m *Manager) Circuits(name string) ([]CircuitStatus, bool) {
	m.mu.Lock()
	defer m.unlock()
	g := m.group(name)
	if g == nil {
		return nil, false
	}
	l := []CircuitStatus{}
	for _, c := range g.cics {
		var st []string
		for _, f := range []struct {
			on   bool
			name string
		}{{c.usable(), "idle"}, {c.busy, "busy"}, {c.local, "locally-blocked"}, {c.remote, "remotely-blocked"},
			{c.remHW, "remotely-hardware-blocked"}, {c.reset, "resetting"}, {c.unequ, "unequipped"}} {
			if f.on {
				st = append(st, f.name)
			}
		}
		if st == nil {
			st = []string{}
		}
		l = append(l, CircuitStatus{CIC: c.cic, State: st})
	}
	return l, true
}

func (m *Manager) group(name string) *group {
	for _, d := range m.dests {
		for _, g := range d.groups {
			if g.name == name {
				return g
			}
		}
	}
	return nil
}
