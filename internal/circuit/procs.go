package circuit

import (
	"errors"
	"fmt"
	"time"

	"vectorcore-ims/internal/isup"
)

// procKey names a procedure of ours waiting for its acknowledgement: by
// destination, the message sent and the CIC in its label.
type procKey struct {
	dpc  uint32
	kind isup.Type // BLO, UBL, RSC, GRS, CGB, CGU or REL
	cic  uint16
}

// proc is one blocking, unblocking or reset procedure we started. Q.764
// §2.9.3, §2.9.4: the message is sent again every short timer (T12, T14, T16,
// T18, T20, T22) until the long one (T13, T15, T17, T19, T21, T23) runs out;
// then maintenance is alerted and the message is sent at every long interval
// until acknowledged.
type proc struct {
	key    procKey
	msg    *isup.Message
	cics   []*circuit
	status []bool // CGB, CGU: the status bits sent
	repeat *time.Timer
	alert  *time.Timer
	late   bool // the long timer ran out
}

func (m *Manager) timers(kind isup.Type) (short, long time.Duration) {
	t := m.cfg.Timers
	switch kind {
	case isup.REL:
		return t.T1, t.T5
	case isup.BLO:
		return t.T12, t.T13
	case isup.UBL:
		return t.T14, t.T15
	case isup.RSC:
		return t.T16, t.T17
	case isup.CGB:
		return t.T18, t.T19
	case isup.CGU:
		return t.T20, t.T21
	}
	return t.T22, t.T23 // GRS
}

// start sends msg and runs its timers. A procedure of the same kind on the
// same label is replaced.
func (m *Manager) start(dpc uint32, kind isup.Type, cics []*circuit, msg *isup.Message, status []bool) {
	k := procKey{dpc, kind, cics[0].cic}
	if old := m.procs[k]; old != nil {
		m.done(old)
	}
	p := &proc{key: k, msg: msg, cics: cics, status: status}
	m.procs[k] = p
	short, long := m.timers(kind)
	var again func()
	again = func() {
		m.mu.Lock()
		defer m.unlock()
		if m.procs[k] != p {
			return
		}
		m.send(dpc, k.cic, p.msg)
		d := short
		if p.late {
			d = long
		}
		p.repeat = time.AfterFunc(d, again)
	}
	p.repeat = time.AfterFunc(short, again)
	p.alert = time.AfterFunc(long, func() {
		m.mu.Lock()
		defer m.unlock()
		if m.procs[k] != p {
			return
		}
		p.late = true
		if kind == isup.REL {
			// Q.764 §2.9.6 — no RLC within T5: RSC, maintenance alerted, the
			// circuit out of service until the reset is acknowledged; the RSC
			// is repeated by its own procedure (T16, T17).
			m.done(p)
			m.event(Event{Alert: true, DPC: dpc, CIC: k.cic, Text: "no RLC for our REL within T5: circuit reset"})
			p.cics[0].busy = false
			m.resetCircuits(p.cics[0].group.dest, p.cics)
			return
		}
		m.event(Event{Alert: true, DPC: dpc, CIC: k.cic, Text: fmt.Sprintf("no acknowledgement of %s; sending it every %s", kind, long)})
		// Sent now, then at every long interval.
		p.repeat.Stop()
		m.send(dpc, k.cic, p.msg)
		p.repeat = time.AfterFunc(long, again)
	})
	m.send(dpc, k.cic, msg)
}

// done ends a procedure: acknowledged, replaced or given up.
func (m *Manager) done(p *proc) {
	p.repeat.Stop()
	p.alert.Stop()
	if m.procs[p.key] == p {
		delete(m.procs, p.key)
	}
}

// stop ends procedures of a kind that cover a circuit: a BLO waiting is moot
// once an UBL is sent, and the other way round.
func (m *Manager) stop(c *circuit, kinds ...isup.Type) {
	for k, p := range m.procs {
		if k.dpc != c.group.dest.dpc {
			continue
		}
		for _, kind := range kinds {
			if k.kind == kind {
				for _, x := range p.cics {
					if x == c {
						m.done(p)
					}
				}
			}
		}
	}
}

// startBlock blocks one circuit with BLO (Q.764 §2.8.2). again: the circuit
// is already blocked and the far end must hear it again.
func (m *Manager) startBlock(c *circuit, again bool) {
	if c.local && !again {
		return
	}
	c.local = true
	m.stop(c, isup.UBL, isup.CGU)
	m.start(c.group.dest.dpc, isup.BLO, []*circuit{c}, &isup.Message{Type: isup.BLO}, nil)
}

// resetCircuits resets circuits: GRS for runs of 2 to 32 adjacent codes, RSC
// for a single one (Q.764 §2.9.3; Q.763 §3.43: GRS range 0 is reserved).
func (m *Manager) resetCircuits(d *dest, cics []*circuit) {
	for _, run := range runs(cics, maxGroup) {
		for _, c := range run {
			c.reset = true
			c.busy = false
			m.stop(c, isup.RSC, isup.GRS)
		}
		if len(run) == 1 {
			m.start(d.dpc, isup.RSC, run, &isup.Message{Type: isup.RSC}, nil)
			continue
		}
		rs, _ := isup.Range{Circuits: len(run)}.Encode()
		grs := &isup.Message{Type: isup.GRS}
		grs.Set(isup.RangeAndStatus, rs)
		m.start(d.dpc, isup.GRS, run, grs, nil)
	}
}

// runs splits circuits, in code order, into runs of adjacent codes of at most
// n circuits.
func runs(cics []*circuit, n int) [][]*circuit {
	var out [][]*circuit
	var cur []*circuit
	for _, c := range cics {
		if len(cur) > 0 && (c.cic != cur[len(cur)-1].cic+1 || len(cur) == n) {
			out = append(out, cur)
			cur = nil
		}
		cur = append(cur, c)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// Errors of the maintenance requests.
var (
	ErrNoGroup   = errors.New("circuit: no such group")
	ErrNoCircuit = errors.New("circuit: circuit codes not in the group")
)

// pick returns the circuits of a group from first, count of them.
func (m *Manager) pick(name string, first uint16, count int) (*group, []*circuit, error) {
	g := m.group(name)
	if g == nil {
		return nil, nil, ErrNoGroup
	}
	if count < 1 {
		return nil, nil, fmt.Errorf("%w: count %d", ErrNoCircuit, count)
	}
	var l []*circuit
	for i := 0; i < count; i++ {
		c := m.circuit(g.dest.dpc, uint16(int(first)+i))
		if c == nil || c.group != g {
			return nil, nil, fmt.Errorf("%w: %d", ErrNoCircuit, int(first)+i)
		}
		l = append(l, c)
	}
	return g, l, nil
}

// Block blocks circuits for maintenance (Q.764 §2.8.2): BLO for one circuit,
// maintenance oriented CGB for adjacent runs of up to 32.
func (m *Manager) Block(name string, first uint16, count int) error {
	return m.blocking(name, first, count, true)
}

// Unblock removes our maintenance block: UBL or CGU.
func (m *Manager) Unblock(name string, first uint16, count int) error {
	return m.blocking(name, first, count, false)
}

func (m *Manager) blocking(name string, first uint16, count int, block bool) error {
	m.mu.Lock()
	defer m.unlock()
	g, cics, err := m.pick(name, first, count)
	if err != nil {
		return err
	}
	dpc := g.dest.dpc
	undo := []isup.Type{isup.UBL, isup.CGU}
	if !block {
		undo = []isup.Type{isup.BLO, isup.CGB}
	}
	for _, c := range cics {
		c.local = block
		m.stop(c, undo...)
	}
	m.sendBlocking(dpc, cics, block)
	verb := map[bool]string{true: "blocking", false: "unblocking"}[block]
	m.event(Event{DPC: dpc, CIC: first, Text: fmt.Sprintf("%s %d circuits of %s (operator)", verb, count, name)})
	return nil
}

// sendBlocking starts BLO or UBL for single circuits and maintenance
// oriented CGB or CGU for adjacent runs.
func (m *Manager) sendBlocking(dpc uint32, cics []*circuit, block bool) {
	one, grp := isup.BLO, isup.CGB
	if !block {
		one, grp = isup.UBL, isup.CGU
	}
	for _, run := range runs(cics, maxGroup) {
		if len(run) == 1 {
			m.start(dpc, one, run, &isup.Message{Type: one}, nil)
			continue
		}
		// Q.763 §3.43 — status bit n is the code in the label plus n.
		status := make([]bool, len(run))
		for i := range status {
			status[i] = true
		}
		rs, _ := isup.Range{Circuits: len(run), Status: status}.Encode()
		msg := &isup.Message{Type: grp}
		msg.Set(isup.CircuitGroupSupervision, []byte{0}) // maintenance oriented
		msg.Set(isup.RangeAndStatus, rs)
		m.start(dpc, grp, run, msg, status)
	}
}

// Reset resets circuits (Q.764 §2.9.3): RSC or GRS. It also clears what only
// a reset clears here: the far end's "unequipped" (§2.12) and ISUP at the far
// end being unequipped (§2.13).
func (m *Manager) Reset(name string, first uint16, count int) error {
	m.mu.Lock()
	defer m.unlock()
	g, cics, err := m.pick(name, first, count)
	if err != nil {
		return err
	}
	for _, c := range cics {
		c.unequ = false
	}
	if g.dest.upu && g.dest.upuCause == upuUnequipped {
		g.dest.upu = false
	}
	m.resetCircuits(g.dest, cics)
	m.event(Event{DPC: g.dest.dpc, CIC: first, Text: fmt.Sprintf("resetting %d circuits of %s (operator)", count, name)})
	return nil
}
