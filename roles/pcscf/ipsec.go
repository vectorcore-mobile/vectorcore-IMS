package pcscf

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/secagree"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
	"vectorcore-ims/internal/xfrm"
)

const (
	replayWindow = 32 // RFC 4303 §3.4.3 — the smallest that must be supported
	saPriority   = 100
	saGrace      = 30 * time.Second // TS 24.229 §5.2.2.2 — lifetime beyond the registration
	// TS 33.203 §7.1 rule 3 allows six SAs per direction: three sets of two.
	minClientPorts = 3
)

// IPsecSettings is what IPsec needs. Every field is required.
type IPsecSettings struct {
	ServerPort     uint16
	ClientPorts    []uint16 // TS 33.203 §7.4: the port changes at re-authentication
	Suites         []secagree.Suite
	SPIMin, SPIMax uint32
	AwaitAuth      time.Duration
	Timers         txn.Timers // toward a phone, TS 24.229 §7.7
}

// minSPI is the lowest number with ten digits (TS 33.203 Annex H).
const minSPI = 1_000_000_000

// Validate reports every problem at once. main is the ordinary SIP port.
func (s IPsecSettings) Validate(main uint16) error {
	var errs []error
	bad := func(cond bool, text string) {
		if cond {
			errs = append(errs, errors.New("ipsec: "+text))
		}
	}
	seen := map[uint16]bool{0: true, 5060: true, 5061: true, main: true}
	for _, p := range append([]uint16{s.ServerPort}, s.ClientPorts...) {
		bad(seen[p], "ports must differ, and not be 5060, 5061 or the sip.listen port") // TS 33.203 §7.1
		seen[p] = true
	}
	bad(len(s.ClientPorts) < minClientPorts, "client_ports needs at least 3 ports")
	bad(len(s.Suites) == 0, "suites is empty")
	for i, x := range s.Suites {
		bad(!x.Supported(), "unknown suite "+x.Alg+"/"+x.EAlg)
		bad(slices.Contains(s.Suites[:i], x), "suite listed twice")
	}
	bad(len(s.Suites) > 9, "too many suites")
	// TS 33.203 Annex H — spivalue = 10DIGIT.
	bad(s.SPIMin < minSPI || s.SPIMax < s.SPIMin || s.SPIMax-s.SPIMin < 1000, "spi_min must have ten digits, and spi_max must be at least 1000 higher")
	bad(s.AwaitAuth <= 0, "reg_await_auth must be positive")
	if err := s.Timers.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("ipsec: %w", err))
	}
	return errors.Join(errs...)
}

// Kernel installs security associations.
type Kernel interface {
	Add([]xfrm.TransportSA) error
	Remove([]xfrm.TransportSA) error
}

// saKey is the triple of TS 33.203 §7.1 rule 4.
type saKey struct {
	remote netip.AddrPort
	local  uint16
}

// saSet is the two pairs of associations made by one authentication.
type saSet struct {
	ue          netip.Addr
	privateID   string
	phone, ours secagree.Mechanism
	client      []string // Security-Client of the challenged REGISTER
	server      []string // Security-Server sent
	sas         []xfrm.TransportSA
	initial     bool // the challenged REGISTER was not protected
	radio       bool // TS 24.229 §7.7, fourth column

	// Guarded by store.mu.
	reg     *registration // nil while temporary
	until   time.Time
	timer   *time.Timer
	removed bool
}

func (s *saSet) keys() [2]saKey {
	return [2]saKey{{netip.AddrPortFrom(s.ue, s.phone.PortC), s.ours.PortS}, {netip.AddrPortFrom(s.ue, s.phone.PortS), s.ours.PortC}}
}

// ipsec holds all sets. Its maps are guarded by store.mu.
type ipsec struct {
	set     IPsecSettings
	kernel  Kernel
	table   map[saKey]*saSet // the SA_table of TS 33.203 §7.1
	pending map[netip.Addr]*saSet
	spis    map[uint32]bool
}

// UseIPsec turns IPsec on. It must be called before the first message.
func (p *PCSCF) UseIPsec(s IPsecSettings, k Kernel) error {
	if err := s.Validate(p.cfg().Addr.Port()); err != nil {
		return err
	}
	p.sec = &ipsec{set: s, kernel: k, table: map[saKey]*saSet{}, pending: map[netip.Addr]*saSet{}, spis: map[uint32]bool{}}
	p.store.dropSets = func(r *registration) {
		for _, s := range slices.Clone(r.sets) {
			p.removeSet(s, "registration ended")
		}
		if s := p.sec.pending[r.addr]; s != nil && s.privateID == r.privateID {
			p.removeSet(s, "registration ended")
		}
	}
	return nil
}

// ViaPorts names the protected server port in Via for what we send from a
// protected client port (TS 24.229 §5.2.6.4.3 6)).
func (s IPsecSettings) ViaPorts() map[uint16]uint16 {
	m := map[uint16]uint16{}
	for _, p := range s.ClientPorts {
		m[p] = s.ServerPort
	}
	return m
}

// IPsecEnabled reports whether IPsec is on.
func (p *PCSCF) IPsecEnabled() bool { return p.sec != nil }

// IPsecSets returns how many sets are up.
func (p *PCSCF) IPsecSets() int {
	if p.sec == nil {
		return 0
	}
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	return len(p.sec.table) / 2
}

// protected reports whether a message came in on one of the protected ports.
func (p *PCSCF) protected(src transport.Source) bool {
	return p.sec != nil && (src.Local.Port() == p.sec.set.ServerPort || slices.Contains(p.sec.set.ClientPorts, src.Local.Port()))
}

func (p *PCSCF) setFor(src transport.Source) *saSet {
	if !p.protected(src) {
		return nil
	}
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	return p.sec.table[saKey{netip.AddrPortFrom(src.Remote.Addr().Unmap(), src.Remote.Port()), src.Local.Port()}]
}

// admit applies TS 33.203 §7.1 ports rule 3 and rule 4, and §7.4.2a. The kernel
// has already dropped what was not protected but should have been.
func (p *PCSCF) admit(src transport.Source, m *sip.Message) bool {
	if p.sec == nil {
		return true
	}
	if !p.protected(src) {
		if m.IsRequest() {
			if m.Method == "REGISTER" || p.fromCore(src) {
				return true
			}
			r := p.store.source(placeOf(src.Remote, m))
			return r == nil || !p.secured(r) // unknown phones are handled later
		}
		// An answer to something we sent protected must come back protected.
		v, err := m.TopVia()
		return err != nil || v.Port != int(p.sec.set.ServerPort)
	}
	s := p.setFor(src)
	if s == nil {
		return false
	}
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if s.reg == nil {
		// A temporary set is only for the REGISTER that answers the challenge.
		return m.IsRequest() && m.Method == "REGISTER"
	}
	if r := s.reg; r.cur != s && r.next == s {
		p.takeIntoUse(r)
	}
	return true
}

// takeIntoUse is TS 24.229 §5.2.2.2: the new set replaces the old one, which
// stays for 64*T1. Caller holds mu.
func (p *PCSCF) takeIntoUse(r *registration) {
	old := r.cur
	r.cur, r.next = r.next, nil
	p.log.Info("ipsec new set in use", "reg", short(r.token))
	if old != nil {
		p.shorten(old, 64*p.sec.set.Timers.T1)
	}
}

func (p *PCSCF) secured(r *registration) bool {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	return r.cur != nil
}

// recordRoute is our Record-Route value. With an association, the one the phone
// sees has the protected server port (TS 24.229 §5.2.6.3.4 4), §5.2.6.4.3 4)).
func (p *PCSCF) recordRoute(d *dialog, phone bool) string {
	a := p.cfg().Addr
	if phone && p.secured(d.reg) {
		a = netip.AddrPortFrom(a.Addr(), p.sec.set.ServerPort)
	}
	return "<sip:" + d.token + "@" + a.String() + ";lr>"
}

// swapRecordRoute rewrites our entry in a response.
func (p *PCSCF) swapRecordRoute(r *sip.Message, d *dialog, phone bool) {
	if p.sec == nil {
		return
	}
	list, err := r.List("Record-Route")
	if err != nil || len(list) == 0 {
		return
	}
	for i, v := range list {
		if n, err := sip.ParseNameAddr(v); err == nil && p.ours(n.URI, d.token) {
			list[i] = p.recordRoute(d, phone)
		}
	}
	r.SetList("Record-Route", list)
}

// ServerTimers returns the timers for a request from src.
func (p *PCSCF) ServerTimers(src transport.Source) txn.Timers {
	if s := p.setFor(src); s != nil && s.radio {
		return p.sec.set.Timers
	}
	return p.cfg().Timers
}

// ResponseDest sends answers to protected requests under protection.
// TS 24.229 §5.2.2.2 NOTE 3: over UDP not to the port the request came from;
// rport is ignored. TS 33.203 §7.1: from our client to the phone's server port.
func (p *PCSCF) ResponseDest(src transport.Source, d transport.Dest) transport.Dest {
	if !p.protected(src) {
		return d
	}
	s := p.setFor(src)
	if s == nil {
		// Gone since the message came in. An unknown network is never sent to, so
		// the answer does not leave in the clear.
		return transport.Dest{Network: "none"}
	}
	return transport.Dest{Network: d.Network, Addr: netip.AddrPortFrom(s.ue, s.phone.PortS), From: s.ours.PortC, Conn: d.Conn}
}

// secReg is what one REGISTER says about IPsec. nil means: without IPsec.
type secReg struct {
	set    *saSet // the request was protected with this
	client []string
	phone  secagree.Mechanism
	radio  bool
	// restart: the phone reuses what its old registration has, over TCP.
	restart bool
	// shared are the suites that we and the phone both have.
	shared []secagree.Suite
}

// clash returns the registration at addr that already uses a protected client
// port or an SPI of m. Caller holds mu.
func (p *PCSCF) clash(addr netip.Addr, m secagree.Mechanism) *registration {
	r := p.store.byAddr[place{addr: addr}] // IPsec is never behind a NAT (dropBehindNAT)
	if r == nil {
		return nil
	}
	for _, s := range r.sets {
		o := s.phone
		if o.PortC == m.PortC || o.SPIC == m.SPIC || o.SPIC == m.SPIS || o.SPIS == m.SPIC || o.SPIS == m.SPIS {
			return r
		}
	}
	return nil
}

// radioAccess is the list of TS 24.229 §7.7.
var radioAccess = strings.Fields(`3GPP-GERAN 3GPP-UTRAN-FDD 3GPP-UTRAN-TDD 3GPP-E-UTRAN-FDD 3GPP-E-UTRAN-TDD
	3GPP-E-UTRAN-ProSe-UNR 3GPP-NR-FDD 3GPP-NR-TDD 3GPP-NR-U-FDD 3GPP-NR-U-TDD 3GPP-NR-SAT 3GPP-NR-ProSe-L2UNR
	3GPP-NR-ProSe-L3UNR 3GPP-NR-REDCAP 3GPP2-1X 3GPP2-1X-HRPD 3GPP2-UMB IEEE-802.11 IEEE-802.11a IEEE-802.11b
	IEEE-802.11g IEEE-802.11n IEEE-802.11ac DVB-RCS2`)

func isRadio(m *sip.Message) bool {
	list, err := m.List("P-Access-Network-Info")
	if err != nil {
		return false
	}
	for _, v := range list {
		t, _, _ := strings.Cut(v, ";")
		if slices.ContainsFunc(radioAccess, func(r string) bool { return strings.EqualFold(r, strings.TrimSpace(t)) }) {
			return true
		}
	}
	return false
}

// stripSecAgree removes what is only between the phone and us (RFC 3329 §2.3.1).
func stripSecAgree(m *sip.Message) {
	for _, h := range []string{"Require", "Proxy-Require"} {
		list, err := m.List(h)
		if err != nil || len(list) == 0 {
			continue
		}
		list = slices.DeleteFunc(list, func(s string) bool { return strings.EqualFold(s, "sec-agree") })
		if len(list) == 0 {
			m.Del(h)
		} else {
			m.SetList(h, list)
		}
	}
	m.Del("Security-Client")
	m.Del("Security-Verify")
}

func hasTag(m *sip.Message, header, tag string) bool {
	list, _ := m.List(header)
	return slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, tag) })
}

func refuse(code int, why string) *proxy.Decision { return &proxy.Decision{Reject: code, Why: why} }

// secRegister is the IPsec part of a REGISTER (TS 24.229 §5.2.2.1, §5.2.2.2).
func (p *PCSCF) secRegister(req *proxy.Request, privateID string) (*secReg, *proxy.Decision) {
	if p.sec == nil {
		return nil, nil
	}
	m, set := req.Msg, p.setFor(req.Src)
	client, err1 := m.List("Security-Client")
	verify, err2 := m.List("Security-Verify")
	if err1 != nil || err2 != nil {
		return nil, refuse(400, "Security header is not readable")
	}
	if p.protected(req.Src) && set == nil {
		return nil, refuse(403, "association has ended")
	}
	if set == nil && (len(client) == 0 || !hasTag(m, "Require", "sec-agree") || !hasTag(m, "Proxy-Require", "sec-agree")) {
		if hasTag(m, "Proxy-Require", "sec-agree") {
			return nil, refuse(400, "sec-agree without Security-Client") // §5.2.2.2 2) a)
		}
		return nil, nil // §5.2.2.1 2) a)
	}
	sr := &secReg{set: set, client: client, radio: isRadio(m)}
	temporary := false
	if set != nil {
		p.store.mu.Lock()
		temporary = set.reg == nil
		p.store.mu.Unlock()
		if privateID != set.privateID {
			return nil, refuse(403, "another private identity") // 3) c)
		}
		// TS 33.203 §7.1 rule 2.
		// OPEN: a name in Via must be resolved first. Such a REGISTER is refused.
		if v, err := m.TopVia(); err != nil || !sameAddr(v.Host, set.ue) {
			return nil, refuse(400, "Via is not the phone's address")
		}
	}
	if temporary { // 3) a)
		if len(client) == 0 || len(verify) == 0 {
			return nil, refuse(400, "no Security-Client or Security-Verify")
		}
		if !secagree.Same(client, set.client) || !secagree.Same(verify, set.server) {
			d := refuse(494, "Security headers changed on the way")
			d.OnResponse = func(r *sip.Message, _ bool) { r.SetList("Security-Server", set.server) } // RFC 3329 §2.3.1
			return nil, d
		}
		sr.phone = set.phone
		stripSecAgree(m)
		return sr, nil
	}
	offered, err := secagree.Parse(client)
	if err == nil && len(client) == 0 {
		err = errors.New("no Security-Client") // 3) b)
	}
	if err == nil {
		sr.phone, err = secagree.Select(p.sec.set.Suites, offered)
		sr.shared = secagree.Shared(p.sec.set.Suites, offered)
	}
	if errors.Is(err, secagree.ErrNone) {
		// TS 33.203 §7.3.2.1 — an error; the code is ours to choose. This one
		// tells the phone that it may register without IPsec.
		d := refuse(420, err.Error())
		d.OnResponse = func(r *sip.Message, _ bool) { r.Add("Unsupported", "sec-agree") }
		return nil, d
	}
	if err != nil {
		return nil, refuse(400, err.Error())
	}
	if set != nil && sr.phone.PortS != set.phone.PortS {
		return nil, refuse(400, "protected server port changed") // TS 33.203 §7.4
	}
	// TS 33.203 §7.1 rule 3. A phone that starts again may have lost its sets
	// (§7.4.2a) and may reuse its port and SPIs. The kernel cannot hold both
	// sets, so the old registration must end before the phone has proved who it
	// is. Operator decision 2026-12-03: allow it, but only over TCP, where the
	// sender is known to be at that address. A UDP source can be forged.
	// evidence: the Nokia 225 starts with SPIs 1234 and 1235 every time, over TCP.
	//
	// OPEN: §7.1 rule 3 against §7.4.2a — which one applies to such a phone?
	p.store.mu.Lock()
	clash := p.clash(req.Src.Remote.Addr().Unmap(), sr.phone)
	p.store.mu.Unlock()
	if clash != nil {
		if set != nil || req.Src.Network != "tcp" {
			return nil, refuse(403, "phone's port or SPI is in use")
		}
		sr.restart = true
	}
	stripSecAgree(m)
	return sr, nil
}

func sameAddr(host string, a netip.Addr) bool {
	h, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && h.Unmap() == a
}

// integrity is the value of integrity-protected (TS 24.229 §5.2.2.2 1)).
func (p *PCSCF) integrity(sr *secReg, answer bool) string {
	if sr.set == nil {
		return "no"
	}
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if sr.set.reg != nil || answer {
		return "yes"
	}
	return "no"
}

// challenged makes the temporary set for a 401 and adds Security-Server.
// ck and ik are the values from WWW-Authenticate. An error means that the 401
// must not reach the phone.
func (p *PCSCF) challenged(sr *secReg, addr netip.Addr, privateID, ckHex, ikHex string, r *sip.Message) error {
	ck, err1 := hex.DecodeString(ckHex)
	ik, err2 := hex.DecodeString(ikHex)
	if err1 != nil || err2 != nil {
		return errors.New("keys in 401 are not readable")
	}
	integ, enc, err := secagree.Keys(sr.phone.Suite, ck, ik)
	if err != nil {
		return err
	}
	s := &saSet{ue: addr, privateID: privateID, phone: sr.phone, client: sr.client, initial: sr.set == nil, radio: sr.radio}
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if old := p.sec.pending[addr]; old != nil {
		p.removeSet(old, "new challenge") // §5.2.2.2 1)
	}
	if r := p.clash(addr, sr.phone); r != nil {
		if !sr.restart {
			return errors.New("phone's port or SPI is in use")
		}
		// The whole registration ends: without its set it would no longer ask
		// for protection.
		p.store.remove(r, "phone started again")
	}
	s.ours = secagree.Mechanism{Suite: sr.phone.Suite, PortS: p.sec.set.ServerPort}
	// The pair (our client port, phone's server port) must be new, or the old
	// and the new set could not be told apart.
	for _, c := range p.sec.set.ClientPorts {
		s.ours.PortC = c
		k := s.keys()
		if p.sec.table[k[0]] == nil && p.sec.table[k[1]] == nil {
			break
		}
		s.ours.PortC = 0
	}
	if s.ours.PortC == 0 {
		return errors.New("no client port or phone port is free")
	}
	if s.ours.SPIC, err = p.newSPI(sr.phone); err != nil {
		return err
	}
	if s.ours.SPIS, err = p.newSPI(sr.phone); err != nil {
		delete(p.sec.spis, s.ours.SPIC)
		return err
	}
	s.build(p.cfg().Addr.Addr(), integ, enc)
	if err := p.sec.kernel.Add(s.sas); err != nil {
		delete(p.sec.spis, s.ours.SPIC)
		delete(p.sec.spis, s.ours.SPIS)
		return err
	}
	for _, k := range s.keys() {
		p.sec.table[k] = s
	}
	p.sec.pending[addr] = s
	p.lifetime(s, p.sec.set.AwaitAuth) // §5.2.2.2 4)
	// The suites we share with the phone, in our order; the highest q wins.
	//
	// This departs from RFC 3329 §2.3.1 (our list must not depend on the phone's),
	// TS 24.229 §5.2.2.2 3) (static list) and TS 33.203 §7.2 SM6 (all we support).
	// Operator decision 2026-12-04, always on: see docs/quirks.md. A phone's list
	// that was cut on the way is still caught, as the phone repeats it under IPsec
	// (TS 33.203 Annex H, checked in secRegister).
	for i, x := range sr.shared {
		m := s.ours
		m.Suite = x
		s.server = append(s.server, strings.Replace(m.String(), "ipsec-3gpp;", fmt.Sprintf("ipsec-3gpp;q=0.%d;", 9-i), 1))
	}
	r.Del("Security-Server")
	r.SetList("Security-Server", s.server)
	p.log.Info("ipsec set up", "remote", addr, "alg", s.phone.Alg, "ealg", s.phone.EAlg, "client_port", s.ours.PortC, "first", s.initial)
	return nil
}

// newSPI returns an unused SPI that the phone did not choose either
// (TS 33.203 §7.1, §7.2). Caller holds mu.
func (p *PCSCF) newSPI(phone secagree.Mechanism) (uint32, error) {
	n := p.sec.set.SPIMax - p.sec.set.SPIMin + 1
	start := rand.Uint32N(n)
	for i := range n {
		v := p.sec.set.SPIMin + (start+i)%n
		if !p.sec.spis[v] && v != phone.SPIC && v != phone.SPIS {
			p.sec.spis[v] = true
			return v, nil
		}
	}
	return 0, errors.New("no SPI is free")
}

// build makes the two pairs of associations (TS 33.203 §7.1, §7.2).
func (s *saSet) build(local netip.Addr, integ, enc []byte) {
	us, ue := net.IP(local.Unmap().AsSlice()), net.IP(s.ue.AsSlice())
	// Our SPIs are unique here, so they also name the associations (reqid). The
	// phone's are not: the outbound ones borrow the number of the matching one.
	sa := func(in bool, sp, dp uint16, spi, id uint32) xfrm.TransportSA {
		x := xfrm.TransportSA{Src: us, Dst: ue, SrcPort: sp, DstPort: dp, SPI: spi, Reqid: int(id), Inbound: in,
			IntKey: integ, EncKey: enc, ReplayWindow: replayWindow, Priority: saPriority}
		if in {
			x.Src, x.Dst = ue, us
		}
		switch {
		case s.phone.EAlg == "aes-gcm":
			x.AEAD, x.AEADKey = "rfc4106(gcm(aes))", enc
		case s.phone.Alg == "aes-gmac":
			x.AEAD, x.AEADKey = "rfc4543(gcm(aes))", integ
		}
		return x
	}
	s.sas = []xfrm.TransportSA{
		sa(true, s.phone.PortC, s.ours.PortS, s.ours.SPIS, s.ours.SPIS),
		sa(false, s.ours.PortS, s.phone.PortC, s.phone.SPIC, s.ours.SPIS),
		sa(false, s.ours.PortC, s.phone.PortS, s.phone.SPIS, s.ours.SPIC),
		sa(true, s.phone.PortS, s.ours.PortC, s.ours.SPIC, s.ours.SPIC),
	}
}

// lifetime ends s after d. Caller holds mu.
func (p *PCSCF) lifetime(s *saSet, d time.Duration) {
	if s.timer != nil {
		s.timer.Stop()
	}
	s.until = time.Now().Add(d)
	var t *time.Timer
	t = time.AfterFunc(d, func() {
		p.store.mu.Lock()
		defer p.store.mu.Unlock()
		if s.timer == t {
			p.removeSet(s, "expired")
		}
	})
	s.timer = t
}

func (p *PCSCF) shorten(s *saSet, d time.Duration) {
	if time.Until(s.until) > d {
		p.lifetime(s, d)
	}
}

// removeSet is the only way a set ends. Caller holds mu.
func (p *PCSCF) removeSet(s *saSet, why string) {
	if s.removed {
		return
	}
	s.removed = true
	if s.timer != nil {
		s.timer.Stop()
	}
	for _, k := range s.keys() {
		if p.sec.table[k] == s {
			delete(p.sec.table, k)
		}
	}
	if p.sec.pending[s.ue] == s {
		delete(p.sec.pending, s.ue)
	}
	delete(p.sec.spis, s.ours.SPIC)
	delete(p.sec.spis, s.ours.SPIS)
	if r := s.reg; r != nil {
		r.sets = slices.DeleteFunc(r.sets, func(x *saSet) bool { return x == s })
		if r.next == s {
			r.next = nil
		}
		if r.cur == s {
			r.cur, r.next = r.next, nil // §5.2.2.2: the new set is used when the old one expires
		}
	}
	if err := p.sec.kernel.Remove(s.sas); err != nil {
		p.log.Warn("ipsec set not removed", "remote", s.ue, "err", err)
	}
	p.log.Info("ipsec set removed", "remote", s.ue, "why", why)
}

// adopt is what a 200 to REGISTER means for the sets (TS 24.229 §5.2.2.2,
// TS 33.203 §7.4.2a). sr is nil for a REGISTER without IPsec.
func (p *PCSCF) adopt(sr *secReg, addr netip.Addr, life time.Duration) {
	if p.sec == nil {
		return
	}
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	r := p.store.byAddr[place{addr: addr}] // IPsec is never behind a NAT (dropBehindNAT)
	if r == nil {
		return
	}
	drop := func(keep ...*saSet) {
		for _, s := range slices.Clone(r.sets) {
			if !slices.Contains(keep, s) {
				p.removeSet(s, "replaced")
			}
		}
	}
	if sr == nil || sr.set == nil {
		// The phone registered without protection: it has no old associations.
		drop()
		return
	}
	s := sr.set
	if s.removed {
		return
	}
	if s.reg == nil {
		s.reg = r
		r.sets = append(r.sets, s)
		delete(p.sec.pending, addr)
		if s.initial || r.cur == nil {
			drop(s)
			r.cur, r.next = s, nil
		} else {
			drop(s, r.cur)
			r.next = s
		}
	}
	for _, x := range r.sets {
		// A lifetime is never made shorter here.
		if d := life + saGrace; time.Until(x.until) < d && (x == s || x == r.cur) {
			p.lifetime(x, d)
		}
	}
}

// secFailed ends a temporary set after an authentication that did not succeed. It
// stays long enough to repeat the answer, which it protects.
func (p *PCSCF) secFailed(sr *secReg) {
	if sr == nil || sr.set == nil {
		return
	}
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if s := sr.set; s.reg == nil && !s.removed {
		p.shorten(s, 64*p.sec.set.Timers.T1)
	}
}

// checkVerify handles Security-Verify in other requests from a phone.
//
// OPEN: RFC 3329 §2.3.1 says that the phone must send it. TS 24.229 §5.2.6.3
// does not say what to do when it is missing. It is accepted: the request was
// protected.
func (p *PCSCF) checkVerify(req *proxy.Request) *proxy.Decision {
	s := p.setFor(req.Src)
	if s == nil {
		return nil
	}
	if v, err := req.Msg.List("Security-Verify"); err != nil || len(v) > 0 && !secagree.Same(v, s.server) {
		d := refuse(494, "Security-Verify is not what we sent")
		d.OnResponse = func(r *sip.Message, _ bool) { r.SetList("Security-Server", s.server) }
		return d
	}
	stripSecAgree(req.Msg)
	return nil
}
