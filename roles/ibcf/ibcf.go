// Package ibcf is the Interconnection Border Control Function: the border of
// our network toward other networks (TS 23.228 §4.14, TS 24.229 §5.10). It
// is a B2BUA (IMS-ALG, §5.10.5, §6.7.1) between an inside interface (our
// network) and an outside one (the peers), so nothing of our network's
// routing reaches a peer (topology hiding, §5.10.4, by construction), with
// rtpengine as the TrGW for the media.
//
// Exit point (§5.10.2): a BGCF sends Route: <ibcf>, <peer URI>; the call goes
// to that peer. Entry point (§5.10.3): a request from a peer's address goes to
// the first I-CSCF of the pool that answers (step 4), an emergency call from a
// peer allowed to send them to an E-CSCF (step 2C).
//
// Registration with peers outside the IM CN subsystem (SIP trunks): see
// register.go.
//
// OPEN, not built (operator decision 2026-12-12 for the first build):
//   - registration through the IBCF (§5.10.2.1, §5.10.3.1, roaming): REGISTER
//     gets 403;
//   - STIR/SHAKEN (§5.10.3.2 step 9), Ms (§5.10.10), annex I routing;
//   - §5.10.1: a B2BUA between visited and home network keeps Call-ID and
//     tags; no roaming peer exists here;
//   - "orig" toward the I-CSCF (§5.10.3.2 steps 5, 7), "received-realm"
//     (step 6), P-Private-Network-Indication (steps 1A, 1B, 2C): no peer
//     sends private network traffic; charging (fe-identifier, steps 6 to 9
//     of §5.10.2.2 and 8 of §5.10.3.2);
//   - RFC 4028 session timers run by the IBCF (§5.10.2.2 "may");
//   - THIG encryption (§5.10.4.2): the B2BUA hides by building its own
//     headers instead;
//   - 3xx: not recursed (§5.10.2.2), passed back.
package ibcf

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/b2bua"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// Counters count requests outside a dialog.
type Counters struct {
	Requests atomic.Uint64
	Refused  atomic.Uint64
}

// IBCF is the role: the B2BUA's Handler.
type IBCF struct {
	Counters Counters

	set     atomic.Pointer[Settings]
	dns     resolve.DNS
	log     *slog.Logger
	rtp     *rtpengine.Client
	inside  *b2bua.Side
	outside *b2bua.Side
	engine  *b2bua.Engine

	regMu sync.Mutex
	regs  map[string]*peerReg // by peer name (register.go)

	mu    sync.Mutex
	peers map[string]*PeerStats   // by peer name
	pool  map[string]*TargetStats // by pool URI
}

// PeerStats count one peer's calls.
type PeerStats struct {
	In, Out, Refused, Active uint64
	LastRefusal              string
	LastRefusalAt            time.Time
}

// TargetStats count one entry of an inbound pool.
type TargetStats struct {
	Tried, Answered, Rejected, Failed uint64
	LastFailure                       string
	LastFailureAt                     time.Time
}

// New creates the IBCF. rtp is nil when media does not use rtpengine.
func New(set Settings, dns resolve.DNS, rtp *rtpengine.Client, log *slog.Logger) (*IBCF, error) {
	if (rtp == nil) == set.Media {
		return nil, errors.New("ibcf: rtpengine must be given exactly when it is enabled")
	}
	x := &IBCF{dns: dns, log: log, rtp: rtp, peers: map[string]*PeerStats{}, pool: map[string]*TargetStats{},
		regs: map[string]*peerReg{}}
	if err := x.Apply(set); err != nil {
		return nil, err
	}
	return x, nil
}

// Apply puts new settings in use.
func (x *IBCF) Apply(set Settings) error {
	if err := set.Validate(); err != nil {
		return err
	}
	if old := x.set.Load(); old != nil && old.Media != set.Media {
		return errors.New("rtpengine.enabled changes only at restart")
	}
	x.set.Store(&set)
	x.reconcile(&set)
	return nil
}

// Settings returns the settings in use.
func (x *IBCF) Settings() Settings { return *x.set.Load() }

// Attach joins the IBCF to its engine and the two sides.
func (x *IBCF) Attach(e *b2bua.Engine, inside, outside *b2bua.Side) {
	x.engine, x.inside, x.outside = e, inside, outside
	x.reconcile(x.set.Load())
}

// call is the IBCF's state of one call (b2bua.Call.Data).
type call struct {
	peer  string
	in    bool // from the peer into our network
	media *media
}

// Route implements b2bua.Handler.
func (x *IBCF) Route(r *b2bua.Incoming) b2bua.Decision {
	x.Counters.Requests.Add(1)
	set := x.set.Load()
	m := r.Msg
	var d b2bua.Decision
	if m.Method == "OPTIONS" && x.toUs(set, m) {
		// RFC 3261 §11.2 — OPTIONS to us (a peer's keep-alive) is answered.
		return b2bua.Decision{Reject: 200, Why: "OPTIONS to us"}
	}
	if m.Method == "OPTIONS" && r.Side == x.outside {
		// RFC 3261 §11.2 — the same for an OPTIONS to the Contact we
		// registered with that peer (Asterisk's qualify): we are the UA
		// there, not a user inside.
		if p := peerByAddr(set, r.Src.Remote.Addr()); p != nil && x.toContact(set, p, m.RequestURI) {
			return b2bua.Decision{Reject: 200, Why: "OPTIONS to our registered Contact"}
		}
	}
	if m.Method == "REGISTER" {
		d = b2bua.Decision{Reject: 403, Why: "registration through the IBCF is not supported"}
	} else if r.Side == x.inside {
		d = x.exit(set, r)
	} else {
		d = x.entry(set, r)
	}
	if d.Reject >= 300 {
		x.Counters.Refused.Add(1)
		x.log.Info("request refused", "side", r.Side.Name, "from", r.Src.Remote, "method", m.Method, "code", d.Reject, "why", d.Why)
	}
	return d
}

// toUs reports whether a request is for the IBCF itself: no Route past us
// and a Request-URI without user part naming us.
func (x *IBCF) toUs(set *Settings, m *sip.Message) bool {
	routes, _ := m.List("Route")
	if len(routes) > 1 || len(routes) == 1 && !x.isUs(set, routes[0]) {
		return false
	}
	u, err := sip.ParseURI(m.RequestURI)
	return err == nil && u.IsSIP() && !u.HasUser && x.hostIsUs(set, u)
}

func (x *IBCF) hostIsUs(set *Settings, u sip.URI) bool {
	if strings.EqualFold(u.Host, set.Host) {
		return true
	}
	a, err := netip.ParseAddr(u.Host)
	if err != nil {
		return false
	}
	port := uint16(u.Port)
	if port == 0 {
		port = 5060
	}
	ap := netip.AddrPortFrom(a.Unmap(), port)
	return ap == set.Inside || ap == set.Outside
}

func (x *IBCF) isUs(set *Settings, route string) bool {
	n, err := sip.ParseNameAddr(route)
	if err != nil {
		return false
	}
	u, err := sip.ParseURI(n.URI)
	return err == nil && x.hostIsUs(set, u)
}

// exit is §5.10.2.2: a request from our network to a peer.
func (x *IBCF) exit(set *Settings, r *b2bua.Incoming) b2bua.Decision {
	m := r.Msg
	if !trusted(set.Trusted, r.Src.Remote.Addr()) {
		return b2bua.Decision{Reject: 403, Why: "inside source not in ims.trusted"}
	}
	routes, err := m.List("Route")
	if err != nil {
		return b2bua.Decision{Reject: 400, Why: "bad Route"}
	}
	// Step 1A — our own entry is removed; the next one names the peer.
	if len(routes) > 0 && x.isUs(set, routes[0]) {
		routes = routes[1:]
	}
	if len(routes) != 1 {
		// OPEN: a request with no peer named, or with more than one Route
		// entry left: forwarding on the Request-URI alone (§5.10.2.2 NOTE 3)
		// is not done.
		return b2bua.Decision{Reject: 404, Why: "no single peer named after our Route entry"}
	}
	p := x.peerByURI(set, routes[0])
	if p == nil {
		return b2bua.Decision{Reject: 404, Why: "the Route entry after ours is no configured peer"}
	}
	if why := notAllowed(p, m.Method); why != "" {
		return b2bua.Decision{Reject: 403, Why: why}
	}
	if p.Register {
		// No valid binding with the peer: 503, for the BGCF to try its
		// next exit (operator decision 2026-12-13, register.go).
		if r := x.reg(p.Name); r == nil || !r.c.Valid() {
			return b2bua.Decision{Reject: 503, Why: "not registered with peer " + p.Name}
		}
	}
	target := b2bua.Target{Dests: x.resolve(p.URI)}
	if p.TelToSIP {
		target.RequestURI = telToSIP(m.RequestURI, p.URI)
	}
	if !p.Trusted {
		// §4.4.12, §4.4.15 — as screenOut, for the Request-URI set here.
		if target.RequestURI == "" {
			target.RequestURI = m.RequestURI
		}
		target.RequestURI = withoutParams(target.RequestURI)
	}
	if p.Auth != nil {
		target.Auth = &b2bua.Credentials{User: p.Auth.User, Password: p.Auth.Password}
	}
	x.count(p.Name, func(s *PeerStats) { s.Out++; s.Active++ })
	return b2bua.Decision{Side: x.outside, Targets: []b2bua.Target{target},
		Data: &call{peer: p.Name, media: newMedia(x.rtp, p.SRTP, false)}}
}

// entry is §5.10.3.2: a request from a peer into our network.
func (x *IBCF) entry(set *Settings, r *b2bua.Incoming) b2bua.Decision {
	m := r.Msg
	p := peerByAddr(set, r.Src.Remote.Addr())
	if p == nil {
		// §5.10.1 — "may reject the SIP request based on local policy".
		return b2bua.Decision{Reject: 403, Why: "source is no configured peer"}
	}
	refuse := func(code int, why string) b2bua.Decision {
		x.count(p.Name, func(s *PeerStats) { s.Refused++; s.LastRefusal, s.LastRefusalAt = why, time.Now() })
		return b2bua.Decision{Reject: code, Why: why}
	}
	if why := notAllowed(p, m.Method); why != "" {
		return refuse(403, why)
	}
	routes, err := m.List("Route")
	if err != nil {
		return refuse(400, "bad Route")
	}
	if !p.Trusted && len(routes) > 0 && hasParam(routes[0], "orig") {
		return refuse(403, `"orig" from an untrusted peer`) // §5.10.3.2
	}
	// Steps 1C and 4: our entry is removed and the request goes to an
	// I-CSCF. Other Route entries from a peer are not followed (local
	// policy: a peer does not steer requests inside our network).
	pool, what := set.ICSCF, "I-CSCF"
	if emergencyURN(m.RequestURI) {
		// Step 2C. A peer not allowed emergency calls is refused (operator
		// decision 2026-12-12).
		if !p.Emergency {
			return refuse(403, "emergency call from a peer not allowed to send them")
		}
		pool, what = set.ECSCF, "E-CSCF"
	}
	ruri := ""
	if x.toContact(set, p, m.RequestURI) {
		// To the Contact we registered: the called party is in To
		// (register.go).
		to, err := sip.ParseNameAddr(m.Get("To"))
		if err != nil {
			return refuse(400, "bad To")
		}
		ruri = to.URI
	}
	if !p.Trusted {
		u, why := x.entryURI(set, p, cmp.Or(ruri, m.RequestURI))
		if why != "" {
			return refuse(404, why)
		}
		if u != "" {
			ruri = u
		}
	}
	var targets []b2bua.Target
	for _, u := range pool {
		targets = append(targets, b2bua.Target{RequestURI: ruri, Route: []string{"<" + u + ">"}, Dests: x.resolve(u), Wait: set.TargetTimeout})
	}
	x.count(p.Name, func(s *PeerStats) { s.In++; s.Active++ })
	x.log.Debug("call from a peer", "peer", p.Name, "to", what)
	return b2bua.Decision{Side: x.inside, Targets: targets, Data: &call{peer: p.Name, in: true, media: newMedia(x.rtp, p.SRTP, true)},
		// As the BGCF's exits: 408, 500, 504 (and 503, always) try the next.
		TryNext: func(code int) bool { return code == 408 || code == 500 || code == 504 },
		Tried:   func(i, code int) { x.tried(pool[i], code) }}
}

// Relay implements b2bua.Handler: screening and media for each message
// crossing.
func (x *IBCF) Relay(c *b2bua.Call, in, out *sip.Message, toward *b2bua.Leg) int {
	set := x.set.Load()
	st, _ := c.Data.(*call)
	if st == nil {
		return 0
	}
	p := peerByName(set, st.peer)
	if p == nil {
		// The peer was removed from the configuration during the call.
		return 0
	}
	toPeer := toward.Side == x.outside
	if out.IsRequest() {
		// Inside a dialog too: a REFER in a call (§5.10.1, local policy).
		if why := notAllowed(p, out.Method); why != "" {
			x.log.Info("request refused", "peer", p.Name, "method", out.Method, "why", why)
			return 403
		}
	}
	// The Refer-To of a REFER crosses as sent: only dialog IDs of a
	// Replaces in it are translated, by the B2BUA (operator decision
	// 2026-12-13). OPEN: a Refer-To naming a host or address inside our
	// network (a UE's contact, a core host name) is not screened toward
	// the peer (§5.10.4 configuration hiding is "can include").
	screen(p, out, toPeer)
	if st.media != nil {
		all := set.Codecs
		if toPeer {
			all = p.Codecs
		}
		if err := st.media.relay(in, out, toward, all); err != nil {
			x.log.Error("media not handled", "peer", p.Name, "err", err)
			if out.IsRequest() {
				if notAcceptable(err) {
					return 488
				}
				return 500 // RFC 3261 §21.5.1
			}
			// A response cannot be refused: the call is ended rather than
			// show one side the other's media address.
			out.Body = nil
			c.Release("media not handled")
		}
	}
	return 0
}

// Made implements b2bua.Maker: a BYE is screened like what is relayed (§4.4,
// §5.10.6). The rest holds nothing of the other side: a CANCEL is made of the
// INVITE as sent and must match it (RFC 3261 §9.1), an answer of ours of the
// request it answers.
func (x *IBCF) Made(c *b2bua.Call, _, out *sip.Message, toward *b2bua.Leg) {
	st, _ := c.Data.(*call)
	if st == nil || out.Method != "BYE" {
		return
	}
	if p := peerByName(x.set.Load(), st.peer); p != nil {
		screen(p, out, toward.Side == x.outside)
	}
}

// screen removes what may not cross the border with p.
func screen(p *Peer, out *sip.Message, toPeer bool) {
	if !p.Trusted {
		if toPeer {
			screenOut(out)
		} else {
			screenIn(out, p.AcceptIdentity)
			if p.FromAsIdentity {
				fromAsIdentity(out, p.AddPlus)
			}
		}
	} else if !toPeer && !out.IsRequest() {
		out.Del("P-Charging-Function-Addresses") // §5.10.3.2, response to an initial request
	}
	if toPeer && out.IsRequest() {
		out.Del("P-Charging-Function-Addresses") // §5.10.2.2 step 9
	}
	removeHeaders(out, p.Remove)
}

// Ended implements b2bua.Handler: the one end path of a call.
func (x *IBCF) Ended(c *b2bua.Call, why string) {
	st, _ := c.Data.(*call)
	if st == nil {
		return
	}
	st.media.end()
	x.count(st.peer, func(s *PeerStats) {
		if s.Active > 0 {
			s.Active--
		}
	})
	x.log.Info("call ended", "peer", st.peer, "from_peer", st.in, "why", why)
}

func (x *IBCF) count(peer string, f func(*PeerStats)) {
	x.mu.Lock()
	defer x.mu.Unlock()
	s := x.peers[peer]
	if s == nil {
		s = &PeerStats{}
		x.peers[peer] = s
	}
	f(s)
}

// tried records the outcome of one pool entry: 0 is no response or a
// transport error.
func (x *IBCF) tried(uri string, code int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	s := x.pool[uri]
	if s == nil {
		s = &TargetStats{}
		x.pool[uri] = s
	}
	s.Tried++
	switch {
	case code >= 200 && code < 300:
		s.Answered++
	case code == 0 || code == 408 || code == 500 || code == 503 || code == 504:
		s.Failed++
		s.LastFailure, s.LastFailureAt = failure(code), time.Now()
	default:
		s.Rejected++
	}
}

func failure(code int) string {
	if code == 0 {
		return "no response or transport error"
	}
	return itoa(code)
}

// PeerStats returns a copy of one peer's counters.
func (x *IBCF) PeerStats(name string) PeerStats {
	x.mu.Lock()
	defer x.mu.Unlock()
	if s := x.peers[name]; s != nil {
		return *s
	}
	return PeerStats{}
}

// PoolStats returns a copy of one pool entry's counters.
func (x *IBCF) PoolStats(uri string) TargetStats {
	x.mu.Lock()
	defer x.mu.Unlock()
	if s := x.pool[uri]; s != nil {
		return *s
	}
	return TargetStats{}
}

// Calls returns the calls in progress, with their peer.
func (x *IBCF) Calls() []CallInfo {
	var out []CallInfo
	for _, c := range x.engine.Calls() {
		st, _ := c.Data.(*call)
		if st == nil {
			continue
		}
		out = append(out, CallInfo{Info: c.Info(), Peer: st.peer, FromPeer: st.in, call: c})
	}
	return out
}

// CallInfo is one call for the API.
type CallInfo struct {
	b2bua.Info
	Peer     string
	FromPeer bool
	call     *b2bua.Call
}

// Release ends the call (§5.10.2.4, §5.10.3.4: BYE on both sides).
func (c CallInfo) Release(why string) { c.call.Release(why) }

// ErrNoCall: no call has that id.
var ErrNoCall = errors.New("no such call")

// Release ends the call with that id from here.
func (x *IBCF) Release(id, why string) error {
	for _, c := range x.Calls() {
		if c.ID == id {
			c.Release(why)
			return nil
		}
	}
	return ErrNoCall
}

// resolve finds the addresses of a SIP URI (RFC 3263).
func (x *IBCF) resolve(uri string) []transport.Dest {
	u, err := sip.ParseURI(uri)
	if err != nil {
		return nil
	}
	return x.Resolve(nil, u)
}

// Resolve implements b2bua.Config.Resolve.
func (x *IBCF) Resolve(_ *b2bua.Side, u sip.URI) []transport.Dest {
	ctx, cancel := context.WithTimeout(context.Background(), 2*x.set.Load().DNSTimeout)
	defer cancel()
	list, err := resolve.URI(ctx, x.dns, u)
	if err != nil {
		x.log.Warn("no address for a URI", "uri", u.String(), "err", err)
		return nil
	}
	out := make([]transport.Dest, 0, len(list))
	for _, a := range list {
		out = append(out, transport.Dest{Network: a.Network, Addr: a.Addr})
	}
	return out
}

func trusted(list []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func peerByAddr(set *Settings, a netip.Addr) *Peer {
	for i := range set.Peers {
		if trusted(set.Peers[i].Addresses, a) {
			return &set.Peers[i]
		}
	}
	return nil
}

func peerByName(set *Settings, name string) *Peer {
	for i := range set.Peers {
		if set.Peers[i].Name == name {
			return &set.Peers[i]
		}
	}
	return nil
}

// peerByURI finds the peer a Route entry names: same scheme, host and port.
func (x *IBCF) peerByURI(set *Settings, route string) *Peer {
	n, err := sip.ParseNameAddr(route)
	if err != nil {
		return nil
	}
	u, err := sip.ParseURI(n.URI)
	if err != nil {
		return nil
	}
	for i := range set.Peers {
		v, err := sip.ParseURI(set.Peers[i].URI)
		if err == nil && v.Scheme == u.Scheme && strings.EqualFold(v.Host, u.Host) && portOf(v) == portOf(u) {
			return &set.Peers[i]
		}
	}
	return nil
}

// portOf is the URI's port, or the default when none is written, so that
// sip:a;lr names the same peer as sip:a:5060. Local policy for finding a peer:
// RFC 3261 §19.1.4 would count the two URIs as different. RFC 3261 §18.2.1
// and RFC 3263 §4.2 — 5060, or 5061 for sips and for TLS.
func portOf(u sip.URI) int {
	if u.Port != 0 {
		return u.Port
	}
	if t, _ := u.Params.Get("transport"); u.Scheme == "sips" || strings.EqualFold(t, "tls") {
		return 5061
	}
	return 5060
}

func hasParam(route, name string) bool {
	n, err := sip.ParseNameAddr(route)
	if err != nil {
		return false
	}
	u, err := sip.ParseURI(n.URI)
	if err != nil {
		return false
	}
	_, ok := u.Params.Get(name)
	return ok
}

// emergencyURN: a service URN with top-level service "sos" (RFC 5031).
// notAllowed gives why a method may not cross with peer p, or "".
func notAllowed(p *Peer, method string) string {
	switch {
	case method == "REFER" && !p.Refer:
		return "REFER not allowed with this peer (refer: false)"
	case method == "SUBSCRIBE" && !p.Subscribe:
		return "SUBSCRIBE not allowed with this peer (subscribe: false)"
	}
	return ""
}

func emergencyURN(s string) bool {
	l := strings.ToLower(s)
	return l == "urn:service:sos" || strings.HasPrefix(l, "urn:service:sos.")
}

// entryURI is the Request-URI a request from an untrusted peer enters with
// when it is addressed to us: sip:+15551234@<IBCF> (a SIP trunk sends the
// dialled number to the address of its peer) becomes tel:+15551234, as our
// users register it and the I-CSCF routes it (TS 24.229 §5.3.2.1). The
// S-CSCF finds no user at sip:+15551234@<IBCF> and answers 480.
//
// Local policy (operator decision 2026-12-15): TS 24.229 §5.10.3.2 names no
// Request-URI translation on entry. A number without "+" is global only
// with the peer's add_plus_digits; any other user part at our address is
// refused (404) rather than guessed. Request-URIs not at our address are
// kept. RFC 3966 §5.1.4 — global numbers start with "+"; visual separators
// are dropped.
//
// It returns the new Request-URI, "" to keep it, or why it is refused.
func (x *IBCF) entryURI(set *Settings, p *Peer, ruri string) (string, string) {
	u, err := sip.ParseURI(ruri)
	if err != nil || !u.IsSIP() || !u.HasUser || !x.hostIsUs(set, u) {
		return "", ""
	}
	if n := globalNumber(u.User, p.AddPlus); n != "" {
		return "tel:" + n, ""
	}
	return "", "Request-URI at our address is not a global number"
}

// globalNumber returns v as "+" and digits (RFC 3966 §5.1.4), "" if it is no
// global number. Without "+" it is one only with exactly addPlus digits.
func globalNumber(v string, addPlus int) string {
	n := strings.Map(func(r rune) rune {
		if strings.ContainsRune("-.()", r) {
			return -1
		}
		return r
	}, v)
	digits := strings.TrimPrefix(n, "+")
	if digits == "" || len(digits) > 15 || strings.Trim(digits, "0123456789") != "" {
		return ""
	}
	if n != digits || addPlus != 0 && len(digits) == addPlus {
		return "+" + digits
	}
	return ""
}

// telToSIP turns tel:+15551234;x=y into sip:+15551234;x=y@host;user=phone
// (RFC 3261 §19.1.6) at the peer's host and port. Other URIs are kept.
func telToSIP(ruri, peer string) string {
	u, err := sip.ParseURI(ruri)
	if err != nil || u.Scheme != "tel" {
		return ""
	}
	p, err := sip.ParseURI(peer)
	if err != nil {
		return ""
	}
	host := p.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p.Port != 0 {
		host += ":" + itoa(p.Port)
	}
	return p.Scheme + ":" + u.Opaque + "@" + host + ";user=phone"
}

func itoa(n int) string { return strconv.Itoa(n) }
