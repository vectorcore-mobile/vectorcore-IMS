package pcscf

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/flood"
	"vectorcore-ims/internal/n5"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// What to do when a phone's Route list is wrong (TS 24.229 §5.2.6.3.3 2) and
// later clauses allow either).
const (
	routeReject  = "reject"
	routeReplace = "replace"
)

// Settings is what the P-CSCF needs to know. Every field is required.
type Settings struct {
	Addr           netip.AddrPort // our SIP address
	Host           string         // our name, used in Path
	VisitedNetwork string         // P-Visited-Network-ID
	IOI            string         // orig-ioi and term-ioi
	// One of the two: TS 24.229 §5.2.2.1 7) NOTE 15 allows both ways.
	ICSCFURI string           // looked up in DNS (RFC 3263)
	ICSCF    []netip.AddrPort // fixed, in order
	// Core lists the trusted servers. DNS answers outside it are not used.
	Core          []netip.Addr
	RouteMismatch string
	Timers        txn.Timers
	DNSTimeout    time.Duration
	// With Rx only.
	RxNoAnswer    string
	RxReleaseWait time.Duration
	// N5NoAnswer is continue or reject: a call when no PCF gives a decision.
	N5NoAnswer     string
	N5ReleaseWait  time.Duration
	N5Registration bool
	RelayNoAnswer  string // with rtpengine only
	// KeepUDP and KeepTCP are the keep-alive frequencies offered to phones
	// behind a NAT (RFC 6223 §4.4). Zero offers no frequency.
	KeepUDP, KeepTCP time.Duration
	// Transcode lists the codecs that may be added to offers.
	Transcode []string
	// RxRegistration watches the signalling path of every registration.
	RxRegistration bool
	// RxRestoration turns on PCRF-based P-CSCF restoration (TS 23.380 §5.5),
	// for phones on the access point name APN.
	RxRestoration bool
	APN           string
	Emergency     Emergency
	// SCSCFRestoration tells phones to register again when the S-CSCF is down.
	SCSCFRestoration SCSCFRestoration
	// Flood limits new requests per source; nil means no limit.
	Flood *flood.Config
	// SessionInterval is the longest session interval we ask for (RFC 4028
	// §8.1, TS 24.229 §5.2.7.2, §5.2.7.3); 0 asks for no session timer.
	SessionInterval time.Duration
}

// Validate reports every problem at once.
func (s Settings) Validate() error {
	var errs []error
	bad := func(cond bool, text string) {
		if cond {
			errs = append(errs, errors.New(text))
		}
	}
	bad(!s.Addr.IsValid() || s.Addr.Addr().IsUnspecified(), "sip.listen must be one address, not a wildcard: other servers send to it")
	bad(s.Host == "", "ims.host is required")
	bad(s.VisitedNetwork == "", "ims.visited_network is required")
	bad(s.IOI == "", "ims.ioi is required")
	// Written inside a quoted string (type1IOI), and the same value as the
	// S-CSCF's, which sends it bare as a type 2 IOI.
	bad(s.IOI != "" && !sip.IsToken(s.IOI), "ims.ioi must be a token, such as a domain name")
	bad((len(s.ICSCF) == 0) == (s.ICSCFURI == ""), "set either ims.icscf_uri or ims.icscf")
	if s.ICSCFURI != "" {
		u, err := sip.ParseURI(s.ICSCFURI)
		bad(err != nil || u.Scheme != "sip" || u.Host == "", "ims.icscf_uri must be a sip: URI")
	}
	bad(len(s.Core) == 0, "ims.core needs at least one address")
	bad(s.DNSTimeout <= 0, "ims.dns_timeout must be positive")
	bad(s.RouteMismatch != routeReject && s.RouteMismatch != routeReplace, "ims.route_mismatch must be reject or replace")
	// RFC 4028 §4 — whole seconds (delta-seconds), at least 90.
	bad(s.SessionInterval != 0 && (s.SessionInterval < sip.MinSessionExpires*time.Second || s.SessionInterval%time.Second != 0),
		"session_timer.interval must be whole seconds, at least 90s")
	r := s.SCSCFRestoration
	bad(r.Enabled && (r.Wait <= 0 || r.Wait >= 64*s.Timers.T1), "ims.scscf_timeout must be positive and less than 64 times transactions.t1")
	bad(r.Enabled && r.Reason == "", "ims.scscf_restoration_reason must not be empty")
	errs = append(errs, s.Emergency.Validate())
	// resolve() only sends to listed core servers, and requests from an E-CSCF
	// must be trusted too. With emergency off no E-CSCF is used, so the list
	// is not checked (Emergency.Validate skips it too).
	for _, v := range s.Emergency.ECSCF {
		if !s.Emergency.Enabled {
			break
		}
		if u, err := sip.ParseURI(v); err == nil {
			if a, err := netip.ParseAddr(u.Host); err == nil && !slices.Contains(s.Core, a) {
				bad(true, "emergency.ecscf: "+u.Host+" must also be in ims.core")
			}
		}
	}
	return errors.Join(errs...)
}

// PCSCF is the home-network P-CSCF. It implements proxy.Router
// and filters messages before the transaction layer.
//
// Not here yet: rtpengine.
//
// Emergency requests: emergency.go (TS 24.229 §5.2.10).
type PCSCF struct {
	// Discarded counts requests from phones that are not registered.
	Discarded atomic.Uint64
	// Flooded counts new requests dropped from banned sources; FloodBans the bans.
	Flooded, FloodBans atomic.Uint64

	cur   atomic.Pointer[live] // replaced whole by Apply
	dns   resolve.DNS
	log   *slog.Logger
	store *store
	key   []byte // for Path tokens
	layer *txn.Layer
	proxy txn.Core
	wire  txn.Sender
	rx    *rx.Client        // nil: no Rx
	n5    *n5.Client        // nil: no N5
	relay *rtpengine.Client // nil: media does not use rtpengine
	sec   *ipsec            // nil: no IPsec
}

// New creates a PCSCF.
func New(set Settings, dns resolve.DNS, log *slog.Logger) (*PCSCF, error) {
	if err := set.Validate(); err != nil {
		return nil, err
	}
	p := &PCSCF{dns: dns, log: log, store: newStore(log), key: make([]byte, 32)}
	_, _ = rand.Read(p.key)
	return p, p.Apply(set)
}

// live is the settings in use and what is made from them.
type live struct {
	set   Settings
	core  map[netip.Addr]bool
	flood *flood.Limiter // nil when off
}

func (p *PCSCF) cfg() *Settings { return &p.cur.Load().set }

// Apply puts new settings in use, for messages that arrive from now on;
// registrations and calls keep what they were set up with. The flood bans
// stay while the flood limits do not change; new limits start with none.
func (p *PCSCF) Apply(set Settings) error {
	if err := set.Validate(); err != nil {
		return err
	}
	l := &live{set: set, core: map[netip.Addr]bool{}}
	old := p.cur.Load()
	switch {
	case set.Flood == nil:
	case old != nil && old.flood != nil && old.set.Flood != nil && *old.set.Flood == *set.Flood:
		l.flood = old.flood
	default:
		f, err := flood.New(*set.Flood)
		if err != nil {
			return err
		}
		l.flood = f
	}
	for _, a := range set.Core {
		l.core[a.Unmap()] = true
	}
	for _, a := range set.ICSCF {
		l.core[a.Addr().Unmap()] = true
	}
	p.cur.Store(l)
	return nil
}

// Counts returns how many registrations and dialogs exist.
func (p *PCSCF) Counts() (registrations, dialogs int) { return p.store.counts() }

// Attach sets the layer that gets accepted messages, the proxy that gets the
// requests not meant for the P-CSCF itself, and the way out.
func (p *PCSCF) Attach(l *txn.Layer, px txn.Core, w txn.Sender) { p.layer, p.proxy, p.wire = l, px, w }

// UseRx turns Rx on. It must be called before the first message.
func (p *PCSCF) UseRx(c *rx.Client) error {
	if p.cfg().RxNoAnswer != rxContinue && p.cfg().RxNoAnswer != rxReject || p.cfg().RxReleaseWait < 0 {
		return errors.New("rx.no_answer must be continue or reject, rx.release_wait must not be negative")
	}
	p.rx = c
	return nil
}

func (p *PCSCF) fromCore(src transport.Source) bool {
	return p.cur.Load().core[src.Remote.Addr().Unmap()]
}

// flooded counts a new request (no To tag) from a source outside the core and
// reports whether it must be dropped. No spec sets flood limits: local policy,
// operator decision 2026-12-05 — the limits of our Kamailio's pike settings,
// drop without an answer, and emergency requests are treated like any other.
// ref: lab Kamailio pcscf.cfg WITH_ANTIFLOOD (pike, ipban htable; informational)
func (p *PCSCF) flooded(src transport.Source, m *sip.Message) bool {
	l := p.cur.Load()
	if l.flood == nil || !m.IsRequest() || tagOf(m, "To") != "" || p.fromCore(src) {
		return false
	}
	switch l.flood.Count(src.Remote.Addr()) {
	case flood.NewBan:
		p.FloodBans.Add(1)
		p.Flooded.Add(1)
		p.log.Warn("too many requests: source banned; its new requests, emergency included, are dropped",
			"remote", src.Remote.Addr(), "for", l.set.Flood.Ban.String(), "method", m.Method)
		return true
	case flood.StillBanned:
		p.Flooded.Add(1)
		return true
	}
	return false
}

// Banned lists the sources banned for flooding, with the end of each ban.
func (p *PCSCF) Banned() map[netip.Addr]time.Time {
	l := p.cur.Load()
	if l.flood == nil {
		return nil
	}
	return l.flood.Banned()
}

// HandleSIP implements transport.Handler.
// TS 24.229 §5.2.6.3.2A — other requests from a phone that is not registered
// are thrown away: no answer, not even 100 Trying.
func (p *PCSCF) HandleSIP(src transport.Source, m *sip.Message) {
	if p.flooded(src, m) {
		return
	}
	if !p.admit(src, m) {
		p.Discarded.Add(1)
		p.log.Info("message not allowed on this port discarded", "method", m.Method, "status", m.StatusCode, "remote", src.Remote, "local_port", src.Local.Port())
		return
	}
	if m.IsRequest() && !p.fromCore(src) {
		w := placeOf(src.Remote, m)
		if m.Method == "REGISTER" && p.dropBehindNAT(src, w, m) {
			p.Discarded.Add(1)
			p.log.Warn("REGISTER with IPsec from behind a NAT dropped", "remote", src.Remote, "phone", w.own)
			return
		}
		if m.Method != "REGISTER" && p.store.source(w) == nil && !p.mayBeGuest(w, m) {
			p.Discarded.Add(1)
			p.log.Info("request from an unregistered source discarded", "method", m.Method, "remote", src.Remote)
			return
		}
		if w.behindNAT() && src.Conn != nil && createsDialog(m.Method) {
			// TS 24.229 F.4.3.2 c) — a connection a phone behind a NAT opened
			// for a dialog stays up: we cannot open one to it.
			src.Conn.KeepOpen()
		}
	}
	p.layer.HandleSIP(src, m)
}

// HandleTruncated implements transport.Handler.
func (p *PCSCF) HandleTruncated(src transport.Source, m *sip.Message) {
	if p.flooded(src, m) || !p.admit(src, m) {
		return
	}
	known := p.store.anyAt(src.Remote.Addr())
	if m.IsRequest() {
		w := placeOf(src.Remote, m)
		known = p.store.source(w) != nil || p.mayBeGuest(w, m)
	}
	if m.Method == "REGISTER" || p.fromCore(src) || known {
		p.layer.HandleTruncated(src, m)
	}
}

// Local implements proxy.Router.
func (p *PCSCF) Local(u sip.URI) bool {
	if u.Port != 0 && u.Port != int(p.cfg().Addr.Port()) && (p.sec == nil || u.Port != int(p.sec.set.ServerPort)) {
		return false
	}
	if a, err := netip.ParseAddr(u.Host); err == nil {
		return a == p.cfg().Addr.Addr()
	}
	return strings.EqualFold(u.Host, p.cfg().Host)
}

// Route implements proxy.Router.
func (p *PCSCF) Route(req *proxy.Request) proxy.Decision {
	d := p.route(req)
	if d.Reject != 0 {
		p.log.Warn("request rejected", "code", d.Reject, "why", d.Why, "method", req.Msg.Method, "remote", req.Src.Remote, "call_id", req.Msg.Get("Call-ID"))
	}
	return d
}

func (p *PCSCF) route(req *proxy.Request) proxy.Decision {
	m := req.Msg
	core := p.fromCore(req.Src)
	if !core {
		fromUE(m)
	} else {
		m.Del("P-Media-Authorization")
	}
	if m.Method == "REGISTER" {
		if core {
			return proxy.Decision{Reject: 403, Why: "REGISTER from a core server"}
		}
		return p.register(req)
	}
	token := ""
	if u, err := sip.ParseURI(req.OwnRoute); err == nil {
		token = u.User
	}
	var reg *registration
	if !core {
		w := placeOf(req.Src.Remote, req.Msg)
		if reg = p.store.source(w); reg == nil {
			if reg = p.guestOf(req, w); reg == nil {
				return proxy.Decision{Reject: 403, Why: "phone is not registered any more"} // ended while the request was on its way
			}
		} else if d := p.checkVerify(req); d != nil {
			return *d
		}
	}
	to, err := sip.ParseNameAddr(m.Get("To"))
	if err != nil {
		return proxy.Decision{Reject: 400, Why: "To is not readable"}
	}
	switch {
	case to.Tag() != "" && core:
		return p.subsequentToUE(m, token)
	case to.Tag() != "":
		return p.subsequentFromUE(m, token, reg)
	case core:
		return p.initialToUE(m, token)
	case m.Method == "ACK" || m.Method == "CANCEL":
		// Nothing matched it, so it belongs to no request of this phone.
		return proxy.Decision{Reject: 481, Why: "ACK or CANCEL belongs to nothing"}
	}
	return p.initialFromUE(m, reg)
}

func createsDialog(method string) bool {
	// RFC 3261 §12, RFC 6665 §4.1, RFC 3515 §2.4.
	return method == "INVITE" || method == "SUBSCRIBE" || method == "REFER"
}

// newICID returns a charging ID. TS 32.260 §5.1.2.2 — unique across networks
// for a month; how is left to us. 128 random bits.
func newICID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// charge adds P-Charging-Vector to a request (TS 24.229 §5.2.6.3) with a
// type 1 "orig-ioi".
func (p *PCSCF) charge(m *sip.Message, icid string) {
	m.Set("P-Charging-Vector", "icid-value="+icid+";orig-ioi="+type1IOI(p.cfg().IOI))
}

// type1IOI writes a type 1 IOI (TS 24.229 §7.2A.5.2.1): a quoted string, the
// "Type 1" prefix (table 7.2A.5A) followed by the value. The P-CSCF's IOIs are
// all type 1 (§4.5.4 a): between the P-CSCF and the S-CSCF).
//
// OPEN: §7.2A.5.2.1 shows no separator between the prefix and the value, so
// none is written. Not yet checked against another network's messages.
func type1IOI(v string) string { return `"Type 1` + v + `"` }

// chargeResponse adds P-Charging-Vector to a phone's response
// (TS 24.229 §5.2.6.4.4 6)).
func (p *PCSCF) chargeResponse(m *sip.Message, icid, origIOI string) {
	v := ""
	if icid != "" {
		v = "icid-value=" + icid + ";"
	}
	if origIOI != "" {
		v += "orig-ioi=" + origIOI + ";"
	}
	if icid == "" {
		return // RFC 7315 §5.6: icid-value is mandatory, and we were given none
	}
	m.Set("P-Charging-Vector", v+"term-ioi="+type1IOI(p.cfg().IOI))
}

// pathToken names one registration in our Path URI.
//
// OPEN: TS 24.229 §5.2.2.1 1) asks for a different token for each registration.
// This one differs between phones and stays the same for refreshes, but a phone
// that signs off and on again from the same address gets the same one. Is that
// allowed? The clause does not say what counts as a new registration.
func (p *PCSCF) pathToken(privateID string, src netip.AddrPort) string {
	h := hmac.New(sha256.New, p.key)
	h.Write([]byte(privateID + "|" + src.Addr().Unmap().String()))
	return "r" + hex.EncodeToString(h.Sum(nil)[:16])
}

func (p *PCSCF) register(req *proxy.Request) proxy.Decision {
	m := req.Msg
	contacts, err := m.List("Contact")
	// OPEN: TS 24.229 §5.1.1.1 NOTE 1 (and §5.4.1.2.3 NOTE 1 for the S-CSCF) — a
	// phone may register several Contact values with the same IP address and
	// port. §5.2.2 gives the P-CSCF no rule for them. One contact is kept per
	// registration here, so more are refused (400) for now.
	to, terr := sip.ParseNameAddr(m.Get("To"))
	if err != nil || terr != nil || len(contacts) > 1 {
		return proxy.Decision{Reject: 400, Why: "To or Contact is not usable"}
	}
	var contact sip.URI
	all := len(contacts) == 1 && contacts[0] == "*" // RFC 3261 §10.2.2
	if len(contacts) == 1 && !all {
		n, err := sip.ParseNameAddr(contacts[0])
		if err != nil {
			return proxy.Decision{Reject: 400, Why: "Contact is not readable"}
		}
		if contact, err = sip.ParseURI(n.URI); err != nil || !contact.IsSIP() {
			return proxy.Decision{Reject: 400, Why: "Contact is not a SIP URI"}
		}
	}
	auth := m.Get("Authorization")
	privateID := digestGet(auth, "username")
	if privateID == "" {
		// TS 24.229 §5.2.10.1 NOTE 4 — derived from the public identity.
		u, err := sip.ParseURI(to.URI)
		if err != nil || !u.IsSIP() {
			return proxy.Decision{Reject: 400, Why: "no private identity"}
		}
		privateID = u.User + "@" + u.Host
	}
	sr, refused := p.secRegister(req, privateID)
	if refused != nil {
		return *refused
	}
	w := placeOf(req.Src.Remote, m)
	existing := p.store.source(w)
	if existing != nil && p.secured(existing) && (sr == nil || sr.set == nil) {
		existing = nil // without protection it proves nothing
	}
	if existing != nil && existing.privateID != privateID {
		existing = nil
	}
	if auth != "" {
		// TS 24.229 §5.2.2.1 4B), §5.2.2.3 1)
		v := digestWithout(auth, "integrity-protected")
		if v == "" {
			return proxy.Decision{Reject: 400, Why: "Authorization is not readable"}
		}
		switch {
		case sr != nil:
			v += `, integrity-protected="` + p.integrity(sr, digestGet(auth, "response") != "") + `"`
		case existing != nil:
			v += `, integrity-protected="ip-assoc-yes"`
		case digestGet(auth, "response") != "":
			v += `, integrity-protected="ip-assoc-pending"`
		}
		m.Set("Authorization", v)
	}
	token := p.pathToken(privateID, req.Src.Remote)
	m.Prepend("Path", "<"+p.pathURI(token)+">")           // 1)
	m.Add("Require", "path")                              // 2)
	p.charge(m, newICID())                                // 3)
	m.Set("P-Visited-Network-ID", p.cfg().VisitedNetwork) // 4)
	if _, sos := contact.Params.Get("sos"); sos {
		p.priority(m) // §5.2.10.1 — an emergency registration
	}

	reg := &registration{token: token, addr: req.Src.Remote.Addr().Unmap(), place: w, source: req.Src.Remote, privateID: privateID, contact: contact,
		network: req.Src.Network, conn: req.Src.Conn, agent: m.Get("User-Agent"), nr: onNR(m)}
	if v, err := m.TopVia(); err == nil {
		reg.sentBy = v.SentBy()
	}
	hops := p.icscfHops()
	reject := 0
	if len(hops) == 0 {
		reject = 504 // §5.2.2.1 7) — no I-CSCF could be reached
	}
	return proxy.Decision{
		Reject:   reject,
		Why:      "no I-CSCF found",
		Hops:     hops,
		NoAnswer: 504, // TS 24.229 §5.2.2.1 7)
		TryNext:  func(code int) bool { return code >= 300 && code < 400 || code == 480 },
		OnResponse: func(r *sip.Message, local bool) {
			toUE(r)
			// TS 24.229 §5.2.2.2 2), TS 33.203 §6.1 — keys never reach the phone.
			ck, ik := digestGet(r.Get("WWW-Authenticate"), "ck"), digestGet(r.Get("WWW-Authenticate"), "ik")
			mapHeader(r, "WWW-Authenticate", func(v string) string { return digestWithout(v, "ck", "ik") })
			if sr != nil && r.StatusCode == 401 && !local {
				if err := p.challenged(sr, reg.addr, privateID, ck, ik, r); err != nil {
					p.log.Error("ipsec not set up", "remote", req.Src.Remote, "err", err)
					// Without associations the 401 is of no use to the phone.
					r.StatusCode, r.Reason = 500, "Server Internal Error"
					r.Del("WWW-Authenticate")
				}
			}
			if r.StatusCode >= 300 && r.StatusCode != 401 {
				p.secFailed(sr)
			}
			p.keepAlive(r, w, req.Src.Network)
			p.log.Info("register answered", "status", r.StatusCode, "by_us", local, "remote", req.Src.Remote)
			switch {
			case r.StatusCode == 200 && !local:
				p.registered(reg, r, all, sr)
			case (r.StatusCode == 500 || r.StatusCode == 504) && existing != nil:
				p.store.end(existing, "500 or 504 to REGISTER") // §5.2.2.3
			}
		},
	}
}

// registered handles a 200 to REGISTER (TS 24.229 §5.2.2.1, §5.2.2.3, §5.2.5.1).
func (p *PCSCF) registered(reg *registration, r *sip.Message, all bool, sr *secReg) {
	if reg.contact.Host == "" && !all {
		return // the phone only asked what is registered
	}
	life, found := time.Duration(0), false
	contacts, err := r.List("Contact")
	for _, c := range contacts {
		n, perr := sip.ParseNameAddr(c)
		if perr != nil || !sip.EqualURIs(n.URI, reg.contact.String()) {
			continue
		}
		v, ok := n.Params.Get("expires")
		if !ok {
			v = r.Get("Expires")
		}
		if secs, perr := strconv.ParseUint(v, 10, 32); perr == nil {
			life, found = time.Duration(secs)*time.Second, true
		}
	}
	if err != nil || !found || life == 0 {
		if cur := p.store.source(reg.place); cur != nil && cur.token == reg.token {
			wait := 64 * p.cfg().Timers.T1 // timer J, RFC 3261 §17.2.2
			if sr != nil && sr.set != nil && sr.set.radio {
				wait = 64 * p.sec.set.Timers.T1
			}
			p.store.signOff(cur, wait)
		}
		return
	}
	serviceRoute, err1 := uris(r, "Service-Route")
	list, err2 := r.List("P-Associated-URI")
	var ids []sip.NameAddr
	for _, v := range list {
		if n, err := sip.ParseNameAddr(v); err == nil {
			ids = append(ids, n)
		}
	}
	if err1 != nil || err2 != nil || len(serviceRoute) == 0 || len(ids) == 0 {
		p.log.Warn("200 to REGISTER without a usable Service-Route or P-Associated-URI")
		return
	}
	// §5.2.3 — once, after the first 200. Not for emergency registrations.
	added := p.store.save(reg, serviceRoute, ids, life)
	if reg.place.behindNAT() && reg.conn != nil {
		// TS 24.229 F.4.3.3 — requests to the phone use the connection it
		// registered over; we cannot open one to it.
		reg.conn.KeepOpen()
	}
	p.adopt(sr, reg.addr, life)
	if _, sos := reg.contact.Params.Get("sos"); !sos { // TS 29.214 A.4 NOTE 2
		p.watchSignalling(reg)
	}
	if added != nil {
		if _, sos := reg.contact.Params.Get("sos"); !sos {
			go p.subscribe(added)
		}
	}
}

// initialFromUE is TS 24.229 §5.2.6.3.3 and §5.2.6.3.7.
func (p *PCSCF) initialFromUE(m *sip.Message, reg *registration) proxy.Decision {
	p.store.mu.Lock()
	serviceRoute, ids, off := reg.serviceRoute, reg.identities, reg.signedOff
	p.store.mu.Unlock()
	if !reg.guest && (off || len(ids) == 0) {
		return proxy.Decision{Reject: 403, Why: "phone is signed off"} // signed off
	}
	// TS 24.229 §5.2.10.2, §5.2.10.3, §5.2.10.4 — the Request-URI is looked at
	// first, whatever the Route list says.
	_, sosReg := reg.contact.Params.Get("sos")
	urn, sos := p.cfg().Emergency.match(m.RequestURI, sosReg || reg.guest)
	phoneSentURN := strings.HasPrefix(strings.ToLower(m.RequestURI), "urn:")
	switch {
	case !sos && reg.guest:
		return proxy.Decision{Reject: 403, Why: "not registered"} // HandleSIP lets only emergency requests through
	case !sos && sosReg:
		return proxy.Decision{Reject: 403, Why: "only emergency requests on an emergency registration"} // §5.2.10.3
	case sos && !p.cfg().Emergency.Enabled:
		// §5.2.10.5 — this network does not handle emergency requests.
		return proxy.Decision{Reject: 380, Why: "emergency requests are not handled here",
			OnResponse: func(r *sip.Message, _ bool) { p.alternative(r, reg, urn) }}
	case sos:
		m.RequestURI = urn // 1)
		p.log.Info("emergency request", "method", m.Method, "urn", urn, "reg", short(reg.token), "call_id", m.Get("Call-ID"))
	case !p.checkRoute(m, serviceRoute):
		return proxy.Decision{Reject: 400, Why: "Route does not match Service-Route"}
	}
	icid := newICID()
	if reg.guest {
		// §5.2.10.2 3) — P-Preferred-Identity stays and no P-Asserted-Identity is
		// added; one from the phone is not trusted (RFC 3325 §5).
		m.Del("P-Asserted-Identity")
	} else {
		p.assert(m, ids)
	}
	p.charge(m, icid)
	if sos {
		// §5.2.10.2 3), §5.2.10.4 1B) a) — no type 1 orig-ioi; 1C) the other
		// kind of identity; 3B), 3) Resource-Priority.
		m.Set("P-Charging-Vector", "icid-value="+icid)
		if !reg.guest {
			secondIdentity(m, ids)
		}
		p.priority(m)
	}
	m.Set("P-Visited-Network-ID", p.cfg().VisitedNetwork) // §5.2.1 6)
	if p.noPCRF(m, reg, sos) {
		return proxy.Decision{Reject: 500, Why: "no PCRF connected"}
	}
	dec := proxy.Decision{OnResponse: func(r *sip.Message, _ bool) { toUE(r) }}
	if createsDialog(m.Method) {
		from, err := sip.ParseNameAddr(m.Get("From"))
		if err != nil {
			return proxy.Decision{Reject: 400, Why: "From is not readable"}
		}
		d := &dialog{token: "d" + sip.NewTag(), reg: reg, callID: m.Get("Call-ID"), localTag: from.Tag(), originated: true,
			icid: icid, legs: map[string]*leg{}, emergency: urn}
		p.store.sentCSeq(d, m)
		if m.Method == "INVITE" {
			d.call = called(m)
			p.startMedia(d)
			if reg.guest {
				p.limitGuest(d)
			}
		}
		p.startDialog(d, &dec, func(r *sip.Message) []string {
			// The phone builds its Route list from the reversed Record-Route
			// list (RFC 3261 §12.1.2); we are removed from it.
			list, _ := uris(r, "Record-Route")
			return p.reversed(list, d.token)
		}, func(r *sip.Message) string { return tagOf(r, "To") })
		if m.Method == "INVITE" && dec.Reject == 0 && d.media != nil {
			offer, err := p.relayed(d, m, false, true, d.localTag, "")
			if err != nil {
				relayFailed(&dec, err)
			}
			dec.Hold = p.holdInitial(d, offer, func(r *sip.Message) string { return tagOf(r, "To") })
			dec.Abandoned = p.abandoned(func(r *sip.Message) []string {
				list, _ := uris(r, "Record-Route")
				return p.reversed(list, d.token)
			}, func(m *sip.Message) []proxy.Hop { return p.toCore(m, proxy.Decision{}).Hops })
		}
		inner := dec.OnResponse
		ask := p.askRefresh(m)
		dec.OnResponse = func(r *sip.Message, local bool) {
			inner(r, local)
			toUE(r)
			p.refreshAnswered(d, tagOf(r, "To"), ask, r, local)
		}
	}
	if sos && reg.guest {
		// The guest goes when the request is over, unless a dialog holds it.
		done := dec.OnDone
		dec.OnDone = func() {
			if done != nil {
				done()
			}
			p.store.endGuest(reg)
		}
		// §5.2.10.2 2) — the E-CSCF goes on top of the Route list. §5.2.10.2 has
		// no 380 for failures: the answer is passed on.
		return p.emergencyRoute(m, dec, true)
	}
	if sos {
		inner := dec.OnResponse
		answers := p.emergencyAnswers(reg, urn, phoneSentURN)
		dec.OnResponse = func(r *sip.Message, local bool) { inner(r, local); answers(r, local) }
		return p.emergencyRoute(m, dec, false)
	}
	return p.scscfSilent(m, reg, true, p.toCore(m, dec))
}

// assert is TS 24.229 §5.2.6.3.1 and §5.2.6.3.3 6).
func (p *PCSCF) assert(m *sip.Message, ids []sip.NameAddr) {
	chosen := []sip.NameAddr{}
	preferred, _ := m.List("P-Preferred-Identity")
	for _, v := range preferred {
		// RFC 3325 §9.2 — at most one sip and one tel value.
		if id, ok := phoneIdentity(ids, v); ok && len(chosen) < 2 {
			chosen = append(chosen, id)
		}
	}
	if len(chosen) == 0 {
		chosen = append(chosen, ids[0]) // the default identity
	}
	m.Del("P-Preferred-Identity")
	m.Del("P-Asserted-Identity")
	for _, id := range chosen {
		id.Params = nil
		m.Add("P-Asserted-Identity", id.String())
	}
}

// checkRoute compares the Route list, ours already removed, with want.
func (p *PCSCF) checkRoute(m *sip.Message, want []string) bool {
	got, err := uris(m, "Route")
	if err == nil && sameURIs(got, want) {
		return true
	}
	if p.cfg().RouteMismatch == routeReject {
		return false
	}
	m.SetList("Route", bracket(want))
	return true
}

// startDialog adds Record-Route and follows the dialog until it fails or ends.
func (p *PCSCF) startDialog(d *dialog, dec *proxy.Decision, routes func(*sip.Message) []string, farTag func(*sip.Message) string) {
	if !p.store.addDialog(d) {
		dec.Reject = 403
		dec.Why = "registration ended"
		return
	}
	// TS 24.229 §5.2.6.3.3 5), §5.2.6.4.3 4) and 5) — our address with its port.
	dec.RecordRoute = p.recordRoute(d, !d.originated)
	if d.media != nil {
		dec.Started = func(abort func(int, string)) {
			p.store.mu.Lock()
			d.abort = abort
			p.store.mu.Unlock()
		}
	}
	before := dec.OnResponse
	dec.OnResponse = func(r *sip.Message, local bool) {
		switch {
		case r.StatusCode > 100 && r.StatusCode < 300 && !local:
			if tag := farTag(r); tag != "" {
				p.store.setLeg(d, tag, routes(r), r.StatusCode >= 200)
				if d.originated {
					p.store.names(d, tag, r.Get("From"), r.Get("To"), r.Get("Contact"))
				} else {
					p.store.names(d, tag, r.Get("To"), r.Get("From"), "")
				}
				p.subscribed(d, r)
			}
		case r.StatusCode >= 300:
			p.store.endDialog(d, endReason(r.StatusCode))
		}
		before(r, local)
		if !local {
			p.swapRecordRoute(r, d, d.originated)
		}
	}
	// The request can also end with no response at all.
	dec.OnDone = func() {
		p.store.mu.Lock()
		answered := d.answers
		p.store.mu.Unlock()
		if !answered {
			p.store.endDialog(d, "not answered")
		}
	}
}

// subscribed keeps a subscription as long as the 2xx to SUBSCRIBE says.
// RFC 6665 §4.1.2.4 — the last NOTIFY may come up to 64*T1 later (timer N).
// §4.5.2 — a subscription inside a call expires on its own, without the call.
func (p *PCSCF) subscribed(d *dialog, r *sip.Message) {
	if d.call != nil {
		return
	}
	_, method, err := r.CSeq()
	if err != nil || method != "SUBSCRIBE" || r.StatusCode < 200 || r.StatusCode >= 300 {
		return
	}
	if secs, err := strconv.ParseUint(r.Get("Expires"), 10, 32); err == nil {
		p.store.expireDialog(d, time.Duration(secs)*time.Second+64*p.cfg().Timers.T1)
	}
}

func tagOf(m *sip.Message, name string) string {
	n, err := sip.ParseNameAddr(m.Get(name))
	if err != nil {
		return ""
	}
	return n.Tag()
}

func (p *PCSCF) ours(uri, token string) bool {
	u, err := sip.ParseURI(uri)
	return err == nil && u.User == token && p.Local(u)
}

func (p *PCSCF) reversed(list []string, token string) []string {
	var out []string
	for i := len(list) - 1; i >= 0; i-- {
		if !p.ours(list[i], token) {
			out = append(out, list[i])
		}
	}
	return out
}

// subsequentFromUE is TS 24.229 §5.2.6.3.5 and §5.2.6.3.9.
func (p *PCSCF) subsequentFromUE(m *sip.Message, token string, reg *registration) proxy.Decision {
	d := p.store.dialog(token)
	far := tagOf(m, "To")
	if d == nil || d.reg != reg || d.callID != m.Get("Call-ID") || d.localTag != tagOf(m, "From") {
		return proxy.Decision{Reject: 403, Why: "not in a dialog of this phone"}
	}
	if p.store.isReleasing(d) {
		return proxy.Decision{Reject: 481, Why: "call released by us"} // TS 24.229 §5.2.8.1.3
	}
	p.store.sentCSeq(d, m)
	routes, ok := p.store.routes(d, far)
	if !ok {
		return proxy.Decision{Reject: 403, Why: "unknown far side"}
	}
	if !p.checkRoute(m, routes) {
		return proxy.Decision{Reject: 400, Why: "Route does not match the dialog"}
	}
	m.Del("P-Preferred-Identity")
	m.Del("P-Asserted-Identity") // not a trusted sender (RFC 3325 §5)
	if !d.originated {
		noEarlyMedia(m)
	}
	p.charge(m, d.icid)
	if d.emergency != "" {
		// TS 24.229 §5.2.10.4 1B) c) — no type 1 orig-ioi; Resource-Priority.
		m.Set("P-Charging-Vector", "icid-value="+d.icid)
		p.priority(m)
	}
	refresh := m.Method == "INVITE" || m.Method == "UPDATE" // RFC 3261 §12.2, RFC 3311 §5.1
	ask := p.subsequentRefresh(m, d, far)
	dec := proxy.Decision{OnDone: p.after(m, d, far), OnResponse: func(r *sip.Message, local bool) {
		if refresh && r.StatusCode >= 200 && r.StatusCode < 300 {
			p.store.names(d, far, "", "", r.Get("Contact"))
		}
		toUE(r)
		p.swapRecordRoute(r, d, true)
		p.subscribed(d, r)
		p.refreshAnswered(d, far, ask, r, local)
	}}
	if m.Method == "INVITE" {
		dec.RecordRoute = p.recordRoute(d, false)
	}
	p.subsequentMedia(m, d, far, true, &dec)
	if d.emergency != "" {
		return p.toCore(m, dec)
	}
	return p.scscfSilent(m, reg, false, p.toCore(m, dec))
}

// after returns what to do when an in-dialog request has finished.
func (p *PCSCF) after(m *sip.Message, d *dialog, far string) func() {
	over := m.Method == "BYE" ||
		// RFC 6665 §4.4.1 — the last NOTIFY of a subscription ends its dialog,
		// except when the dialog is shared (§4.5.2). A REFER in a call makes
		// such a subscription (RFC 3515 §2.4.6, §2.4.7): the call goes on.
		// OPEN: RFC 6665 §4.5.2 — a dialog lasts until every usage in it is
		// over. Usages are not counted: a BYE ends a call's dialog although a
		// subscription in it may still be open (its last NOTIFY then gets 481),
		// and in a dialog made by SUBSCRIBE or REFER the first subscription to
		// end ends it. Does any phone need more?
		d.call == nil && m.Method == "NOTIFY" && strings.HasPrefix(strings.ToLower(m.Get("Subscription-State")), "terminated")
	if !over {
		return nil
	}
	return func() { p.store.endLeg(d, far) }
}

// initialToUE is TS 24.229 §5.2.6.4.3 and §5.2.6.4.7.
func (p *PCSCF) initialToUE(m *sip.Message, token string) proxy.Decision {
	reg := p.store.token(token)
	if reg == nil {
		// TS 24.229 §4.14.2, §5.2.6.4.1 — no binding for the phone (we may have
		// restarted, or the S-CSCF chose us in place of a P-CSCF that failed):
		// 404, which lets the S-CSCF start P-CSCF restoration. With PCRF-based
		// restoration and an IMSI from the S-CSCF, the PCRF is asked first to
		// make the phone connect again.
		p.restore(m)
		return proxy.Decision{Reject: 404, Why: "no phone for this Path"}
	}
	p.store.mu.Lock()
	lost := reg.lost
	p.store.mu.Unlock()
	if lost {
		return proxy.Decision{Reject: 500, Why: "signalling bearer is lost"} // §5.2.6.4.3 1), §5.2.6.4.7 1)
	}
	icid, ioi := chargingParam(m, "icid-value"), chargingParam(m, "orig-ioi")
	called, service, contact := m.Get("P-Called-Party-ID"), m.Get("P-Asserted-Service"), m.Get("Contact")
	vias, err := m.List("Via")
	if err != nil {
		return proxy.Decision{Reject: 400, Why: "Via is not readable"}
	}
	if p.noPCRF(m, reg, false) {
		return proxy.Decision{Reject: 500, Why: "no PCRF connected"}
	}
	info := caller(m) // before toUE takes headers away
	toUE(m)
	newDialog := createsDialog(m.Method)
	answer := func(r *sip.Message, local bool) {
		if local {
			return
		}
		fromUE(r)
		noEarlyMedia(r)
		r.SetList("Via", vias) // 2) b)
		if !newDialog || r.StatusCode < 300 {
			r.Del("P-Preferred-Identity")
			r.Del("P-Asserted-Identity")
			if id := p.calledIdentity(reg, called); id != "" {
				r.Add("P-Asserted-Identity", id)
			}
		}
		p.chargeResponse(r, icid, ioi)
	}
	dec := proxy.Decision{OnResponse: answer}
	if newDialog {
		// No one answers for a phone: its side is not known until it responds.
		sent, err := uris(m, "Record-Route")
		from := tagOf(m, "From")
		if err != nil || from == "" {
			return proxy.Decision{Reject: 400, Why: "Record-Route or From is not usable"}
		}
		d := &dialog{token: "d" + sip.NewTag(), reg: reg, callID: m.Get("Call-ID"), icid: icid, legs: map[string]*leg{}}
		if m.Method == "INVITE" {
			d.call = info
			p.startMedia(d)
		}
		dec.OnResponse = func(r *sip.Message, local bool) {
			if !local && r.StatusCode > 100 && r.StatusCode < 300 {
				p.checkRecordRoute(r, d, sent) // 3)
				p.store.mu.Lock()
				d.localTag = tagOf(r, "To")
				p.store.mu.Unlock()
			}
			answer(r, local)
		}
		p.startDialog(d, &dec, func(*sip.Message) []string { return sent }, func(*sip.Message) string { return from })
		inner := dec.OnResponse
		ask := p.askRefresh(m)
		dec.OnResponse = func(r *sip.Message, local bool) {
			inner(r, local)
			p.store.names(d, from, "", "", contact)
			p.refreshAnswered(d, from, ask, r, local)
		}
		if d.media != nil && dec.Reject == 0 {
			d.media.appID = service // TS 29.214 A.1 NOTE 3
			offer, err := p.relayed(d, m, false, false, from, "")
			if err != nil {
				relayFailed(&dec, err)
			}
			dec.Hold = p.holdInitial(d, offer, func(*sip.Message) string { return from })
			dec.Abandoned = p.abandoned(func(*sip.Message) []string { return nil },
				func(*sip.Message) []proxy.Hop { return []proxy.Hop{p.ueHop(reg)} })
		}
	}
	dec.Hops = []proxy.Hop{p.ueHop(reg)}
	return dec
}

// checkRecordRoute is TS 24.229 §5.2.6.4.4 3).
func (p *PCSCF) checkRecordRoute(r *sip.Message, d *dialog, sent []string) {
	want := append([]string{strings.Trim(p.recordRoute(d, true), "<>")}, sent...)
	got, err := uris(r, "Record-Route")
	if err == nil && len(got) >= len(want) && contains(got, want) {
		return
	}
	r.SetList("Record-Route", bracket(want))
}

// contains reports whether want is in got in the same order.
func contains(got, want []string) bool {
	i := 0
	for _, g := range got {
		if i < len(want) && sip.EqualURIs(g, want[i]) {
			i++
		}
	}
	return i == len(want)
}

// calledIdentity is the identity that was called, with its saved display name.
func (p *PCSCF) calledIdentity(reg *registration, called string) string {
	n, err := sip.ParseNameAddr(called)
	if err != nil {
		// OPEN: TS 24.229 §5.2.6.4.4 1) takes the identity from
		// P-Called-Party-ID. Which one is right when the S-CSCF sent none?
		return ""
	}
	p.store.mu.Lock()
	ids := reg.identities
	p.store.mu.Unlock()
	if id, ok := phoneIdentity(ids, "<"+n.URI+">"); ok {
		id.Params = nil
		return id.String()
	}
	return "<" + n.URI + ">"
}

// subsequentToUE is TS 24.229 §5.2.6.4.5 and §5.2.6.4.9.
func (p *PCSCF) subsequentToUE(m *sip.Message, token string) proxy.Decision {
	d := p.store.dialog(token)
	if d == nil || d.callID != m.Get("Call-ID") {
		return proxy.Decision{Reject: 481, Why: "no such dialog"}
	}
	if p.store.isReleasing(d) {
		return proxy.Decision{Reject: 481, Why: "call released by us"} // TS 24.229 §5.2.8.1.3
	}
	ioi := chargingParam(m, "orig-ioi")
	vias, err := m.List("Via")
	if err != nil {
		return proxy.Decision{Reject: 400, Why: "Via is not readable"}
	}
	toUE(m)
	far := tagOf(m, "From")
	if m.Method == "INVITE" || m.Method == "UPDATE" {
		p.store.names(d, far, "", "", m.Get("Contact"))
	}
	if d.originated && m.Method == "NOTIFY" {
		// RFC 6665 §4.4.1 — a NOTIFY can arrive before the 2xx. It also makes a
		// dialog, with the route set from its own Record-Route.
		list, _ := uris(m, "Record-Route")
		// The 2xx still has the last word.
		p.store.setLeg(d, far, list, false)
	}
	ask := p.subsequentRefresh(m, d, far)
	dec := proxy.Decision{OnDone: p.after(m, d, far), Hops: []proxy.Hop{p.ueHop(d.reg)},
		OnResponse: func(r *sip.Message, local bool) {
			if local {
				return
			}
			fromUE(r)
			if !d.originated {
				noEarlyMedia(r)
			}
			r.SetList("Via", vias)
			p.swapRecordRoute(r, d, false)
			p.subscribed(d, r)
			p.chargeResponse(r, d.icid, ioi)
			p.refreshAnswered(d, far, ask, r, local)
		}}
	if m.Method == "INVITE" {
		dec.RecordRoute = p.recordRoute(d, true)
	}
	p.subsequentMedia(m, d, far, false, &dec)
	return dec
}

func (p *PCSCF) hop(network string, a netip.AddrPort, c *transport.Conn) proxy.Hop {
	return proxy.Hop{Dest: transport.Dest{Network: network, Addr: a, Conn: c}, Timers: p.cfg().Timers}
}

// ueHop sends to the phone (RFC 3261 §16.6 item 7). A contact that is not the
// address the phone registered from is not trusted; the source is used instead.
//
// With IPsec it goes from our protected client port to the phone's protected
// server port (TS 33.203 §7.1), with the timers of TS 24.229 §7.7.
func (p *PCSCF) ueHop(reg *registration) proxy.Hop {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if s := reg.cur; s != nil {
		h := proxy.Hop{Dest: transport.Dest{Network: reg.network, Addr: netip.AddrPortFrom(s.ue, s.phone.PortS), From: s.ours.PortC}, Timers: p.cfg().Timers}
		if s.radio {
			h.Timers = p.sec.set.Timers
		}
		return h
	}
	addr, network := reg.source, reg.network
	if reg.place.behindNAT() {
		// TS 24.229 F.4.3.3 — to the NAT's address and port the REGISTER came
		// from, over the phone's own TCP connection, or else UDP. A new TCP
		// connection cannot pass the NAT, so even large requests stay on UDP.
		h := p.hop(network, addr, reg.conn)
		h.Dest.NoDial = true
		return h
	}
	if a, err := netip.ParseAddr(reg.contact.Host); err == nil && a.Unmap() == reg.source.Addr().Unmap() {
		port := reg.contact.Port
		if port == 0 {
			port = 5060 // RFC 3263 §4.2
		}
		addr = netip.AddrPortFrom(reg.source.Addr(), uint16(port))
	}
	return p.hop(network, addr, reg.conn)
}

// toCore sends by the first Route, or else the Request-URI.
func (p *PCSCF) toCore(m *sip.Message, dec proxy.Decision) proxy.Decision {
	if dec.Reject != 0 {
		return dec
	}
	target := m.RequestURI
	if routes, err := uris(m, "Route"); err == nil && len(routes) > 0 {
		target = routes[0]
	}
	u, err := sip.ParseURI(target)
	if err != nil {
		dec.Reject = 400
		dec.Why = "next hop is not a URI"
		return dec
	}
	dec.Hops = p.resolve(u) // with none the proxy answers 500
	return dec
}

// icscfHops returns the I-CSCFs to try (TS 24.229 §5.2.2.1 7) NOTE 15).
func (p *PCSCF) icscfHops() (hops []proxy.Hop) {
	if p.cfg().ICSCFURI != "" {
		u, _ := sip.ParseURI(p.cfg().ICSCFURI) // checked by Validate
		return p.resolve(u)
	}
	for _, a := range p.cfg().ICSCF {
		hops = append(hops, p.hop("udp", a, nil))
	}
	return hops
}

// resolve returns the trusted addresses for a URI.
func (p *PCSCF) resolve(u sip.URI) (hops []proxy.Hop) {
	ctx, cancel := context.WithTimeout(context.Background(), p.cfg().DNSTimeout)
	defer cancel()
	list, err := resolve.URI(ctx, p.dns, u)
	if err != nil {
		p.log.Warn("next hop not found", "host", u.Host, "err", err)
	}
	for _, a := range list {
		// A phone must not reach other phones or itself around the S-CSCF.
		if !p.cur.Load().core[a.Addr.Addr().Unmap()] {
			p.log.Warn("next hop is not a listed core server", "addr", a.Addr)
			continue
		}
		hops = append(hops, p.hop(a.Network, a.Addr, nil))
	}
	return hops
}

// endReason names why a call ended before it was answered.
// RFC 3261 §9.2 — 487 is the answer to a request that was cancelled.
func endReason(code int) string {
	if code == 487 {
		return "cancelled"
	}
	return "refused " + strconv.Itoa(code)
}

// noPCRF reports whether a new call is turned away before it rings: with
// rx.no_answer reject, a call fails at its answer when no PCRF gives a
// decision, and with no PCRF connected none can. Local policy (operator
// decision 2026-12-04), so that the other side does not answer a call that is
// then dropped; the 500 is the one of TS 24.229 §5.2.7.2 for a refusal.
// Emergency calls go on (emergency.rx_no_answer). Only for phones on Rx: HTTP/2
// has no lasting connection state to tell that no PCF can answer.
func (p *PCSCF) noPCRF(m *sip.Message, reg *registration, emergency bool) bool {
	return m.Method == "INVITE" && p.rx != nil && !emergency && p.cfg().RxNoAnswer == rxReject && !p.useN5(reg) && !p.rx.Reachable()
}

// mayBeGuest reports whether a request from a place with no registration may
// pass: it belongs to a guest, or it may make one (guestOf).
func (p *PCSCF) mayBeGuest(w place, m *sip.Message) bool {
	return p.store.guest(w) != nil || p.newGuest(m)
}

// newGuest reports whether a request from a phone that is not registered
// starts an emergency request (TS 24.229 §5.2.10.2): an initial request, not
// REGISTER, ACK or CANCEL, whose Request-URI is an emergency identifier.
func (p *PCSCF) newGuest(m *sip.Message) bool {
	if !p.cfg().Emergency.Unregistered || m.Method == "REGISTER" || m.Method == "ACK" || m.Method == "CANCEL" || tagOf(m, "To") != "" {
		return false
	}
	_, ok := p.cfg().Emergency.match(m.RequestURI, true)
	return ok
}

// guestOf returns the guest a request belongs to, made for it if it starts an
// emergency request, or nil.
func (p *PCSCF) guestOf(req *proxy.Request, w place) *registration {
	if g := p.store.guest(w); g != nil {
		return g
	}
	if !p.newGuest(req.Msg) {
		return nil
	}
	var contact sip.URI
	if n, err := sip.ParseNameAddr(req.Msg.Get("Contact")); err == nil {
		contact, _ = sip.ParseURI(n.URI)
	}
	return p.store.guestFor(w, req.Src, contact)
}
