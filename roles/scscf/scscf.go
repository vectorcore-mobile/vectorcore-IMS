// Package scscf is the S-CSCF (TS 24.229 §5.4).
package scscf

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// HSS is the Cx client the S-CSCF needs (TS 29.229).
type HSS interface {
	MultimediaAuth(q cx.AuthRequest) (cx.AuthAnswer, error)
	ServerAssignment(q cx.AssignRequest) (cx.AssignAnswer, error)
}

// Settings configure an S-CSCF. Every field is required.
type Settings struct {
	Addr netip.AddrPort // our SIP address
	// Name is our SIP URI: the Server-Name on Cx (TS 29.228 table 6.3.1) and
	// the base of Service-Route (TS 24.229 §5.4.1.2.2F c).
	Name string
	// Realm is the "realm" of our challenges.
	// OPEN: TS 24.229 §5.4.1.2.1A a) — "a globally unique name of the S-CSCF";
	// our phones and current S-CSCF use the home domain the UE put in its first
	// REGISTER (pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frames 1, 5).
	// Which one, and must the UE's realm match? Configured for now.
	Realm string
	// IOI names our network in "orig-ioi" and "term-ioi" (TS 24.229 §4.5.4;
	// operator decision 2026-12-08: the home network domain). "" adds none:
	// received IOIs are still removed where the clauses say so.
	IOI string
	// TS 24.229 §5.4.1.1 — "The network operator defines minimum and maximum
	// times for each registration."
	MinExpires, MaxExpires time.Duration
	// DefaultExpires applies when a REGISTER gives no expiration (RFC 3261 §10.3 step 8).
	DefaultExpires time.Duration
	// AuthWait is timer reg-await-auth (TS 24.229 §5.4.1.2.1 step 7; table 7.8.1: 4 minutes).
	AuthWait time.Duration
	// UnregisteredKeep is how long the profile of an unregistered user is
	// kept (TS 23.228 §5.12.1: "at any time"; no spec value).
	UnregisteredKeep time.Duration
	// AKAVersion says which Digest AKA algorithms a challenge offers:
	// AKAVersion1, AKAVersion2 or AKAVersionBoth (registrar.go, akaAlgorithms).
	AKAVersion string
	// ReregistrationSAR sends the HSS an SAR RE_REGISTRATION on each
	// reregistration (TS 23.228 §5.2.2.4 step 6, optional; registrar.go, reassign).
	ReregistrationSAR bool
	// SCSCFRestoration stores what we need of each registration in the HSS,
	// and restores users from it after a restart (TS 23.380 §4; srestore.go).
	SCSCFRestoration bool
	// RestoredExpires is the "operator defined value" a restored registration
	// is shortened to when the UE is asked to register again (TS 24.229 §5.4.1.6).
	RestoredExpires time.Duration
	// Timers are the SIP timers of the requests we send (TS 24.229 table 7.7.1).
	Timers txn.Timers
	// DNSTimeout bounds a lookup of an application server (RFC 3263).
	DNSTimeout time.Duration
	// RegEventMaxExpires caps a reg event subscription (RFC 6665 §4.2.1.1:
	// the notifier may shorten it).
	RegEventMaxExpires time.Duration
	// TrustAS says the application servers the HSS names are in our trust
	// domain: they get P-Access-Network-Info and P-Visited-Network-ID in
	// third-party REGISTERs (TS 24.229 §5.4.1.7).
	TrustAS bool
	// Trusted lists the addresses inside our trust domain (TS 24.229 §5.4.3.2,
	// §5.4.3.3): P-CSCFs, I-CSCFs, application servers.
	Trusted []netip.Prefix
	// Routing is what happens to a request no AS takes (§5.4.3.2 step 10).
	Routing Routing
	// TimerC is the INVITE timer of the proxy (RFC 3261 §16.6 item 11).
	TimerC time.Duration
	// ASWait is how long a request to an application server waits for a
	// response before the filter's default handling applies (TS 24.229
	// §5.4.3.2, §5.4.3.3: "fails to receive a SIP response within a
	// configurable time").
	ASWait time.Duration
	// RecordRouteAS keeps the S-CSCF in dialogs created through an AS
	// (TS 24.229 §5.4.3.2 step 13 b), §5.4.3.3 step 13: "based on operator
	// policy").
	RecordRouteAS bool
	// ServedUserParams adds "sescase" and "regstate" to P-Served-User
	// (TS 24.229 §5.4.3.2 step 5 b), §5.4.3.3 step 4 c): "If required by
	// operator policy").
	ServedUserParams bool
	// AdminDeregister lets the management API deregister a user
	// (TS 24.229 §5.4.1.5 NOTE 1: an internal event in the S-CSCF).
	AdminDeregister bool
	// Restoration is P-CSCF restoration (TS 23.380 §5.4, §5.5).
	Restoration Restoration
}

// Validate reports every problem at once.
func (s Settings) Validate() error {
	var errs []error
	if !s.Addr.IsValid() {
		errs = append(errs, errors.New("sip.listen is required"))
	}
	if u, err := sip.ParseURI(s.Name); err != nil || !u.IsSIP() || u.HasUser {
		errs = append(errs, errors.New("ims.name must be a SIP URI without a user part"))
	}
	if s.Realm == "" {
		errs = append(errs, errors.New("ims.realm is required"))
	}
	if s.IOI != "" && !sip.IsToken(s.IOI) {
		// A type 2 IOI is sent as it is (TS 24.229 §7.2A.5.2.1), so it must
		// be a token (RFC 7315 §5.6 gen-value).
		errs = append(errs, errors.New("ims.ioi must be a token, such as a domain name"))
	}
	if s.MinExpires < time.Second || s.MaxExpires < s.MinExpires || s.DefaultExpires < s.MinExpires || s.DefaultExpires > s.MaxExpires {
		errs = append(errs, errors.New("registration: min_expires must be at least 1s, max_expires at least min_expires, and default_expires between them"))
	}
	for _, d := range []time.Duration{s.MinExpires, s.MaxExpires, s.DefaultExpires} {
		if d%time.Second != 0 {
			errs = append(errs, errors.New("registration: expiration times must be whole seconds"))
			break
		}
	}
	if s.AuthWait <= 0 {
		errs = append(errs, errors.New("registration.auth_wait must be positive"))
	}
	switch s.AKAVersion {
	case AKAVersion1, AKAVersion2, AKAVersionBoth:
	default:
		errs = append(errs, fmt.Errorf("registration.aka_version must be v1, v2 or both, not %q", s.AKAVersion))
	}
	if s.SCSCFRestoration {
		// The stored expiration time would be wrong after a reregistration the
		// HSS is not told of (TS 23.380 §4.6.2).
		if !s.ReregistrationSAR {
			errs = append(errs, errors.New("registration.scscf_restoration needs registration.reregistration_sar"))
		}
		if s.RestoredExpires < s.MinExpires || s.RestoredExpires%time.Second != 0 {
			errs = append(errs, errors.New("registration.restored_expires must be whole seconds, at least registration.min_expires"))
		}
	}
	if s.UnregisteredKeep <= 0 {
		errs = append(errs, errors.New("registration.unregistered_keep must be positive"))
	}
	if s.Timers.T1 <= 0 {
		errs = append(errs, errors.New("transactions.t1 must be positive"))
	}
	if s.RegEventMaxExpires < time.Second || s.RegEventMaxExpires%time.Second != 0 {
		errs = append(errs, errors.New("reg_event.max_expires must be whole seconds, at least 1s"))
	}
	if s.DNSTimeout <= 0 {
		errs = append(errs, errors.New("ims.dns_timeout must be positive"))
	}
	if len(s.Trusted) == 0 {
		errs = append(errs, errors.New("ims.trusted must list the P-CSCFs, I-CSCFs and application servers"))
	}
	// The wait must end before the transaction gives up (RFC 3261 §17.1.1.2
	// timer B, §17.1.2.2 timer F: 64*T1), or it would never apply.
	if s.ASWait <= 0 || s.ASWait >= 64*s.Timers.T1 {
		errs = append(errs, errors.New("isc.as_response_timeout must be positive and less than 64 times transactions.t1"))
	}
	switch r := s.Restoration; r.Method {
	case RestoreNone:
	case RestoreHSS:
		// TS 24.229 §5.4.3.3 NOTE 24 — "less than timer B and timer F".
		if r.Wait <= 0 || r.Wait >= 64*s.Timers.T1 {
			errs = append(errs, errors.New("restoration.pcscf_timeout must be positive and less than 64 times transactions.t1"))
		}
	case RestorePCRF:
		if !sipURI(r.Alternative) {
			errs = append(errs, errors.New("restoration.alternative_pcscf must be a SIP URI"))
		}
	default:
		errs = append(errs, errors.New("restoration.method must be none, hss or pcrf"))
	}
	if !sipURI(s.Routing.ICSCF) || len(s.Routing.HomeDomains) == 0 {
		errs = append(errs, errors.New("routing.icscf and routing.home_domains are required"))
	}
	return errors.Join(errs...)
}

// Counters are totals since start.
type Counters struct {
	Registers  atomic.Uint64 // REGISTER requests
	Challenges atomic.Uint64 // 401 sent
	AuthFailed atomic.Uint64 // challenge responses that did not match
	Rejected   atomic.Uint64 // other refusals
	// ThirdParty counts third-party REGISTERs sent; ThirdPartyFailed those
	// with no answer or a failure response.
	ThirdParty       atomic.Uint64
	ThirdPartyFailed atomic.Uint64
	// ASForwarded counts requests sent to application servers; ASFailed those
	// that met the condition for default handling.
	ASForwarded atomic.Uint64
	ASFailed    atomic.Uint64
	// Reg event: SUBSCRIBEs received, NOTIFYs sent, NOTIFYs failed.
	Subscribes   atomic.Uint64
	Notifies     atomic.Uint64
	NotifyFailed atomic.Uint64
	// Deregistered counts registrations ended by the network (RTR or the
	// API); ProfileUpdates the user profiles replaced by a PPR.
	Deregistered   atomic.Uint64
	ProfileUpdates atomic.Uint64
	// Restorations counts P-CSCF restorations started (restoration.go).
	Restorations atomic.Uint64
	// Restored counts registrations restored from the HSS (srestore.go).
	Restored atomic.Uint64
	// Released counts sessions released by the S-CSCF (dialogs.go).
	Released atomic.Uint64
	// UnregisteredProfiles counts profiles fetched for unregistered users
	// (unregistered.go).
	UnregisteredProfiles atomic.Uint64
	// FromAS counts initial requests an AS started for a served user, with a
	// bare "orig" (fromas.go).
	FromAS atomic.Uint64
}

// SCSCF is the S-CSCF.
type SCSCF struct {
	Counters
	cur   atomic.Pointer[Settings] // replaced whole by Apply
	hss   HSS
	dns   resolve.DNS
	layer *txn.Layer
	proxy *proxy.Proxy // requests other than ours (TS 24.229 §5.4.3)
	log   *slog.Logger
	host  string // our host, from Name

	mu   sync.Mutex
	subs map[string]*subscriber // by private user identity
	// public maps a registered public identity (Cx form) to the private
	// identities registered with it, oldest first: TS 23.228 §5.2.1 items 10,
	// 12 — several UEs may share a public identity.
	public map[string][]string
	// routes maps the "orig" token of each registration's Service-Route entry
	// to its private identity: whether a request comes from a user still held
	// (srestore.go).
	routes map[string]string
	// shared holds, by public identity (Cx form) and private identity, copies
	// of the bindings of each user's live registrations: what the others
	// sharing it need without taking that user's lock (regevent.go, publish).
	shared  map[string]map[string][]binding
	watches map[string]*watch // reg event subscriptions, by our Contact's user part

	chainMu sync.Mutex
	visits  map[string]*visit // requests at an application server, by token

	downMu sync.Mutex
	down   map[string][]netip.Addr // P-CSCFs not reachable, by pcscfKey (restoration.go)

	dlgMu   sync.Mutex
	dialogs map[string]*dialog // INVITE dialogs through our legs (dialogs.go)

	// unreg holds the kept profiles of unregistered users, by canonical
	// identity (unregistered.go); guarded by mu.
	unreg map[string]*unregistered
}

// New creates an S-CSCF. Attach must be called before requests arrive.
func New(set Settings, hss HSS, dns resolve.DNS, log *slog.Logger) (*SCSCF, error) {
	if err := set.Validate(); err != nil {
		return nil, err
	}
	if hss == nil || dns == nil {
		return nil, errors.New("scscf: an HSS client and a DNS client are required")
	}
	u, _ := sip.ParseURI(set.Name)
	s := &SCSCF{hss: hss, dns: dns, log: log, host: u.Host, subs: map[string]*subscriber{},
		public: map[string][]string{}, routes: map[string]string{}, shared: map[string]map[string][]binding{}, watches: map[string]*watch{}, visits: map[string]*visit{}, down: map[string][]netip.Addr{}, dialogs: map[string]*dialog{}, unreg: map[string]*unregistered{}}
	// OPEN: §5.4.3.2 step 10 — pres:, im: and service URNs are not routed.
	// The S-CSCF forks to a user's contacts (routing.go, toContacts): TS 24.229
	// table A.162 items 6 and 81 — RFC 5393 then applies; RFC 6228 §6 and
	// §5.4.3.3 — 199 for early dialogs ended while the response is held.
	px, err := proxy.New(proxy.Config{TimerC: set.TimerC, Schemes: []string{"sip", "tel"},
		MaxBreadth: maxBreadth, EarlyDialogTerminated: true}, s, log)
	if err != nil {
		return nil, err
	}
	s.proxy = px
	return s, s.Apply(set)
}

func (s *SCSCF) cfg() *Settings { return s.cur.Load() }

// Apply puts new settings in use, for requests that arrive from now on;
// registrations and dialogs keep what they were set up with.
func (s *SCSCF) Apply(set Settings) error {
	if err := set.Validate(); err != nil {
		return err
	}
	s.cur.Store(&set)
	return nil
}

// Attach gives the S-CSCF the transaction layer it sends its own requests
// with, and the sender that logs them.
func (s *SCSCF) Attach(l *txn.Layer, w txn.Sender) {
	s.layer = l
	s.proxy.Attach(l, w)
}

// Request implements txn.Core. A REGISTER is answered here; the Cx queries
// run outside the transport's goroutine.
func (s *SCSCF) Request(tx *txn.Server) {
	if s.cfg().Restoration.Method != RestoreNone {
		s.heardFrom(tx.Src.Remote.Addr())
	}
	switch {
	case tx.Req.Method == "REGISTER":
		go s.register(tx)
		return
	case tx.Req.Method == "SUBSCRIBE" && isRegEvent(tx.Req):
		// TS 24.229 §5.4.2.1.1 — we are the notifier of the reg event package.
		go s.subscribe(tx)
		return
	}
	s.proxy.Request(tx) // TS 24.229 §5.4.3
}

// ACK implements txn.Core: an ACK to a 2xx is part of a dialog we route.
func (s *SCSCF) ACK(src transport.Source, m *sip.Message) { s.proxy.ACK(src, m) }

// reject sends an error response and logs why.
func (s *SCSCF) reject(tx *txn.Server, code int, why string, extra ...string) {
	s.Rejected.Add(1)
	s.log.Warn("REGISTER rejected", "code", code, "why", why, "remote", tx.Src.Remote, "call_id", tx.Req.Get("Call-ID"))
	r := s.response(tx, code)
	for i := 0; i+1 < len(extra); i += 2 {
		r.Set(extra[i], extra[i+1])
	}
	tx.Respond(r)
}

// response builds a response to a REGISTER with the charging vector of TS
// 24.229 §5.4.1.2.3 ("For any error response") and §5.4.1.2.2F e): a type 1
// "term-ioi".
func (s *SCSCF) response(tx *txn.Server, code int) *sip.Message {
	return s.responseTo(tx, code, s.ioi(ioiType1))
}

// responseTo builds a response whose charging vector carries term, our
// "term-ioi" ("" for none).
func (s *SCSCF) responseTo(tx *txn.Server, code int, term string) *sip.Message {
	r := sip.NewResponse(tx.Req, code, tx.Tag)
	if pcv := chargingVector(tx.Req.Get("P-Charging-Vector"), term); pcv != "" {
		r.Set("P-Charging-Vector", pcv)
	}
	return r
}

// chargingVector keeps "icid-value" and "orig-ioi" of a request's
// P-Charging-Vector and adds term as "term-ioi" (if not ""), or returns ""
// without an icid-value (RFC 7315 §5.6: mandatory).
func chargingVector(v, term string) string {
	var icid, orig string
	for _, p := range strings.Split(v, ";") {
		n, val, _ := strings.Cut(strings.TrimSpace(p), "=")
		switch strings.ToLower(strings.TrimSpace(n)) {
		case "icid-value":
			icid = strings.TrimSpace(val)
		case "orig-ioi":
			orig = strings.TrimSpace(val)
		}
	}
	if icid == "" {
		return ""
	}
	out := "icid-value=" + icid
	if orig != "" {
		out += ";orig-ioi=" + orig
	}
	if term != "" {
		out += ";term-ioi=" + term
	}
	return out
}

func secs(d time.Duration) string { return fmt.Sprint(int64(d / time.Second)) }
