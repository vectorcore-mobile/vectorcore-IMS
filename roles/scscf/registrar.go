package scscf

import (
	"encoding/base64"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/txn"
)

// The registrar: TS 24.229 §5.4.1, with IMS AKA (TS 33.203, RFC 3310).

// vectorsPerRequest is SIP-Number-Auth-Items in an MAR. TS 24.229 §5.4.1.2.1
// step 3 — one vector is selected for each challenge, so one is asked for.
const vectorsPerRequest = 1

// The Digest AKA algorithms (RFC 3310 §3; RFC 4169 §2). Both use the same
// vector from the HSS (TS 29.229 §6.3.9 NOTE 1) and the same CK and IK.
const (
	akaV1 = "AKAv1-MD5"
	akaV2 = "AKAv2-SHA-256"
)

// Values of registration.aka_version.
const (
	AKAVersion1    = "v1"
	AKAVersion2    = "v2"
	AKAVersionBoth = "both"
)

// akaAlgorithms lists the algorithms of a challenge, most preferred first;
// asked is the "algorithm" of the REGISTER, "" when it names none.
//
// TS 33.203 §6.1.1 — the S-CSCF "shall offer both "AKAv2-SHA-256" and
// "AKAv1-MD5" starting with "AKAv2-SHA-256"". That is AKAVersionBoth; one
// version only is our own option (operator decision 2026-12-18).
//
// OPEN: TS 24.229 §5.4.1.2.1A c) has the "algorithm" of the challenge "set to
// the value as received in the Authorization header field", and does not say
// what to do when there is none, as in our phones' first REGISTERs (pcap:
// testdata/pcaps/volte-iphone-mo-remote-bye.pcap frame 3). We offer the one
// named, and with none named follow TS 33.203.
//
// OPEN: no clause gives the response to a REGISTER naming an algorithm that
// is not offered: none is returned here, and challenge sends 403.
func akaAlgorithms(version, asked string) []string {
	offer := []string{akaV1}
	switch version {
	case AKAVersion2:
		offer = []string{akaV2}
	case AKAVersionBoth:
		offer = []string{akaV2, akaV1}
	}
	if asked == "" {
		return offer
	}
	for _, a := range offer {
		if strings.EqualFold(a, asked) {
			return []string{a}
		}
	}
	return nil
}

// subscriber is everything we hold for one private user identity.
type subscriber struct {
	mu      sync.Mutex // held for a whole REGISTER, Cx included
	gone    bool       // dropped from SCSCF.subs; get a new one
	private string
	hss     string // Origin-Host of the HSS that answered, for later requests
	auth    *challenge
	// rand is the RAND of the latest 401, kept for a resynchronisation
	// (TS 24.229 §5.4.1.2.1A).
	rand []byte
	regs map[string]*registration // by the public user identity registered
	// watches are the reg event subscriptions to this user (TS 24.229 §5.4.2.1).
	watches []*watch
}

// challenge is a 401 sent and not yet answered: timer reg-await-auth runs.
type challenge struct {
	public, callID, nonce string
	algorithms            []string // offered; the answer uses one of them
	vec                   cx.Vector
	timer                 *time.Timer
}

// registration is one public user identity registered with its implicit set
// (TS 24.229 §5.4.1.2.2 step 5).
type registration struct {
	public     string
	profile    *cx.Profile
	associated []string // P-Associated-URI entries, the default first
	route      string   // our Service-Route entry for it
	bindings   []*binding
	services   []service          // the profile's service profiles, filters compiled
	as         map[string]*asLink // by AS URI and To identity (TS 24.229 §5.4.0)
	last       *sip.Message       // the last REGISTER, for a deregistration by the network
	// restored: rebuilt from the HSS and not registered again since (srestore.go).
	restored bool
}

// binding is one contact address bound to a registration.
type binding struct {
	contact sip.NameAddr // as received, without "expires"
	path    []string     // TS 24.229 §5.4.1.2.2 step 7 — preloaded Route
	callID  string
	cseq    uint32
	q       float64 // RFC 3261 §10.2.1.2 — preference among contacts
	expires time.Time
	timer   *time.Timer
	// event is the last event of its <contact> in reg event documents
	// (RFC 3680 §4.7.1): registered, refreshed or shortened.
	event string
}

// contactReq is one Contact of a REGISTER, with its expiration.
type contactReq struct {
	addr    sip.NameAddr
	expires time.Duration
	q       float64
}

// regRequest is what a REGISTER asks for.
type regRequest struct {
	star     bool // Contact: *
	contacts []contactReq
	callID   string
	cseq     uint32
	path     []string
}

// zero reports a deregistration: Contact "*", or every contact with expiration 0.
func (r regRequest) zero() bool {
	if r.star {
		return true
	}
	for _, c := range r.contacts {
		if c.expires != 0 {
			return false
		}
	}
	return len(r.contacts) > 0
}

// parseRegister reads the Contact, Expires, Call-ID, CSeq and Path of a REGISTER.
func (s *SCSCF) parseRegister(m *sip.Message) (regRequest, error) {
	var r regRequest
	r.callID = m.Get("Call-ID")
	seq, _, err := m.CSeq()
	if err != nil || r.callID == "" {
		return r, fmt.Errorf("bad Call-ID or CSeq")
	}
	r.cseq = seq
	if r.path, err = m.List("Path"); err != nil {
		return r, fmt.Errorf("bad Path")
	}
	// RFC 3261 §10.2.2 — Expires applies to contacts without "expires";
	// §10.3 step 8 — with neither, the registrar's default.
	def := s.cfg().DefaultExpires
	if m.Count("Expires") > 0 {
		n, err := strconv.ParseUint(strings.TrimSpace(m.Get("Expires")), 10, 32)
		if err != nil || m.Count("Expires") > 1 {
			return r, fmt.Errorf("bad Expires")
		}
		def = time.Duration(n) * time.Second
	}
	list, err := m.List("Contact")
	if err != nil {
		return r, fmt.Errorf("bad Contact")
	}
	for _, v := range list {
		if strings.TrimSpace(v) == "*" {
			// RFC 3261 §10.3 step 6 — "*" only alone, with Expires: 0.
			if len(list) != 1 || def != 0 || m.Count("Expires") == 0 {
				return r, fmt.Errorf("Contact * needs Expires: 0 and no other contact")
			}
			r.star = true
			continue
		}
		a, err := sip.ParseNameAddr(v)
		if err != nil {
			return r, fmt.Errorf("bad Contact")
		}
		c := contactReq{addr: a, expires: def, q: 1}
		if e, ok := a.Params.Get("expires"); ok {
			n, err := strconv.ParseUint(e, 10, 32)
			if err != nil {
				return r, fmt.Errorf("bad Contact expires")
			}
			c.expires = time.Duration(n) * time.Second
		}
		if q, ok := a.Params.Get("q"); ok {
			// RFC 3261 §20.10 — qvalue 0 to 1.
			if c.q, err = strconv.ParseFloat(q, 64); err != nil || c.q < 0 || c.q > 1 {
				return r, fmt.Errorf("bad Contact q")
			}
		}
		c.addr.Params.Del("expires")
		r.contacts = append(r.contacts, c)
	}
	if len(r.contacts) == 0 && !r.star {
		// RFC 3261 §10.3 step 6 — a REGISTER without Contact queries the
		// bindings.
		// OPEN: TS 24.229 §5.4.1 does not cover a query REGISTER from a UE.
		// Refused for now.
		return r, fmt.Errorf("no Contact")
	}
	return r, nil
}

// subscriber returns the record of a private identity, locked.
func (s *SCSCF) subscriber(private string) *subscriber {
	for {
		s.mu.Lock()
		sub := s.subs[private]
		if sub == nil {
			sub = &subscriber{private: private, regs: map[string]*registration{}}
			s.subs[private] = sub
		}
		s.mu.Unlock()
		sub.mu.Lock()
		if !sub.gone {
			return sub
		}
		sub.mu.Unlock()
	}
}

// release unlocks a subscriber, and forgets it when nothing is left.
func (s *SCSCF) release(sub *subscriber) {
	if sub.auth == nil && len(sub.regs) == 0 && len(sub.watches) == 0 {
		sub.gone = true
		s.mu.Lock()
		if s.subs[sub.private] == sub {
			delete(s.subs, sub.private)
		}
		s.mu.Unlock()
	}
	sub.mu.Unlock()
}

// register answers a REGISTER. TS 24.229 §5.4.1.1 chooses the procedure from
// the Authorization header field.
func (s *SCSCF) register(tx *txn.Server) {
	s.Registers.Add(1)
	m := tx.Req
	to, err := sip.ParseNameAddr(m.Get("To"))
	if err != nil {
		s.reject(tx, 400, "bad To")
		return
	}
	tu, err := sip.ParseURI(to.URI)
	public := publicIdentity(tu)
	if err != nil || public == "" {
		s.reject(tx, 400, "To is not a public user identity")
		return
	}
	auth := m.Get("Authorization")
	if auth == "" || m.Count("Authorization") > 1 {
		// OPEN: TS 24.229 §5.4.1.1 items 3 to 8 — without Authorization the
		// mechanism is GPRS-IMS-Bundled, NASS-IMS bundled or SIP digest. We do
		// IMS AKA only. Which response? 403 for now.
		s.reject(tx, 403, "no Authorization: only IMS AKA is supported")
		return
	}
	scheme, parts := sip.DigestParams(auth)
	private := sip.DigestGet(auth, "username")
	if !strings.EqualFold(scheme, "Digest") || parts == nil || private == "" {
		s.reject(tx, 400, "bad Authorization")
		return
	}
	req, err := s.parseRegister(m)
	if err != nil {
		s.reject(tx, 400, err.Error())
		return
	}
	sub := s.subscriber(private)
	defer s.release(sub)
	answered := sip.DigestGet(auth, "response") != "" && sub.auth != nil
	switch p := sip.DigestGet(auth, "integrity-protected"); {
	case p == "no", p == "" && !answered, p == "ip-assoc-pending" && sub.auth == nil:
		// TS 24.229 §5.4.1.1 item 1, §5.4.1.2.1 — initial registration. The
		// "response" is ignored.
		s.challenge(tx, sub, public, auth, nil)
	case p == "yes", p == "ip-assoc-yes", p == "ip-assoc-pending", p == "":
		s.protected(tx, sub, public, auth, req)
	default:
		// OPEN: TS 24.229 §5.4.1.1 items 2A, 10 and 11 — "tls-connected",
		// "tls-*", "auth-done": not supported. Which response? 403 for now.
		s.reject(tx, 403, "integrity-protected="+p+" is not supported")
	}
}

// IMS AKA without IPsec, accepted always (operator decision 2026-12-05: "many
// UEs do not use IPSec it's not required so ... we should just accept it").
// Departs from TS 24.229 §5.4.1.1 items 9 and 10: a P-CSCF that has no IPsec
// with the UE marks a REGISTER as for SIP digest (§5.2.2.1 4B): no parameter
// on the first REGISTER, "ip-assoc-pending" on the challenge response,
// "ip-assoc-yes" on a reregistration from the same address. The UE still
// answers an AKA challenge (RFC 3310), so these run the IMS AKA procedures
// as "no" (no parameter, or "ip-assoc-pending" with no challenge pending) and
// "yes" (the others). A P-CSCF that adds no parameter at all (Kamailio's)
// gets the same: a challenge response is checked against the challenge.
// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frames 3, 9 (AKA
// without IPsec, no integrity-protected from the P-CSCF); lab 2026-12-05:
// the iPhone's first REGISTER through our P-CSCF had no parameter and got 403.
// See docs/quirks.md.

// challenge is TS 24.229 §5.4.1.2.1 steps 3 to 7 and §5.4.1.2.1A: fetch a
// vector and send a 401. resync is RAND || AUTS after a synchronisation
// failure (§5.4.1.2.3A; TS 29.229 §6.3.11).
func (s *SCSCF) challenge(tx *txn.Server, sub *subscriber, public, auth string, resync []byte) {
	// TS 24.229 §5.4.1.2.3 — a new initial REGISTER while reg-await-auth runs
	// stops it, and authentication starts over.
	s.stopAuth(sub)
	asked := sip.DigestGet(auth, "algorithm")
	algorithms := akaAlgorithms(s.cfg().AKAVersion, asked)
	if len(algorithms) == 0 {
		s.reject(tx, 403, "algorithm "+asked+" is not offered (registration.aka_version)")
		return
	}
	a, err := s.hss.MultimediaAuth(cx.AuthRequest{Public: public, Private: sub.private, ServerName: s.cfg().Name,
		Items: vectorsPerRequest, Scheme: cx.AKAScheme, Resync: resync, HSS: sub.hss})
	// OPEN: TS 24.229 §5.4.1.2 gives no response for an MAR that fails or is
	// not answered. 480 when unanswered (as the I-CSCF, §5.3.1.3) and 403 when
	// refused, for now.
	if err != nil {
		s.reject(tx, 480, "HSS did not answer the MAR")
		return
	}
	if !a.Result.Success() {
		s.reject(tx, 403, "HSS refused the MAR: "+a.Result.String())
		return
	}
	var vec *cx.Vector
	for i := range a.Vectors {
		if v := a.Vectors[i]; v.Scheme == cx.AKAScheme && v.RAND() != nil && len(v.XRES) > 0 {
			vec = &a.Vectors[i]
			break
		}
	}
	if vec == nil {
		// OPEN: TS 29.228 table 6.3.5 — an MAA with no usable AKA vector. 500 for now.
		s.reject(tx, 500, "MAA has no usable AKA vector")
		return
	}
	sub.hss = a.HSS
	sub.rand = vec.RAND()
	// RFC 3310 §3.2 — nonce: base64 of RAND and AUTN.
	c := &challenge{public: public, callID: tx.Req.Get("Call-ID"), algorithms: algorithms, vec: *vec,
		nonce: base64.StdEncoding.EncodeToString(vec.RANDAUTN)}
	c.timer = time.AfterFunc(s.cfg().AuthWait, func() { s.authTimeout(sub, c) })
	sub.auth = c
	s.Challenges.Add(1)
	r := s.response(tx, 401)
	// TS 24.229 §5.4.1.2.1A; §7.2A.1 — ck and ik in hexadecimal.
	// RFC 2617 §3.2.1 — qop "auth".
	// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frame 5 (same parameters)
	// One header field for each algorithm, the preferred one first: the UE
	// takes "the topmost header field that it supports" (§5.1.1.5.1).
	for _, alg := range algorithms {
		r.Add("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=%s, ck="%x", ik="%x", qop="auth"`,
			s.cfg().Realm, c.nonce, alg, vec.CK, vec.IK))
	}
	tx.Respond(r)
}

// stopAuth stops timer reg-await-auth.
func (s *SCSCF) stopAuth(sub *subscriber) {
	if sub.auth != nil {
		sub.auth.timer.Stop()
		sub.auth = nil
	}
}

// authTimeout: no answer to a challenge. TS 24.229 §5.4.1.2.3 NOTE 2 — the
// authentication failed; a registered identity stays registered.
// TS 29.228 §6.1.2.1 — AUTHENTICATION_TIMEOUT clears the HSS's
// authentication pending flag.
func (s *SCSCF) authTimeout(sub *subscriber, c *challenge) {
	sub.mu.Lock()
	defer s.release(sub)
	if sub.gone || sub.auth != c {
		return
	}
	sub.auth = nil
	s.log.Info("challenge not answered in time", "public", c.public)
	s.assign(sub, []string{c.public}, cx.AuthenticationTimeout)
}

// assign sends an SAR that answers no SIP request; failures are logged.
func (s *SCSCF) assign(sub *subscriber, public []string, typ cx.AssignmentType) {
	a, err := s.hss.ServerAssignment(cx.AssignRequest{Public: public, Private: sub.private, ServerName: s.cfg().Name,
		Type: typ, HaveData: true, HSS: sub.hss})
	if err != nil || !a.Result.Success() {
		s.log.Warn("SAR failed", "type", typ, "public", public, "result", a.Result.String(), "error", err)
	}
}

// protected is TS 24.229 §5.4.1.2.2: a REGISTER with integrity-protected="yes".
func (s *SCSCF) protected(tx *txn.Server, sub *subscriber, public, auth string, req regRequest) {
	sub.named(public)
	if c := sub.auth; c != nil {
		// Step 1 — only the Call-ID of the last challenge goes further;
		// §5.4.1.2.3A — a REGISTER that does not match: 403.
		if req.callID != c.callID {
			s.reject(tx, 403, "Call-ID differs from the challenge's")
			return
		}
		s.stopAuth(sub) // step 2
		if auts := sip.DigestGet(auth, "auts"); auts != "" {
			// §5.4.1.2.3A — resynchronisation: new vectors with the stored
			// RAND and the AUTS (NOTE 4: "response" not taken into account).
			b, err := base64.StdEncoding.DecodeString(auts)
			if err != nil || len(sub.rand) == 0 {
				s.reject(tx, 403, "bad auts")
				return
			}
			s.challenge(tx, sub, public, auth, append(append([]byte{}, sub.rand...), b...))
			return
		}
		if why := s.verify(tx.Req, auth, c, sub.private); why != "" {
			s.AuthFailed.Add(1)
			// TS 29.228 §6.1.2.1 — AUTHENTICATION_FAILURE clears the pending flag.
			s.assign(sub, []string{c.public}, cx.AuthenticationFailure)
			s.reject(tx, 403, why) // §5.4.1.2.3A; registration state unchanged
			return
		}
		s.bind(tx, sub, public, req, true)
		return
	}
	// No authentication ongoing. Step 1 — the user is not reauthenticated:
	// "may require authentication ... for any REGISTER request".
	// pcap: testdata/pcaps/volte-sonim-ipsec-shared-suites.pcap frames 41–46
	// (reregistration answered 200 without a challenge)
	if len(sub.regs) == 0 && s.cfg().SCSCFRestoration {
		// §5.4.1.2.3A — no registered user matches: with S-CSCF restoration,
		// as §5.4.1.2.2. What was registered is needed for its steps 1 to 3;
		// TS 29.228 §6.1.2.1 NOTE 6 — NO_ASSIGNMENT retrieves it.
		a, err := s.askNoAssignment(public, sub.private)
		if err == nil && a.Result.Success() {
			s.restoreFrom(a, canonical(public), "", sub)
			sub.named(public)
		} else {
			s.log.Info("user not restored from the HSS", "public", public, "result", a.Result.String(), "error", err)
		}
	}
	if len(sub.regs) == 0 {
		// §5.4.1.2.3A — no registered user matches: 500. Also when the HSS has
		// nothing to restore; the UE then makes an initial registration
		// (§5.1.1.4), which authenticates it.
		s.reject(tx, 500, "not registered here")
		return
	}
	if req.zero() {
		s.deregister(tx, sub, public, req) // step 2, §5.4.1.4
		return
	}
	for _, c := range req.contacts {
		if sub.find(c.addr.URI) == nil {
			// Step 2 — NOTE 1: a new contact address is always registered
			// via an initial registration.
			s.reject(tx, 403, "contact not registered before")
			return
		}
	}
	// Step 3 — a public identity not yet registered goes on at step 4B (the
	// HSS is told); one registered goes on at step 6.
	s.bind(tx, sub, public, req, sub.regs[public] == nil)
}

// find returns a binding of the subscriber for a contact URI.
func (sub *subscriber) find(uri string) *binding {
	for _, r := range sub.regs {
		for _, b := range r.bindings {
			if sip.EqualURIs(b.contact.URI, uri) {
				return b
			}
		}
	}
	return nil
}

// verify is TS 24.229 §5.4.1.2.2 steps 3 and 4: it returns why the challenge
// response is refused, or "".
func (s *SCSCF) verify(m *sip.Message, auth string, c *challenge, private string) string {
	get := func(n string) string { return sip.DigestGet(auth, n) }
	alg := get("algorithm")
	switch {
	case get("username") != private:
		return "username differs"
	case !slices.ContainsFunc(c.algorithms, func(a string) bool { return strings.EqualFold(a, alg) }): // step 3 b)
		return "algorithm is not " + strings.Join(c.algorithms, " or ")
	case get("response") == "": // step 3 d)
		return "no challenge response"
	case get("nonce") != c.nonce:
		return "nonce is not the challenge's"
	case get("realm") != s.cfg().Realm:
		return "realm is not the challenge's"
	case get("qop") != "auth":
		// RFC 2617 §3.2.2 — with qop in the challenge the client "MUST" use
		// one of the offered values.
		return "qop is not auth"
	}
	// Step 4; RFC 3310 §3.1 — XRES is the password. RFC 4169 §2.1 — with AKAv2
	// it is derived from XRES, IK and CK.
	digest, password := sip.DigestMD5, c.vec.XRES
	if strings.EqualFold(alg, akaV2) {
		digest, password = sip.DigestSHA256, sip.AKAv2SHA256Password(c.vec.XRES, c.vec.IK, c.vec.CK)
	}
	want := digest(private, get("realm"), password, m.Method, get("uri"), c.nonce, get("nc"), get("cnonce"), "auth")
	if !sip.SameDigest(get("response"), want) {
		return "challenge response does not match"
	}
	s.log.Info("challenge answered", "public", c.public, "algorithm", alg)
	return ""
}

// bind is TS 24.229 §5.4.1.2.2 steps 4A to 11 (assign: steps 4A and 5, the
// HSS is told) and §5.4.1.2.2F.
func (s *SCSCF) bind(tx *txn.Server, sub *subscriber, public string, req regRequest, assign bool) {
	if req.zero() {
		// §5.4.1.2.1 NOTE 3 — a deregistration that was challenged.
		s.deregister(tx, sub, public, req)
		return
	}
	// §5.4.1.2.3 — an expiration too short: 423 with Min-Expires.
	// RFC 3261 §10.3 step 7 — a zero expiration is not too short.
	for _, c := range req.contacts {
		if c.expires != 0 && c.expires < s.cfg().MinExpires {
			s.reject(tx, 423, "expiration too short", "Min-Expires", secs(s.cfg().MinExpires))
			return
		}
	}
	contacts := chooseContacts(req.contacts)
	reg := sub.regs[public]
	isNew := false
	var changes []change // for the reg event NOTIFY
	if assign {
		a, err := s.hss.ServerAssignment(cx.AssignRequest{Public: []string{public}, Private: sub.private,
			ServerName: s.cfg().Name, Type: cx.AssignRegistration, HSS: sub.hss,
			IMSRestoration: s.cfg().SCSCFRestoration, Info: s.restorationInfo(sub, reg, contacts, req.path)})
		// OPEN: TS 24.229 §5.4.1.2.2 gives no response for an SAR that fails or
		// is not answered. 480 and 403 as for the MAR, for now.
		if err != nil {
			s.reject(tx, 480, "HSS did not answer the SAR")
			return
		}
		if !a.Result.Success() {
			s.reject(tx, 403, "HSS refused the SAR: "+a.Result.String())
			return
		}
		profile, err := cx.ParseProfile(a.UserData)
		if err != nil {
			// OPEN: TS 29.228 table 6.1.2.2 — only "more data than it is
			// prepared to accept" is covered (DEREGISTRATION_TOO_MUCH_DATA).
			// An unusable profile: 500 for now, and the HSS is not told.
			s.reject(tx, 500, "user profile from the HSS is unusable")
			return
		}
		services, err := compile(profile)
		if err != nil {
			// The same as an unusable profile (see compile).
			s.reject(tx, 500, "initial filter criteria from the HSS are unusable: "+err.Error())
			return
		}
		// Step 4A — no "reg-id" (we do not support multiple registrations,
		// RFC 5626): earlier registrations of this private identity from
		// another contact address end. NOTE 5 — the HSS is told about the
		// public identities other than the one being registered.
		// Step 4A a) — the old contacts' dialogs end, Reason 480
		// (§5.4.5.1.2; dialogs.go).
		if sub.otherContact(contacts) {
			for p, old := range sub.regs {
				// §5.4.1.2.2 step 4A b) — the subscribers learn that the old
				// contacts are gone; §5.4.2.1.2 allows "unregistered".
				changes = append(changes, change{reg: old, gone: append([]*binding(nil), old.bindings...), event: "unregistered"})
				old.stop()
				delete(sub.regs, p)
				s.endSessions(sub, old.bindings, "registration replaced")
				if p != public {
					s.assign(sub, []string{p}, cx.UserDeregistration)
				}
				s.log.Info("registration replaced by one from a new contact", "public", p)
			}
			reg = nil
		}
		if reg == nil {
			reg = &registration{public: public, route: s.serviceRoute(), as: map[string]*asLink{}}
			sub.regs[public] = reg
			isNew = true
		}
		reg.profile = profile
		reg.associated = associated(profile)
		reg.services = services
		// A profile kept for the user while unregistered ends: the HSS now
		// holds the registration (TS 29.228 §6.1.2.1) (unregistered.go).
		var ids []string
		for _, sv := range services {
			for _, id := range sv.ids {
				ids = append(ids, id.Identity)
			}
		}
		s.dropUnregistered("", ids)
	}
	if reg == nil {
		s.reject(tx, 500, "registration state lost")
		return
	}
	for _, c := range contacts {
		b := reg.lookup(c.addr.URI)
		if b != nil && b.callID == req.callID && req.cseq <= b.cseq {
			// RFC 3261 §10.3 step 7 — an older request "MUST be aborted and
			// the request fails". No code is given: 500.
			s.reject(tx, 500, "CSeq not higher than the binding's")
			return
		}
	}
	now := time.Now()
	var granted time.Duration // the longest expiration given in this 200
	var removed []*binding
	for _, c := range contacts {
		b := reg.lookup(c.addr.URI)
		if c.expires == 0 {
			if b != nil {
				removed = append(removed, b)
			}
			reg.remove(b)
			continue
		}
		if b == nil {
			b = &binding{event: "registered"} // RFC 3680 §4.7.1
			reg.bindings = append(reg.bindings, b)
		} else {
			b.event = "refreshed"
		}
		life := min(c.expires, s.cfg().MaxExpires) // step 8 — "may reduce"
		granted = max(granted, life)
		b.contact, b.path, b.callID, b.cseq, b.q, b.expires = c.addr, req.path, req.callID, req.cseq, c.q, now.Add(life)
		if b.timer != nil {
			b.timer.Stop()
		}
		bb := b
		b.timer = time.AfterFunc(life, func() { s.expire(sub, reg, bb) })
	}
	// §5.4.1.4.1 steps 5, 9 — dialogs of the contacts deregistered.
	s.endSessions(sub, removed, "deregistered")
	gone := len(reg.bindings) == 0
	if gone {
		delete(sub.regs, public)
		s.assign(sub, []string{public}, cx.UserDeregistration)
	}
	changes = append(changes, change{reg: reg, gone: removed, event: "unregistered"})
	reg.last, reg.restored = tx.Req, false
	r := s.response(tx, 200)
	// §5.4.1.2.2F a) to c), f).
	r.SetList("Path", req.path)
	r.SetList("P-Associated-URI", reg.associated)
	r.Set("Service-Route", "<"+reg.route+">")
	r.SetList("Contact", reg.contacts(now, nil))
	// Not yet: P-Charging-Function-Addresses (d), GRUU (g).
	tx.Respond(r)
	s.log.Info("registered", "public", public, "assign", assign, "contacts", len(reg.bindings))
	// §5.4.2.1.2 — a NOTIFY on each subscription after the registration event.
	s.reindex(sub)
	s.notifyAll(sub, changes)
	// §5.4.1.2.2, after the 200 — third-party REGISTERs (§5.4.1.7).
	// TS 29.228 Annex B.2.3 — the registration type of the REGISTER.
	switch {
	case gone:
		go s.sendAS(s.notifyAS(sub, reg, tx.Req, nil, cx.DeRegistrationType, 0, true))
	case isNew:
		go s.sendAS(s.notifyAS(sub, reg, tx.Req, r, cx.InitialRegistration, granted, true))
	default:
		go s.sendAS(s.notifyAS(sub, reg, tx.Req, r, cx.ReRegistration, granted, true))
	}
	if !assign && !gone && s.cfg().ReregistrationSAR {
		go s.reassign(sub, reg)
	}
}

// reassign tells the HSS of a reregistration that was not authenticated
// again, after its 200 (operator decision 2026-12-18), so that an HSS that
// lost the S-CSCF name gets it back.
//
// TS 23.228 §5.2.2.4 step 6 — on a reregistration the S-CSCF "shall send
// Cx-Put/Cx-Pull"; omitting it is optional, "as an optimisation". TS 24.229
// §5.4.1.2.2 step 3 goes on at step 6 for a registered identity, without the
// HSS. TS 29.228 §6.1.2.1 step 5 — with no S-CSCF assigned, or this one, the
// HSS stores the name and sets the identity registered.
//
// It also carries the S-CSCF restoration information (srestore.go), and is
// sent for that alone after a new reg event subscription (TS 23.380 §4.6.3).
//
// The subscriber stays locked while the SAR is out, so that the SAR of a
// deregistration cannot overtake this one.
func (s *SCSCF) reassign(sub *subscriber, reg *registration) {
	sub.mu.Lock()
	defer s.release(sub)
	if sub.gone || sub.regs[reg.public] != reg {
		return // ended or replaced meanwhile
	}
	a, err := s.hss.ServerAssignment(cx.AssignRequest{Public: []string{reg.public}, Private: sub.private,
		ServerName: s.cfg().Name, Type: cx.AssignReRegistration, HaveData: true, HSS: sub.hss,
		IMSRestoration: s.cfg().SCSCFRestoration, Info: s.restorationInfo(sub, reg, nil, nil)})
	switch {
	case err != nil:
		// OPEN: no clause says what becomes of the registration when this SAR
		// is not answered or fails. It stays; the next reregistration sends
		// another (operator decision 2026-12-18).
		s.log.Warn("reregistration SAR not answered; the registration stays", "public", reg.public, "error", err)
	case a.Result.Experimental && a.Result.Code == cx.IdentityAlreadyRegistered:
		// TS 29.228 §8.1.2 — another S-CSCF is assigned and the HSS keeps it.
		// OPEN: no clause says what the S-CSCF then does. The registration
		// ends here (operator decision 2026-12-18), as TS 24.229 §5.4.1.5 with
		// "deactivated", so that the UE registers again, through the I-CSCF at
		// the assigned S-CSCF. No SAR: the HSS's assignment is not ours to clear.
		s.log.Error("the HSS has another S-CSCF for a user registered here; registration ended",
			"public", reg.public, "assigned", a.ServerName)
		s.netDeregister(sub, []string{reg.public}, "deactivated", false, false)
	case !a.Result.Success():
		s.log.Warn("reregistration SAR refused; the registration stays", "public", reg.public, "result", a.Result.String())
	}
}

// otherContact reports whether the subscriber has a binding to a contact
// address other than the ones given (TS 24.229 §5.4.1.2.2 step 4A).
func (sub *subscriber) otherContact(contacts []contactReq) bool {
	for _, r := range sub.regs {
		for _, b := range r.bindings {
			same := false
			for _, c := range contacts {
				same = same || sip.EqualURIs(b.contact.URI, c.addr.URI)
			}
			if !same {
				return true
			}
		}
	}
	return false
}

// chooseContacts is TS 24.229 §5.4.1.2.3: of contacts with different
// addresses only the one with the highest "q" is stored (the first one on a
// tie, as local policy); NOTE 1 — contacts with the same address and port are
// all kept (RFC 3261).
func chooseContacts(list []contactReq) []contactReq {
	if len(list) < 2 {
		return list
	}
	addr := func(c contactReq) string {
		u, _ := sip.ParseURI(c.addr.URI)
		return strings.ToLower(u.Host) + ":" + strconv.Itoa(u.Port)
	}
	same := true
	for _, c := range list[1:] {
		same = same && addr(c) == addr(list[0])
	}
	if same {
		return list
	}
	best := list[0]
	for _, c := range list[1:] {
		if c.q > best.q {
			best = c
		}
	}
	return []contactReq{best}
}

// deregister is TS 24.229 §5.4.1.4.1.
func (s *SCSCF) deregister(tx *txn.Server, sub *subscriber, public string, req regRequest) {
	reg := sub.regs[public]
	var gone []*binding
	if reg != nil {
		if req.star {
			gone = append(gone, reg.bindings...) // step 7
		} else {
			for _, c := range req.contacts { // step 6 a) i)
				if b := reg.lookup(c.addr.URI); b != nil {
					gone = append(gone, b)
				}
			}
		}
	}
	if len(gone) == 0 {
		s.reject(tx, 481, "no such registration") // step 1
		return
	}
	for _, b := range gone {
		reg.remove(b)
	}
	if len(reg.bindings) == 0 {
		delete(sub.regs, public)
		s.assign(sub, []string{public}, cx.UserDeregistration)
	}
	s.endSessions(sub, gone, "deregistered") // steps 5, 9 (dialogs.go)
	r := s.response(tx, 200)
	r.SetList("Contact", reg.contacts(time.Now(), gone)) // step 10
	tx.Respond(r)
	s.log.Info("deregistered", "public", public, "contacts", len(gone))
	s.reindex(sub)
	s.notifyAll(sub, []change{{reg: reg, gone: gone, event: "unregistered"}}) // §5.4.2.1.2
	// Step 8; §5.4.1.7 f) — expiration zero, even when contacts remain (NOTE 2).
	go s.sendAS(s.notifyAS(sub, reg, tx.Req, nil, cx.DeRegistrationType, 0, true))
}

// expire ends a binding whose registration expired. When it was the last one
// the HSS is told (TS 29.228 §6.1.2.1, TIMEOUT_DEREGISTRATION).
func (s *SCSCF) expire(sub *subscriber, reg *registration, b *binding) {
	sub.mu.Lock()
	defer s.release(sub)
	if sub.gone || sub.regs[reg.public] != reg || reg.lookup(b.contact.URI) != b || time.Now().Before(b.expires) {
		return
	}
	reg.remove(b)
	s.log.Info("registration expired", "public", reg.public, "contact", b.contact.URI)
	s.endSessions(sub, []*binding{b}, "registration expired")                           // §5.4.5.1.2A
	defer s.notifyAll(sub, []change{{reg: reg, gone: []*binding{b}, event: "expired"}}) // §5.4.2.1.2
	if len(reg.bindings) == 0 {
		delete(sub.regs, reg.public)
		s.assign(sub, []string{reg.public}, cx.TimeoutDeregistration)
		s.reindex(sub)
		// We take the end of a registration by its expiry as a deregistration by
		// the network, an "internal event in the S-CSCF" (§5.4.1.5 NOTE 1): the
		// ASs get a third-party REGISTER as if the UE had sent an equivalent
		// REGISTER (§5.4.1.5), with expiration zero (§5.4.1.7 f)).
		go s.sendAS(s.notifyAS(sub, reg, reg.last, nil, cx.DeRegistrationType, 0, false))
	}
}

func (r *registration) lookup(uri string) *binding {
	for _, b := range r.bindings {
		if sip.EqualURIs(b.contact.URI, uri) {
			return b
		}
	}
	return nil
}

func (r *registration) remove(b *binding) {
	if b == nil {
		return
	}
	b.timer.Stop()
	for i, x := range r.bindings {
		if x == b {
			r.bindings = append(r.bindings[:i], r.bindings[i+1:]...)
			return
		}
	}
}

func (r *registration) stop() {
	for _, b := range r.bindings {
		b.timer.Stop()
	}
	r.bindings = nil
}

// contacts lists the bindings with the time left, and the ones in gone with
// expiration 0 (TS 24.229 §5.4.1.2.2F f), §5.4.1.4.1 step 10).
func (r *registration) contacts(now time.Time, gone []*binding) []string {
	var out []string
	with := func(b *binding, left int64) {
		a := b.contact
		a.Params = append(append(sip.Params{}, a.Params...), sip.Param{Name: "expires", Value: strconv.FormatInt(left, 10), HasValue: true})
		out = append(out, a.String())
	}
	for _, b := range r.bindings {
		with(b, int64(math.Ceil(b.expires.Sub(now).Seconds())))
	}
	for _, b := range gone {
		with(b, 0)
	}
	return out
}

// serviceRoute is our Service-Route entry for a new registration.
// TS 24.229 §5.4.1.2.2F c) A) — it marks requests as originating, and is
// different for each registration (NOTE 2: e.g. a URI parameter).
func (s *SCSCF) serviceRoute() string {
	u, _ := sip.ParseURI(s.cfg().Name)
	u.Params = append(u.Params, sip.Param{Name: "lr"}, sip.Param{Name: "orig", Value: sip.NewTag(), HasValue: true})
	return u.String()
}

// associated is the P-Associated-URI of TS 24.229 §5.4.1.2.2F b): the
// non-barred, non-wildcarded public identities of the implicit set, the
// default (the first the HSS gave) first, with their display names.
func associated(p *cx.Profile) []string {
	var out []string
	for _, sp := range p.Services {
		for _, id := range sp.Identities {
			if id.Barred || id.WildcardPSI != "" || id.WildcardIMPU != "" {
				continue
			}
			v := "<" + id.Identity + ">"
			if id.DisplayName != "" {
				v = quote(id.DisplayName) + " " + v
			}
			out = append(out, v)
		}
	}
	return out
}

// quote is an RFC 3261 §25.1 quoted-string.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// publicIdentity is the form of a public user identity on Cx: a SIP URI
// without port and parameters, or a global tel URI without visual separators.
func publicIdentity(u sip.URI) string {
	switch {
	case u.IsSIP() && u.HasUser:
		return "sip:" + u.User + "@" + u.Host
	case u.Scheme == "tel":
		num, _, _ := strings.Cut(u.Opaque, ";")
		// RFC 3966 §3 — visual-separator = "-" / "." / "(" / ")".
		num = strings.Map(func(r rune) rune {
			if strings.ContainsRune("-.()", r) {
				return -1
			}
			return r
		}, num)
		if len(num) < 2 || num[0] != '+' {
			return "" // OPEN: TS 23.003 §13.4 — as the I-CSCF: no Cx form for a local number.
		}
		return "tel:" + num
	}
	return ""
}
