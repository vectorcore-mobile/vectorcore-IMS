package scscf

import (
	"strconv"
	"strings"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/diameter/codec"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// S-CSCF restoration: TS 23.380 §4; TS 24.229 §5.4.3.2 (504), §5.4.1.2.3A.
// The HSS keeps what we need to serve a registered user again (contact, Path,
// expiry, reg event subscriptions); nothing is kept on disk here (operator
// decision 2026-12-18). After a restart we hold nobody, and a user comes back
// with the first request that concerns it:
//
//   - to the user, or from an application server for the user: SAR
//     UNREGISTERED_USER, answered DIAMETER_ERROR_IN_ASSIGNMENT_TYPE with the
//     profile and the information (§4.3.2, §4.5.2; loadUnreg);
//   - from the user: SAR NO_ASSIGNMENT (§4.4.2; originating, subscribe), also
//     for a protected REGISTER (TS 29.228 §6.1.2.1 NOTE 6; protected).
//
// Afterwards the user is asked to register again (renew).
//
// Not yet:
//   - Multiple registrations (RFC 5626, "reg-id") are not supported, so
//     Multiple-Registration-Indication is never sent.
//   - Initial-CSeq-Sequence-Number and Call-ID are optional and for temporary
//     GRUUs (§4.6.2): not sent.
//   - Dialogs are not part of the information: sessions up at the restart are
//     no longer known here.
//   - Application servers get no third-party REGISTER for a restored
//     registration before the next REGISTER: its contents are not kept.

// imsXML is the MIME type of the IM CN subsystem XML body (TS 24.229 §7.6.1).
const imsXML = "application/3gpp-ims+xml"

// restorationInfo is the information to store for the user: the bindings of
// reg and the contacts being registered, with the subscriptions of the UE and
// its P-CSCF (§4.6.2 to §4.6.4). Caller holds sub.mu.
func (s *SCSCF) restorationInfo(sub *subscriber, reg *registration, contacts []contactReq, path []string) *cx.RestorationInfo {
	if !s.cfg().SCSCFRestoration {
		return nil
	}
	now := time.Now()
	i := &cx.RestorationInfo{Private: sub.private, Scheme: cx.AKAScheme}
	// A registration from another contact replaces everything (bind, step 4A).
	replaced := len(contacts) > 0 && sub.otherContact(contacts)
	var ue, pcscf *cx.RestoredSubscription
	if !replaced {
		// The latest of each. A private identity has one phone here (no
		// multiple registrations), so they go with each of its contacts.
		for _, w := range sub.watches {
			switch {
			case w.fromAS:
			case w.pcscf:
				pcscf = w.stored()
			default:
				ue = w.stored()
			}
		}
	}
	add := func(contact sip.NameAddr, path []string, expires time.Time) {
		i.Contacts = append(i.Contacts, cx.RestoredContact{Path: strings.Join(path, ", "), Contact: contact.String(), UE: ue, PCSCF: pcscf})
		if expires.After(i.Expires) {
			i.Expires = expires
		}
	}
	if reg != nil && !replaced {
		for _, b := range reg.bindings {
			again := false
			for _, c := range contacts {
				again = again || sip.EqualURIs(c.addr.URI, b.contact.URI)
			}
			if !again {
				add(b.contact, b.path, b.expires)
			}
		}
	}
	for _, c := range contacts {
		if c.expires > 0 {
			add(c.addr, path, now.Add(min(c.expires, s.cfg().MaxExpires)))
		}
	}
	if len(i.Contacts) == 0 {
		return nil
	}
	return i
}

// stored is the subscription as kept in the HSS: From and To as in the
// subscriber's requests, with both tags of the dialog (§4.6.3, §4.6.4).
func (w *watch) stored() *cx.RestoredSubscription {
	return &cx.RestoredSubscription{CallID: w.callID, From: "<" + w.fromURI + ">;tag=" + w.remoteTag,
		To: w.localFrom(), RecordRoute: strings.Join(w.routes, ", "), Contact: "<" + w.target + ">"}
}

// storeWatch tells the HSS of a new or changed subscription (§4.6.3, §4.6.4).
// Caller holds sub.mu.
func (s *SCSCF) storeWatch(w *watch) {
	if !s.cfg().SCSCFRestoration || w.fromAS {
		return
	}
	// The information is the private identity's, in one piece; any of its
	// registrations carries it.
	for _, reg := range w.sub.regs {
		if len(reg.bindings) > 0 {
			go s.reassign(w.sub, reg)
			return
		}
	}
}

// restoreFrom rebuilds the registrations in an SAA that concerns the public
// identity c. own is our Service-Route entry the user's request came with, ""
// for none. held is a subscriber the caller has locked, or nil. It reports
// whether a user with c is now registered here, and whether a registration
// had run out.
func (s *SCSCF) restoreFrom(a cx.AssignAnswer, c, own string, held *subscriber) (ok, expired bool) {
	if len(a.Info) == 0 {
		return false, false
	}
	profile, err := cx.ParseProfile(a.UserData)
	var services []service
	if err == nil {
		services, err = compile(profile)
	}
	if err != nil {
		s.log.Warn("registration not restored: the profile from the HSS is unusable", "public", c, "error", err)
		return false, false
	}
	if !(&registration{services: services}).holds([]string{c}) {
		s.log.Warn("registration not restored: the profile from the HSS does not hold the identity", "public", c)
		return false, false
	}
	for n := range a.Info {
		i := &a.Info[n]
		if !i.Expires.IsZero() && !i.Expires.After(time.Now()) {
			// §4.3.2 — "the value is in the past": TS 23.228 §5.3.2.1, the
			// registration timed out; the HSS is told (step 3).
			expired = true
			s.log.Info("registration in the HSS has run out", "public", c, "private", i.Private, "expired", i.Expires)
			q := cx.AssignRequest{Public: []string{c}, Private: i.Private, ServerName: s.cfg().Name,
				Type: cx.TimeoutDeregistration, HaveData: true, HSS: a.HSS}
			if r, err := s.hss.ServerAssignment(q); err != nil || !r.Result.Success() {
				s.log.Warn("SAR failed", "type", q.Type, "public", c, "result", r.Result.String(), "error", err)
			}
			continue
		}
		route := ""
		if len(a.Info) == 1 {
			route = own // of several users, whose it is cannot be told
		}
		one := func(sub *subscriber) bool { return s.restoreOne(sub, i, c, route, a.HSS, profile, services) }
		switch {
		case held == nil:
			sub := s.subscriber(i.Private)
			ok = one(sub) || ok
			s.release(sub)
		case held.private == i.Private:
			ok = one(held) || ok
		default:
			// Another user sharing the identity; never two locks at once.
			go func() {
				sub := s.subscriber(i.Private)
				defer s.release(sub)
				one(sub)
			}()
		}
	}
	return ok, expired
}

// restoreOne rebuilds one private identity's registration. Caller holds sub.mu.
func (s *SCSCF) restoreOne(sub *subscriber, i *cx.RestorationInfo, c, own, hss string, profile *cx.Profile, services []service) bool {
	for _, r := range sub.regs {
		if len(r.bindings) > 0 && r.holds([]string{c}) {
			return true // registered or restored meanwhile
		}
	}
	// The registered identity is not part of the information; any of the
	// implicit set names the registration until the UE registers (named).
	reg := &registration{public: c, profile: profile, associated: associated(profile), services: services,
		route: own, as: map[string]*asLink{}, restored: true}
	if reg.route == "" {
		reg.route = s.serviceRoute()
	}
	expires := i.Expires
	if expires.IsZero() {
		// OPEN: TS 23.380 §4.6.2 — the expiration time is optional, and no
		// clause says how long a registration restored without it lasts. The
		// longest we could have given.
		expires = time.Now().Add(s.cfg().MaxExpires)
	}
	for _, x := range i.Contacts {
		m := &sip.Message{}
		m.Add("Contact", x.Contact)
		if x.Path != "" {
			m.Add("Path", x.Path)
		}
		contacts, err1 := m.List("Contact")
		path, err2 := m.List("Path")
		if err1 != nil || err2 != nil {
			continue
		}
		for _, v := range contacts {
			n, err := sip.ParseNameAddr(v)
			if err != nil || reg.lookup(n.URI) != nil {
				continue
			}
			if u, err := sip.ParseURI(n.URI); err != nil || !u.IsSIP() {
				continue
			}
			n.Params.Del("expires")
			b := &binding{contact: n, path: path, q: 1, expires: expires, event: "registered"}
			if v, ok := n.Params.Get("q"); ok {
				if q, err := strconv.ParseFloat(v, 64); err == nil && q >= 0 && q <= 1 {
					b.q = q
				}
			}
			b.timer = time.AfterFunc(time.Until(expires), func() { s.expire(sub, reg, b) })
			reg.bindings = append(reg.bindings, b)
		}
	}
	if len(reg.bindings) == 0 {
		s.log.Warn("registration not restored: no usable contact from the HSS", "public", c, "private", i.Private)
		return false
	}
	sub.hss = hss
	sub.regs[c] = reg
	for _, x := range i.Contacts {
		s.restoreWatch(sub, x.UE, false)
		s.restoreWatch(sub, x.PCSCF, true)
	}
	var ids []string
	for _, sv := range services {
		for _, id := range sv.ids {
			ids = append(ids, id.Identity)
		}
	}
	s.dropUnregistered("", ids)
	s.reindex(sub)
	s.publish(sub) // others sharing the identity are told by renew
	s.Counters.Restored.Add(1)
	s.log.Info("registration restored from the HSS", "public", c, "private", i.Private, "contacts", len(reg.bindings),
		"expires", expires, "subscriptions", len(sub.watches))
	// §4.3.2, §4.4.2 — "at anytime after normal processing of the ...
	// request": after the time a transaction may take (64*T1, RFC 3261
	// §17.1.2.2 timer F).
	time.AfterFunc(64*s.cfg().Timers.T1, func() { s.renew(sub, reg) })
	return true
}

// restoreWatch rebuilds a reg event subscription. Caller holds sub.mu.
func (s *SCSCF) restoreWatch(sub *subscriber, x *cx.RestoredSubscription, pcscf bool) {
	if x == nil {
		return
	}
	for _, w := range sub.watches {
		if w.callID == x.CallID {
			return
		}
	}
	from, err1 := sip.ParseNameAddr(x.From)
	to, err2 := sip.ParseNameAddr(x.To)
	contact, err3 := sip.ParseNameAddr(x.Contact)
	if err1 != nil || err2 != nil || err3 != nil || from.Tag() == "" || to.Tag() == "" {
		s.log.Warn("reg-event subscription not restored: unusable information", "private", sub.private)
		return
	}
	// §4.6.3 — "a sufficiently large Cseq value": the time in seconds, above
	// any count of NOTIFYs and higher after each restart; below 2**31 (RFC
	// 3261 §8.1.1.5). The same for the document version, which must grow too
	// (RFC 3680 §5.1).
	seq := uint32(time.Now().Unix() & (1<<31 - 1))
	w := &watch{sub: sub, token: strings.ToLower(sip.NewTag()), callID: x.CallID, localTag: to.Tag(), remoteTag: from.Tag(),
		fromURI: from.URI, toURI: to.URI, target: contact.URI, localSeq: seq, version: seq, event: "reg", pcscf: pcscf}
	if x.RecordRoute != "" {
		m := &sip.Message{}
		m.Add("Record-Route", x.RecordRoute)
		w.routes, _ = m.List("Record-Route")
	}
	// The information has no duration of the subscription. Ours ends with the
	// registration, or at the longest we give; the next NOTIFY tells the
	// subscriber (RFC 6665 §4.1.2.4, "expires" of Subscription-State).
	s.keep(w, s.cfg().RegEventMaxExpires)
}

// renew asks a restored user to register again: TS 23.380 §4.3.2, §4.4.2 —
// a NOTIFY to the UE "to trigger a new registration" and one to the P-CSCF
// "to update the registration information".
//
// TS 23.380 names no event. "shortened" (TS 24.229 §5.4.1.6, network-initiated
// reauthentication; its NOTE 1: "one or more error conditions in the S-CSCF")
// makes the UE reregister (§5.1.1.5A) and leaves its calls up; "deactivated"
// would end the registration first. As §5.4.1.6 asks, the registration is
// shortened to an operator defined time.
func (s *SCSCF) renew(sub *subscriber, reg *registration) {
	sub.mu.Lock()
	defer s.release(sub)
	if sub.gone || sub.regs[reg.public] != reg || !reg.restored {
		return // ended, or registered again meanwhile
	}
	told := false
	for _, w := range sub.watches {
		told = told || !w.fromAS && !w.pcscf
	}
	if told {
		life := s.cfg().RestoredExpires
		for _, b := range reg.bindings {
			if time.Until(b.expires) <= life {
				continue
			}
			b.expires, b.event = time.Now().Add(life), "shortened"
			b.timer.Stop()
			b.timer = time.AfterFunc(life, func() { s.expire(sub, reg, b) })
		}
		s.log.Info("restored user asked to register again", "public", reg.public, "expires", secs(life))
	}
	s.notifyAll(sub, nil)
}

// named gives a restored registration the identity the UE registers with,
// when that is one of its implicit set. Caller holds sub.mu.
func (sub *subscriber) named(public string) {
	if sub.regs[public] != nil {
		return
	}
	for p, r := range sub.regs {
		if r.restored && r.holds([]string{public}) {
			delete(sub.regs, p)
			r.public = public
			sub.regs[public] = r
			return
		}
	}
}

// askNoAssignment is the SAR after a restart for a request of the user itself.
func (s *SCSCF) askNoAssignment(c, private string) (cx.AssignAnswer, error) {
	return s.hss.ServerAssignment(cx.AssignRequest{Public: []string{c}, Private: private, ServerName: s.cfg().Name,
		Type: cx.NoAssignment, IMSRestoration: true})
}

// restoreUser restores a user for a SUBSCRIBE; it reports success.
func (s *SCSCF) restoreUser(c string) bool {
	if !s.cfg().SCSCFRestoration || c == "" || s.heldUnregistered(c) {
		return false
	}
	a, err := s.askNoAssignment(c, "")
	if err != nil || !a.Result.Success() {
		s.log.Info("user not restored from the HSS", "public", c, "result", a.Result.String(), "error", err)
		return false
	}
	ok, _ := s.restoreFrom(a, c, "", nil)
	return ok
}

// heldUnregistered reports a user known here to be unregistered.
func (s *SCSCF) heldUnregistered(c string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.unreg[c]
	return u != nil && !u.gone && u.services != nil
}

// originatingUnknown is TS 23.380 §4.4.2 and TS 24.229 §5.4.3.2 for a request
// from a user we do not hold, which came through our Service-Route own: we
// "lost all user data". It returns the served user, or the answer.
func (s *SCSCF) originatingUnknown(m *sip.Message, own string) (served, *proxy.Decision) {
	refuse := func(code int, why string) (served, *proxy.Decision) {
		return served{}, &proxy.Decision{Reject: code, Why: why}
	}
	const unknown = "P-Asserted-Identity is not a registered user"
	list, _ := m.List("P-Asserted-Identity")
	c := ""
	for _, v := range list {
		if n, err := sip.ParseNameAddr(v); err == nil && c == "" {
			c = canonical(n.URI)
		}
	}
	s.mu.Lock()
	held := s.routes[routeToken(own)] != ""
	s.mu.Unlock()
	if !s.cfg().SCSCFRestoration || c == "" || held || s.heldUnregistered(c) {
		// held: the registration the request came through is here, so nothing
		// was lost; the identity is not its user's.
		return refuse(403, unknown)
	}
	a, err := s.askNoAssignment(c, "")
	switch {
	case err != nil:
		// OPEN: no clause gives the response when the HSS does not answer; 480
		// as for a terminating request (unregistered.go).
		return refuse(480, "user not registered here; HSS did not answer the SAR")
	// TS 29.228 §6.1.2.1, NO_ASSIGNMENT — another S-CSCF, or none, is assigned.
	case !a.Result.Experimental && a.Result.Code == codec.DiameterUnableToComply && !strings.HasPrefix(strings.ToLower(m.RequestURI), "urn:service:sos"):
		d := s.registerAgain(own)
		return served{}, &d
	case !a.Result.Success():
		return refuse(403, unknown+"; HSS refused the SAR: "+a.Result.String())
	}
	if ok, _ := s.restoreFrom(a, c, own, nil); ok {
		v, d := s.servedFromPAI(m, own)
		if d == nil && v.sub == nil {
			return refuse(403, unknown)
		}
		return v, d
	}
	if len(a.Info) > 0 {
		return refuse(403, unknown+"; the registration has run out or cannot be restored")
	}
	// The profile but no information. TS 23.380 §4.4.2 — with the profile "the
	// S-CSCF shall continue the originating service as normal".
	// OPEN: the SAA does not tell whether the user is registered, and
	// VectorCore HSS 1d9313e answers so also for one with no S-CSCF assigned
	// (TS 29.228 §6.1.2.1 has DIAMETER_UNABLE_TO_COMPLY when the S-CSCF "is not
	// the same as the assigned"). A deregistered user must not be served, so
	// the UE is told to register again.
	d := s.registerAgain(own)
	return served{}, &d
}

// registerAgain is the "specific error response" of TS 23.380 §4.4.2. TS
// 24.229 §5.4.3.2 — 504 with a P-Asserted-Identity of our SIP URI in the
// Service-Route given at registration, and the XML body of §7.6 with
// "restoration" and "initial-registration".
func (s *SCSCF) registerAgain(own string) proxy.Decision {
	return proxy.Decision{Reject: 504, Why: "the HSS has another S-CSCF, or none, for the user; it is told to register again",
		OnResponse: func(r *sip.Message, local bool) {
			if !local || r.StatusCode != 504 {
				return
			}
			r.Set("P-Asserted-Identity", "<"+own+">")
			r.Set("Content-Type", imsXML)
			r.Body = []byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\r\n" +
				`<ims-3gpp version="1"><alternative-service><type>restoration</type>` +
				`<reason>Please register again</reason><action>initial-registration</action></alternative-service></ims-3gpp>`)
		}}
}
