// Package mgcf is the Media Gateway Control Function (TS 23.228 §4.6.4, TS
// 24.229 §5.5) for trunks that speak SIP-I: SIP with ISUP messages in it
// (ITU-T Q.1912.5 profile C). It joins a call in our network to one on a
// trunk, following TS 29.235 clause 7, which takes the mapping between SIP and
// ISUP from TS 29.163 §7.2.3. It is a B2BUA with rtpengine as the gateway.
//
// Our network to a trunk: from a BGCF, to the trunk with the longest matching
// number prefix. A trunk to our network: to the first I-CSCF that answers.
//
// ISUP over M3UA (TS 29.163 §7.2.2) has links to signalling gateways and keeps
// circuits, but has no calls yet: see Signalling.
//
// OPEN, not built:
//   - over circuits (ss7.go): continuity checks, ISUP messages without a
//     SIP mapping, hanging-context detection; MGCP is not planned: TS 29.163
//     and TS 29.332 use H.248 only;
//   - SIP-I over SCTP (TS 29.231 §5.18 requires it on Nc): UDP and TCP only;
//   - overlap signalling, number portability ("npdi", "rn"), carrier
//     selection, local and service numbers, the PSTN XML body: network
//     options of TS 29.163;
//   - diversion (TS 29.163 §7.4.6), connected number toward a trunk,
//     hold, conference and other supplementary services;
//   - messages that cross SIP-I unchanged (SUS, RES, FAC...: Q.1912.5
//     §5.4.3.2): taken and dropped, as nothing in the IMS matches them;
//   - our Contact is an address, not a GRUU (TS 24.229 §5.5.1);
//   - P-Charging-Vector "fe-identifier", Resource-Priority.
package mgcf

import (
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
	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sdp"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// Counters count requests outside a dialog.
type Counters struct {
	Requests atomic.Uint64
	Refused  atomic.Uint64
	BadISUP  atomic.Uint64 // ISUP bodies that could not be read
}

// MGCF is the role: the B2BUA's Handler and Maker.
type MGCF struct {
	Counters Counters

	set     atomic.Pointer[Settings]
	dns     resolve.DNS
	log     *slog.Logger
	rtp     *rtpengine.Client
	inside  *b2bua.Side
	outside *b2bua.Side
	engine  *b2bua.Engine

	mu     sync.Mutex
	trunks map[string]*TrunkStats
	pool   map[string]*TargetStats
}

// TrunkStats count one trunk's calls.
type TrunkStats struct {
	In, Out, Answered, Refused, Active uint64
	LastRefusal                        string
	LastRefusalAt                      time.Time
}

// TargetStats count one I-CSCF.
type TargetStats struct {
	Tried, Answered, Rejected, Failed uint64
}

// New creates the MGCF. rtp is nil when media does not use rtpengine.
func New(set Settings, dns resolve.DNS, rtp *rtpengine.Client, log *slog.Logger) (*MGCF, error) {
	if (rtp == nil) == set.Media {
		return nil, errors.New("mgcf: rtpengine must be given exactly when it is enabled")
	}
	x := &MGCF{dns: dns, log: log, rtp: rtp, trunks: map[string]*TrunkStats{}, pool: map[string]*TargetStats{}}
	if err := x.Apply(set); err != nil {
		return nil, err
	}
	return x, nil
}

// Apply puts new settings in use; calls in progress keep their trunk's.
func (x *MGCF) Apply(set Settings) error {
	if err := set.Validate(); err != nil {
		return err
	}
	if old := x.set.Load(); old != nil && old.Media != set.Media {
		return errors.New("rtpengine.enabled changes only at restart")
	}
	x.set.Store(&set)
	return nil
}

// Settings returns the settings in use.
func (x *MGCF) Settings() Settings { return *x.set.Load() }

// Attach joins the MGCF to its engine and the two sides.
func (x *MGCF) Attach(e *b2bua.Engine, inside, outside *b2bua.Side) {
	x.engine, x.inside, x.outside = e, inside, outside
}

// call is the state of one call (b2bua.Call.Data). But for the first group,
// it is used only from the call's goroutine.
type call struct {
	trunk  *Trunk
	set    *Settings
	out    bool   // from our network to the trunk
	number string // called, E.164 digits

	iam      *isup.Message // call from the trunk: the one received, or nil
	caller   caller
	media    *media
	icid     string // TS 24.229 §5.5.3.1.1, §5.5.3.1.2
	origIOI  string
	early    bool // the caller's P-Early-Media: supported
	sent     bool // the INVITE went to the other side
	acm      bool // an ACM went to the trunk
	inBand   bool // a CPG or ACM said "in-band information" to the trunk
	earlyOK  bool // early media was authorised toward the caller, reliably
	answered bool
	cause    uint8 // why the MGCF itself ends the call; 0 for other reasons
	t9       *time.Timer

	// The answer to the caller's offer. SDP stays away from the caller once
	// it has the answer for certain.
	answers map[string][]byte // by To tag of the other side
	shown   string            // the tag whose answer the caller saw
	settled bool              // seen in a reliable response
	taken   map[string]bool   // sides that answered reliably

	wait *waiting
}

// waiting is a call whose caller is not ready (wait.go).
type waiting struct {
	at      int // the audio stream
	codec   sdp.Format
	trunkAt netip.Addr
	offer   []byte // the caller's latest offer, one codec only
	place   netip.AddrPort
	version int
	ready   bool // the latest offer says the caller is
}

// Route implements b2bua.Handler.
func (x *MGCF) Route(r *b2bua.Incoming) b2bua.Decision {
	x.Counters.Requests.Add(1)
	set := x.set.Load()
	var d b2bua.Decision
	if r.Side == x.inside {
		d = x.toTrunk(set, r)
	} else {
		d = x.fromTrunk(set, r)
	}
	if d.Reject >= 300 {
		x.Counters.Refused.Add(1)
		x.log.Info("request refused", "side", r.Side.Name, "from", r.Src.Remote, "method", r.Msg.Method, "code", d.Reject, "why", d.Why)
	}
	return d
}

// other answers what is not an INVITE: the MGCF is the end of each side (TS
// 24.229 §5.5), so nothing else crosses outside a call.
func other(m *sip.Message) b2bua.Decision {
	if m.Method == "OPTIONS" {
		return b2bua.Decision{Reject: 200, Why: "OPTIONS to us"} // §5.5.6
	}
	return b2bua.Decision{Reject: 405, Why: "only INVITE and OPTIONS outside a dialog",
		Edit: func(out *sip.Message) { out.Add("Allow", "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, INFO, OPTIONS") }} // RFC 3261 §8.2.1
}

// toTrunk is TS 29.235 §7.2: an INVITE from our network.
func (x *MGCF) toTrunk(set *Settings, r *b2bua.Incoming) b2bua.Decision {
	m := r.Msg
	no := func(code int, why string) b2bua.Decision { return b2bua.Decision{Reject: code, Why: why} }
	if !within(set.Trusted, r.Src.Remote.Addr()) {
		return no(403, "inside source not in ims.trusted")
	}
	if m.Method != "INVITE" {
		return other(m)
	}
	// TS 29.163 table 10 — "Call is not routable": 480.
	num := global(m.RequestURI)
	if num == "" {
		return no(480, "the Request-URI is not a global number")
	}
	t := set.trunkFor(num)
	if t == nil {
		return no(480, "no trunk has a prefix of the number")
	}
	b, err := split(m)
	if err != nil {
		return no(400, "body: "+err.Error())
	}
	list, code, why := offered(b.sdp)
	if code != 0 {
		return no(code, why)
	}
	st := &call{trunk: t, set: set, out: true, number: num, caller: sipCaller(m), media: x.mediaFor(t),
		icid: param(m.Get("P-Charging-Vector"), "icid-value"), origIOI: param(m.Get("P-Charging-Vector"), "orig-ioi"),
		early: strings.Contains(strings.ToLower(m.Get("P-Early-Media")), "supported")}
	st.init()
	dests := x.resolve(t.URI)
	d := b2bua.Decision{Side: x.outside, Data: st, Targets: []b2bua.Target{{RequestURI: x.trunkURI(t, num), Dests: dests}}}
	// Also for a caller that is ready but requires preconditions: the answer
	// must have them, and the trunk's has not.
	if t.Wait && (!ready(list) || asks(list) && hasOption(m, "Require", "precondition")) && len(dests) > 0 &&
		(hasOption(m, "Supported", "100rel") || hasOption(m, "Require", "100rel")) {
		at := audio(list)
		codec, ok := choose(list[at], set.Codecs, t.Codecs)
		if !ok {
			return no(488, "no speech codec offered")
		}
		st.wait = &waiting{at: at, codec: codec, trunkAt: dests[0].Addr.Addr().Unmap()}
		d.Hold = &b2bua.Hold{First: x.holdFirst, Request: x.holdRequest}
	}
	x.count(t.Name, func(s *TrunkStats) { s.Out++; s.Active++ })
	return d
}

// offered checks the description of a new INVITE: TS 29.235 §7.2.3 "The MGCF
// may reject receipt of SIP INVITE without SDP offer", TS 29.163 §7.2.3.1.1
// only unsupported media types: 488.
func offered(desc []byte) ([]sdp.Media, int, string) {
	if desc == nil {
		return nil, 488, "INVITE without a session description"
	}
	list, err := sdp.Parse(desc)
	if err != nil {
		return nil, 400, "session description: " + err.Error()
	}
	if audio(list) < 0 {
		return nil, 488, "no audio offered"
	}
	return list, 0, ""
}

// fromTrunk is TS 29.235 §7.3: an INVITE from a trunk.
func (x *MGCF) fromTrunk(set *Settings, r *b2bua.Incoming) b2bua.Decision {
	m := r.Msg
	t := set.trunkAt(r.Src.Remote.Addr())
	if t == nil {
		return b2bua.Decision{Reject: 403, Why: "source is no configured trunk"}
	}
	if m.Method != "INVITE" {
		return other(m)
	}
	no := func(code int, why string) b2bua.Decision {
		x.count(t.Name, func(s *TrunkStats) { s.Refused++; s.LastRefusal, s.LastRefusalAt = why, time.Now() })
		// TS 29.235 §7.3.9.3 — an error to the trunk has a REL.
		return b2bua.Decision{Reject: code, Why: why, Edit: func(out *sip.Message) { x.addRelease(t, out, causeOf(code)) }}
	}
	b, err := split(m)
	if err != nil {
		return no(400, "body: "+err.Error())
	}
	msg := x.read(t, b)
	if msg != nil && msg.Type != isup.IAM {
		x.log.Warn("INVITE with an ISUP message that is no IAM", "trunk", t.Name, "type", msg.Type)
		msg = nil
	}
	// Q.1912.5 §5.4.2.1.1 — the Request-URI has precedence over the IAM,
	// which is asked when the URI has no global number (a trunk may write it
	// as dialled, with the nature of address in the IAM only).
	num := global(m.RequestURI)
	if num == "" && msg != nil {
		if v, ok := msg.Get(isup.CalledPartyNumber); ok {
			if n, err := isup.DecodeNumber(v); err == nil {
				num = globalDigits(n, set.CountryCode)
			}
		}
	}
	if num == "" {
		return no(484, "no global called number in the Request-URI or the IAM") // table 9, cause 28
	}
	if _, code, why := offered(b.sdp); code != 0 {
		return no(code, why)
	}
	st := &call{trunk: t, set: set, number: num, iam: msg, caller: isupCaller(sipCaller(m), msg, set.CountryCode),
		media: x.mediaFor(t), icid: sip.NewTag(), origIOI: set.IOI}
	st.init()
	var targets []b2bua.Target
	for _, u := range set.ICSCF {
		targets = append(targets, b2bua.Target{RequestURI: "tel:+" + num, Route: []string{"<" + u + ">"}, Dests: x.resolve(u), Wait: set.TargetTimeout})
	}
	x.count(t.Name, func(s *TrunkStats) { s.In++; s.Active++ })
	return b2bua.Decision{Side: x.inside, Data: st, Targets: targets, OneDialog: true, // TS 29.235 §7.3.9.2
		TryNext: func(code int) bool { return code == 408 || code == 500 || code == 504 },
		Tried:   func(i, code int) { x.tried(set.ICSCF[i], code) }}
}

// mediaFor is rtpengine for a call, or nil: none, or a trunk over circuits,
// whose media gateway is the IMS side's media end (TS 29.163 §9.2).
func (x *MGCF) mediaFor(t *Trunk) *media {
	if t.Circuits != "" {
		return nil
	}
	return newMedia(x.rtp)
}

func (st *call) init() { st.answers, st.taken = map[string][]byte{}, map[string]bool{} }

// read decodes the ISUP part of a message from a trunk.
func (x *MGCF) read(t *Trunk, b bodies) *isup.Message {
	if b.isup == nil {
		return nil
	}
	m, err := isup.Decode(t.Variant, b.isup)
	if err != nil {
		// Q.764 §2.9.5: a format error discards the message; SIP goes on.
		x.Counters.BadISUP.Add(1)
		x.log.Warn("ISUP message not read", "trunk", t.Name, "err", err)
		return nil
	}
	return m
}

// Relay implements b2bua.Handler.
func (x *MGCF) Relay(c *b2bua.Call, in, out *sip.Message, toward *b2bua.Leg) int {
	st, _ := c.Data.(*call)
	if st == nil {
		return 0
	}
	b, err := split(in)
	if err != nil {
		x.log.Warn("body not read", "trunk", st.trunk.Name, "err", err)
		if in.IsRequest() && in.Method != "ACK" {
			return 400
		}
		b = bodies{}
	}
	filter(out)
	toTrunk := toward.Side == x.outside
	var msg *isup.Message
	if !toTrunk {
		msg = x.read(st.trunk, b)
	}
	if in.IsRequest() {
		return x.relayRequest(c, st, b, msg, in, out, toward, toTrunk)
	}
	return x.relayResponse(c, st, b, msg, in, out, toward, toTrunk)
}

func (x *MGCF) relayRequest(c *b2bua.Call, st *call, b bodies, msg *isup.Message, in, out *sip.Message, toward *b2bua.Leg, toTrunk bool) int {
	first := out.Method == "INVITE" && !st.sent
	switch out.Method {
	case "REFER":
		return 403 // TS 29.163 §7.2.3.1.9a, the default
	case "INFO":
		if b.isup != nil {
			return 200 // Q.1912.5 §5.4.3.2: taken here, see the package comment
		}
		return 415 // TS 29.231 §5.5: no other use of INFO toward SIP-I
	case "INVITE", "UPDATE", "PRACK", "ACK":
	default:
		return 403 // local policy: subscriptions, messages... do not cross
	}
	desc := b.sdp
	if first && st.wait != nil {
		desc = st.wait.offer
	}
	if out.Method == "INVITE" && desc == nil {
		return 488 // TS 29.231 §5.7: an INVITE always has a description
	}
	if desc != nil {
		all := st.set.Codecs
		if toTrunk {
			all = st.trunk.Codecs
		}
		d, err := st.media.relay(in, desc, toTrunk, imsTag(in, toward, toTrunk), all)
		if err != nil {
			x.log.Error("media not handled", "trunk", st.trunk.Name, "err", err)
			if errors.Is(err, errDTLS) {
				return 488
			}
			return 500
		}
		desc = d
	}
	if !first {
		join(out, desc, nil, st.trunk.Variant)
		if !toTrunk {
			x.charge(st, out)
		}
		return 0
	}
	st.sent = true
	if toTrunk {
		return x.firstToTrunk(c, st, out, desc)
	}
	x.firstToIMS(c, st, out, desc)
	return 0
}

// firstToTrunk is the INVITE with an IAM: TS 29.235 §7.2.3, §7.2.8.
func (x *MGCF) firstToTrunk(c *b2bua.Call, st *call, out *sip.Message, desc []byte) int {
	mf, _ := strconv.Atoi(out.Get("Max-Forwards"))
	msg, err := iam(st.number, st.caller, st.set, st.trunk, mf)
	var raw []byte
	if err == nil {
		raw, err = isup.Encode(st.trunk.Variant, msg)
	}
	if err != nil {
		x.log.Error("IAM not made", "trunk", st.trunk.Name, "err", err)
		return 500
	}
	setURI(out, "To", x.trunkURI(st.trunk, st.number))
	st.caller.set(out, x.ourURI)
	out.Del("P-Early-Media")
	out.Add("P-Early-Media", "supported")
	option(out, "Supported", "100rel", true) // TS 29.231 §5.8
	if st.trunk.Wait {
		option(out, "Supported", "precondition", false)
		option(out, "Require", "precondition", false)
	} else if hasOption(out, "Require", "precondition") {
		// TS 29.235 §7.2.3 — "shall include the tag precondition in the
		// SUPPORTED header" (NOTE 2: a deviation from RFC 3312).
		option(out, "Require", "precondition", false)
		option(out, "Supported", "precondition", true)
	}
	join(out, desc, raw, st.trunk.Variant)
	x.noAnswer(c, st)
	return 0
}

// firstToIMS is the INVITE for a received IAM: TS 29.235 §7.3.10, TS 24.229
// §5.5.3.1.1.
func (x *MGCF) firstToIMS(c *b2bua.Call, st *call, out *sip.Message, desc []byte) {
	setURI(out, "To", "tel:+"+st.number)
	st.caller.set(out, func(d string) string { return "tel:+" + d })
	if st.caller.cpc != "" && st.caller.number != "" {
		out.Set("P-Asserted-Identity", "<tel:+"+st.caller.number+";cpc="+st.caller.cpc+">") // TS 29.163 annex C.2
	}
	option(out, "Supported", "100rel", true)
	option(out, "Require", "100rel", false)
	if hasOption(out, "Require", "precondition") {
		option(out, "Require", "precondition", false) // "not ... by using the Require header field"
		option(out, "Supported", "precondition", true)
	}
	out.Del("P-Early-Media")
	out.Add("P-Early-Media", "supported") // TS 29.163 §7.2.3.2.2.6
	// §7.2.3.2.2.5 — the communication service identifier of multimedia
	// telephony (TS 24.173 §5.1), in a trusted network P-Asserted-Service.
	out.Add("P-Asserted-Service", "urn:urn-7:3gpp-service.ims.icsi.mmtel")
	x.charge(st, out)
	join(out, desc, nil, st.trunk.Variant)
	// TS 29.163 table 19, Ti/w2: nothing heard in time gives an early ACM.
	c.After(st.set.AddressComplete, func() {
		if st.acm || st.answered {
			return
		}
		st.acm = true
		c.Provisional(183, func(r *sip.Message) { x.attach(st, r, nil, acm(0, false)) })
	})
}

// noAnswer (re)starts timer T9 (Q.764 §2.1.7, table A.1): cause 19. Local
// choice: it also runs before the ACM, so that a trunk that never answers does
// not keep the call; T7 and its 20-30 s belong to circuits (a later step).
func (x *MGCF) noAnswer(c *b2bua.Call, st *call) {
	if st.t9 != nil {
		st.t9.Stop()
	}
	st.t9 = c.After(st.set.Answer, func() {
		if !st.answered {
			st.cause = causeNoAnswer
			c.Release("no answer")
		}
	})
}

func (x *MGCF) relayResponse(c *b2bua.Call, st *call, b bodies, msg *isup.Message, in, out *sip.Message, toward *b2bua.Leg, toTrunk bool) int {
	_, method, _ := in.CSeq()
	first := method == "INVITE" && !st.answered
	code := in.StatusCode
	desc := b.sdp
	from := tagOf(in.Get("To"))
	if code >= 300 {
		desc = nil
		st.media.rejected(!toTrunk)
	}
	relayed := false
	if desc != nil && !(first && st.taken[from]) {
		d, err := st.media.relay(in, desc, toTrunk, imsTag(in, toward, toTrunk), nil)
		if err != nil {
			// A response cannot be refused: the call ends rather than show
			// one side the other's media address.
			x.log.Error("media not handled", "trunk", st.trunk.Name, "err", err)
			st.cause = causeInterworking
			c.Release("media not handled")
		}
		desc, relayed = d, err == nil
	}
	if !first {
		join(out, desc, nil, st.trunk.Variant)
		if !toTrunk {
			x.charge(st, out)
		}
		return 0
	}
	if relayed {
		st.answers[from] = desc
		st.taken[from] = hasOption(in, "Require", "100rel") && code < 200 || code >= 200
		if st.wait != nil {
			if p := placeOf(desc, st.wait.at); p != st.wait.place {
				// The caller sends to the address it was given before the
				// trunk was called. rtpengine must keep it.
				x.log.Error("rtpengine changed its address toward a waiting caller", "trunk", st.trunk.Name, "was", st.wait.place, "is", p)
				st.cause = causeInterworking
				c.Release("media address changed")
			}
		}
	}
	desc = st.answerFor(from, code, out.Get("RSeq") != "")
	if toTrunk {
		return x.firstAnswerToTrunk(st, in, out, desc)
	}
	return x.firstAnswerToIMS(c, st, in, out, desc, msg)
}

// answerFor is the description a response to the caller's INVITE carries: the
// answer of the first side that gave one (TS 29.235 §7.3.9.2), in every
// response until the caller has it for certain (RFC 3261 §13.2.1), or nil.
func (st *call) answerFor(from string, code int, reliable bool) []byte {
	if st.settled || code >= 300 {
		// OPEN: a second phone that answers with another description than
		// the one the trunk has needs a new offer to the trunk (§7.3.9.3
		// "should"); not sent.
		return nil
	}
	d := st.answers[from]
	if d == nil || code < 200 && st.shown != "" && st.shown != from {
		return nil
	}
	st.shown, st.settled = from, reliable || code >= 200
	return d
}

// firstAnswerToTrunk maps a response from the IMS: TS 29.163 §7.2.3.2.4 to
// §7.2.3.2.12.
func (x *MGCF) firstAnswerToTrunk(st *call, in, out *sip.Message, desc []byte) int {
	code := in.StatusCode
	switch {
	case code >= 300:
		cause, ok := released(in, nil)
		if !ok {
			cause = isup.Cause{Location: isup.LocationBeyondInterworking, Value: causeOf(code)}
		}
		switch {
		case cause.Value == 0: // table 18 NOTE 3: "not interworked"; the trunk still needs a REL
			cause.Value = causeInterworking
		case code < 400:
			setStatus(out, 480) // TS 29.235 §7.3.5
		default:
			setStatus(out, statusOf(cause)) // §7.3.2
		}
		x.attach(st, out, nil, rel(cause.Value))
		return 0
	case code >= 200:
		st.answered = true
		x.count(st.trunk.Name, func(s *TrunkStats) { s.Answered++ })
		msg := &isup.Message{Type: isup.ANM} // §7.2.3.2.8
		if !st.acm {
			if st.trunk.Variant == isup.ITU {
				msg.Type = isup.CON // §7.2.3.2.10, .11.1: "no indication"
			}
			// OPEN: ANSI ISUP has no CON in our sources: ANM alone.
			msg.Add(isup.BackwardCallIndicators, backward(0))
		}
		x.attach(st, out, desc, msg)
		return 0
	}
	early := authorised(in)
	var msg *isup.Message
	switch {
	case code == 180 && !st.acm:
		msg = acm(isup.SubscriberFree, false)
	case code == 180:
		msg = cpg(isup.EventAlerting, false)
	case code == 181 && !st.acm:
		msg = acm(0, early)
	case code == 181:
		msg = cpg(isup.EventProgress, early)
	case code == 183 && early && !st.acm:
		msg = acm(0, true)
	case code == 183 && early && !st.inBand:
		msg = cpg(isup.EventInBand, false)
	}
	if msg == nil {
		// TS 29.235 §7.2.2 — no mapping: not sent. One that must be reliable
		// goes on without ISUP, for its description.
		if out.Get("RSeq") == "" && st.shown == tagOf(in.Get("To")) && !st.settled && len(st.answers) == 1 {
			st.shown = "" // its description goes with the next response
		}
		x.attach(st, out, desc, nil)
		return b2bua.Drop
	}
	st.acm = true
	st.inBand = st.inBand || early && code != 180
	x.attach(st, out, desc, msg)
	return 0
}

// authorised: backward early media (RFC 5009 §8: "sendrecv" or "sendonly" in
// a response).
func authorised(m *sip.Message) bool {
	list, _ := m.List("P-Early-Media")
	for _, v := range list {
		for _, p := range strings.Split(v, ";") {
			p = strings.ToLower(strings.TrimSpace(p))
			if p == "sendrecv" || p == "sendonly" {
				return true
			}
		}
	}
	return false
}

// firstAnswerToIMS maps a response from the trunk: TS 29.163 §7.2.3.1.4 to
// §7.2.3.1.8. The SIP status is the trunk's own.
func (x *MGCF) firstAnswerToIMS(c *b2bua.Call, st *call, in, out *sip.Message, desc []byte, msg *isup.Message) int {
	code := in.StatusCode
	if code >= 300 {
		// TS 29.235 §7.2.2 — the cause in Reason, REL or table 18 sets the
		// code by table 9.
		cause, ok := released(in, msg)
		if !ok {
			cause = isup.Cause{Location: isup.LocationBeyondInterworking, Value: causeOf(code)}
		}
		if cause.Value != 0 {
			setStatus(out, statusOf(cause))
			setReason(out, cause.Value)
		}
		out.Del("Retry-After") // table 9 NOTE 3
		join(out, nil, nil, st.trunk.Variant)
		return 0
	}
	x.charge(st, out)
	join(out, desc, nil, st.trunk.Variant)
	if code >= 200 {
		st.answered = true
		st.t9.Stop()
		x.count(st.trunk.Name, func(s *TrunkStats) { s.Answered++ })
		connected(st, out, msg)
		return 0
	}
	x.noAnswer(c, st)
	reliable := out.Get("RSeq") != ""
	has := authorised(out)
	if !has && !st.earlyOK && (st.early || st.trunk.EarlyMedia) && (code == 180 || code == 183 && heardInBand(msg)) {
		out.Del("P-Early-Media")
		out.Add("P-Early-Media", "sendonly")
		has = true
	}
	if code == 183 && !has && desc == nil {
		return b2bua.Drop // no mapping: not sent (TS 29.235 §7.2.2)
	}
	st.earlyOK = st.earlyOK || has && reliable
	return 0
}

// connected is TS 24.229 §5.5.3.2.2: the 200 has a P-Asserted-Identity if the
// network told who answered.
func connected(st *call, out *sip.Message, msg *isup.Message) {
	if msg == nil || out.Get("P-Asserted-Identity") != "" {
		return
	}
	b, ok := msg.Get(isup.ConnectedNumber)
	if !ok {
		return
	}
	n, err := isup.DecodeNumber(b)
	if err != nil || n.Presentation == isup.AddressNotAvailable {
		return
	}
	if d := globalDigits(n, st.set.CountryCode); d != "" {
		out.Add("P-Asserted-Identity", "<tel:+"+d+">")
		if n.Presentation == isup.PresentationRestricted {
			out.Del("Privacy")
			out.Add("Privacy", "id")
		}
	}
}

// Made implements b2bua.Maker: what the engine sends by itself.
func (x *MGCF) Made(c *b2bua.Call, in, out *sip.Message, toward *b2bua.Leg) {
	st, _ := c.Data.(*call)
	if st == nil {
		return
	}
	toTrunk := toward.Side == x.outside
	var msg *isup.Message
	if in != nil && !toTrunk {
		if b, err := split(in); err == nil {
			msg = x.read(st.trunk, b)
		}
	}
	filter(out)
	join(out, nil, nil, st.trunk.Variant)
	cause, told := released(in, msg)
	if !told {
		cause.Value = st.cause
	}
	switch {
	case !out.IsRequest() && out.StatusCode < 300: // the 200 to a BYE
		if toTrunk {
			x.attach(st, out, nil, &isup.Message{Type: isup.RLC}) // Q.1912.5 §5.4.3.4
		} else {
			x.charge(st, out)
		}
	case !out.IsRequest():
		if toTrunk && in == nil { // not to its own CANCEL (table 18 NOTE 2)
			if cause.Value == 0 {
				cause.Value = causeOf(out.StatusCode)
			}
			x.addRelease(st.trunk, out, cause.Value)
		} else if !toTrunk && in == nil {
			setReason(out, cause.Value)
		}
	case out.Method == "CANCEL":
		// RFC 3261 §9.1 — a CANCEL has no body to speak of: the cause goes
		// in Reason. TS 29.231 §5.14: 31 when it is not known.
		if cause.Value == 0 && toTrunk {
			cause.Value = causeUnspecified
		}
		setReason(out, cause.Value)
	case out.Method == "BYE":
		if cause.Value == 0 {
			cause.Value = causeNormal // TS 29.163 table 8
			if in == nil {
				cause.Value = causeInterworking // table 10: SIP procedures released it
			}
		}
		setReason(out, cause.Value)
		if toTrunk {
			x.attach(st, out, nil, rel(cause.Value))
		} else {
			x.charge(st, out)
		}
	}
}

// attach sets the body of a message to the trunk.
func (x *MGCF) attach(st *call, out *sip.Message, desc []byte, msg *isup.Message) {
	var raw []byte
	if msg != nil {
		var err error
		if raw, err = isup.Encode(st.trunk.Variant, msg); err != nil {
			x.log.Error("ISUP message not made", "trunk", st.trunk.Name, "type", msg.Type, "err", err)
			raw = nil
		}
	}
	join(out, desc, raw, st.trunk.Variant)
}

// addRelease adds a REL and the Reason to an error response to a trunk.
func (x *MGCF) addRelease(t *Trunk, out *sip.Message, cause uint8) {
	if cause == 0 {
		cause = causeInterworking
	}
	raw, err := isup.Encode(t.Variant, rel(cause))
	if err != nil {
		return
	}
	setReason(out, cause)
	join(out, nil, raw, t.Variant)
}

// charge is the P-Charging-Vector of what goes into the IMS: TS 24.229
// §5.5.3.1.1 and §5.5.3.2.1 in a request (our "orig-ioi"), §5.5.3.1.2 and
// §5.5.3.2.2 in a response (the received "orig-ioi", our "term-ioi").
func (x *MGCF) charge(st *call, out *sip.Message) {
	out.Del("P-Charging-Vector")
	if st.icid == "" || out.Method == "ACK" {
		return // RFC 7315 §5.6: icid-value is required
	}
	v := "icid-value=" + st.icid
	if st.origIOI != "" {
		v += ";orig-ioi=" + st.origIOI
	}
	switch {
	case !out.IsRequest() && st.out:
		v += ";term-ioi=" + st.set.IOI
	case out.IsRequest() && !st.out:
	default:
		return
	}
	out.Add("P-Charging-Vector", v)
}

func param(v, name string) string {
	for _, p := range strings.Split(v, ";") {
		n, val, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(n, name) {
			return val
		}
	}
	return ""
}

// holdFirst answers the caller for the trunk: b2bua.Hold.First.
func (x *MGCF) holdFirst(c *b2bua.Call, req, out *sip.Message) int {
	st := c.Data.(*call)
	b, err := split(req)
	if err != nil {
		return 400
	}
	if code := x.standIn(st, req, out, b.sdp, false); code != 0 {
		return code
	}
	x.charge(st, out)
	st.settled = true
	x.noAnswer(c, st)
	return 0
}

// holdRequest is b2bua.Hold.Request: the caller's PRACK and UPDATE.
func (x *MGCF) holdRequest(c *b2bua.Call, req, out *sip.Message) (int, bool) {
	st := c.Data.(*call)
	b, err := split(req)
	if err != nil {
		return 400, false
	}
	x.charge(st, out)
	if b.sdp == nil {
		return 0, st.wait.ready
	}
	if code := x.standIn(st, req, out, b.sdp, true); code != 0 {
		return code, false
	}
	return 0, st.wait.ready
}

// standIn answers an offer of a waiting caller.
func (x *MGCF) standIn(st *call, req, out *sip.Message, offer []byte, again bool) int {
	w := st.wait
	list, err := sdp.Parse(offer)
	if err != nil || w.at >= len(list) || audio(list[w.at:w.at+1]) != 0 {
		return 488
	}
	if again {
		// The same codec, which may have another payload type now.
		found := false
		for _, f := range list[w.at].Formats() {
			if f.Same(w.codec) {
				w.codec, found = f, true
				break
			}
		}
		if !found {
			return 488
		}
	}
	mine, err := only(offer, w.at, w.codec)
	if err != nil {
		return 488
	}
	ans, err := st.media.stand(req, mine, stand(mine, w.at, w.trunkAt), tagOf(req.Get("From")), again)
	if err != nil {
		x.log.Error("media not handled", "trunk", st.trunk.Name, "err", err)
		return 500
	}
	w.version++
	w.offer, w.place, w.ready = mine, placeOf(ans, w.at), ready(list)
	out.Add("Require", "precondition") // TS 24.229 §5.5.5.1.2
	join(out, confirm(ans, w.at, list[w.at], w.version), nil, st.trunk.Variant)
	return 0
}

// Ended implements b2bua.Handler: the one end path of a call.
func (x *MGCF) Ended(c *b2bua.Call, why string) {
	st, _ := c.Data.(*call)
	if st == nil {
		return
	}
	if st.t9 != nil {
		st.t9.Stop()
	}
	st.media.end()
	x.count(st.trunk.Name, func(s *TrunkStats) {
		if s.Active > 0 {
			s.Active--
		}
	})
	x.log.Info("call ended", "trunk", st.trunk.Name, "to_trunk", st.out, "why", why)
}

// trunkURI is a number at the trunk (TS 29.163 table 10a: user=phone).
func (x *MGCF) trunkURI(t *Trunk, digits string) string { return numberAt(digits, t.URI) }

// ourURI is a number at our outside address, for who calls: the host part is
// ours to choose (TS 29.235 §7.2.8 NOTE).
func (x *MGCF) ourURI(digits string) string { return numberAt(digits, x.outside.Contact) }

func numberAt(digits, uri string) string {
	u, err := sip.ParseURI(uri)
	if err != nil {
		return "tel:+" + digits
	}
	host := u.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if u.Port != 0 {
		host += ":" + strconv.Itoa(u.Port)
	}
	return "sip:+" + digits + "@" + host + ";user=phone"
}

func (x *MGCF) count(name string, f func(*TrunkStats)) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.trunks[name] == nil {
		x.trunks[name] = &TrunkStats{}
	}
	f(x.trunks[name])
}

func (x *MGCF) tried(uri string, code int) {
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
	default:
		s.Rejected++
	}
}

// TrunkStats returns a copy of one trunk's counters.
func (x *MGCF) TrunkStats(name string) TrunkStats {
	x.mu.Lock()
	defer x.mu.Unlock()
	if s := x.trunks[name]; s != nil {
		return *s
	}
	return TrunkStats{}
}

// PoolStats returns a copy of one I-CSCF's counters.
func (x *MGCF) PoolStats(uri string) TargetStats {
	x.mu.Lock()
	defer x.mu.Unlock()
	if s := x.pool[uri]; s != nil {
		return *s
	}
	return TargetStats{}
}

// CallInfo is one call for the API.
type CallInfo struct {
	b2bua.Info
	Trunk     string
	FromTrunk bool
	call      *b2bua.Call
}

// Calls returns the calls in progress.
func (x *MGCF) Calls() []CallInfo {
	var out []CallInfo
	for _, c := range x.engine.Calls() {
		if st, _ := c.Data.(*call); st != nil {
			out = append(out, CallInfo{Info: c.Info(), Trunk: st.trunk.Name, FromTrunk: !st.out, call: c})
		}
	}
	return out
}

// ErrNoCall: no call has that id.
var ErrNoCall = errors.New("no such call")

// Release ends the call with that id from here.
func (x *MGCF) Release(id, why string) error {
	for _, c := range x.Calls() {
		if c.ID == id {
			c.call.After(0, func() {
				c.call.Data.(*call).cause = causeUnspecified
				c.call.Release(why)
			})
			return nil
		}
	}
	return ErrNoCall
}

func (x *MGCF) resolve(uri string) []transport.Dest {
	u, err := sip.ParseURI(uri)
	if err != nil {
		return nil
	}
	return x.Resolve(nil, u)
}

// Resolve implements b2bua.Config.Resolve (RFC 3263).
func (x *MGCF) Resolve(_ *b2bua.Side, u sip.URI) []transport.Dest {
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
