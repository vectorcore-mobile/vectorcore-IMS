// Package rx is the AF side of the Diameter Rx application (TS 29.214): it
// builds and reads its messages and follows one session. What the session is
// for is the caller's business.
package rx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/diameter/codec"
)

// AppID is the Rx application (TS 29.214 §5.1).
const AppID uint32 = 16777236

// Command codes, TS 29.214 §5.6.
const (
	cmdRA uint32 = 258
	cmdAA uint32 = 265
	cmdAS uint32 = 274
	cmdST uint32 = 275
)

// AVP codes: TS 29.214 §5.3; RFC 6733 §4.5; RFC 7155 §4.2.5, §4.4.10.5; RFC 8506 §8;
// TS 29.229 §6.3.29-31.
const (
	avpFramedIPAddress  uint32 = 8
	avpCalledStation    uint32 = 30 // RFC 7155 §4.2.5 Called-Station-Id, UTF8String
	avpRxRequestType    uint32 = 533
	avpSupportedFeat    uint32 = 628
	avpFeatureListID    uint32 = 629
	avpFeatureList      uint32 = 630
	avpFramedIPv6Prefix uint32 = 97
	avpTerminationCause uint32 = 295
	avpSubscriptionID   uint32 = 443
	avpSubscriptionData uint32 = 444
	avpSubscriptionType uint32 = 450
	avpAbortCause       uint32 = 500
	avpAFApplicationID  uint32 = 504
	avpFlowDescription  uint32 = 507
	avpFlowNumber       uint32 = 509
	avpFlows            uint32 = 510
	avpFlowStatus       uint32 = 511
	avpFlowUsage        uint32 = 512
	avpSpecificAction   uint32 = 513
	avpMaxBandwidthDL   uint32 = 515
	avpMaxBandwidthUL   uint32 = 516
	avpMediaComponent   uint32 = 517
	avpMediaNumber      uint32 = 518
	avpMediaSub         uint32 = 519
	avpMediaType        uint32 = 520
	avpRRBandwidth      uint32 = 521
	avpRSBandwidth      uint32 = 522
	avpSIPForking       uint32 = 523
	avpCodecData        uint32 = 524
	avpServiceInfo      uint32 = 527
	avpServiceURN       uint32 = 525
	avpMediaStatus      uint32 = 549
)

const (
	// RFC 6733 §8.15.
	terminationLogout uint32 = 1
	// RFC 6733 §7.1.5.
	resultUnknownSession uint32 = 5002
	// RFC 8506 §8.47 — END_USER_SIP_URI, END_USER_IMSI.
	subscriptionSIPURI uint32 = 2
	subscriptionIMSI   uint32 = 1
	// TS 29.214 §5.3.31 — PCSCF_RESTORATION.
	requestRestoration uint32 = 2
	// TS 29.214 table 5.4.1.2 — Feature-List-ID 2, bit 0: PCSCF-Restoration-Enhancement.
	featureListRestoration uint32 = 2
	featureRestoration     uint32 = 1 << 0
	// TS 29.214 table 5.4.1.1 — Feature-List-ID 1, bit 0: Rel8.
	featureListBase uint32 = 1
	featureRel8     uint32 = 1 << 0
	// TS 29.214 §5.3.22 — SEVERAL_DIALOGUES.
	severalDialogues uint32 = 1
	// TS 29.214 §5.3.12 — RTCP, AF_SIGNALLING.
	flowUsageRTCP         uint32 = 1
	flowUsageAFSignalling uint32 = 2
	// TS 29.214 §5.3.25 — FINAL_SERVICE_INFORMATION.
	finalServiceInfo uint32 = 0
)

// Specific-Action values, TS 29.214 §5.3.13.
const (
	LossOfBearer    uint32 = 2
	ReleaseOfBearer uint32 = 4
	// FailedResources is INDICATION_OF_FAILED_RESOURCES_ALLOCATION. It needs the
	// Rel8 feature.
	FailedResources uint32 = 9
)

// Media-Component-Status values, TS 29.214 §5.3.48.
const (
	RulesActive   uint32 = 0
	RulesInactive uint32 = 1
)

// Abort-Cause values, TS 29.214 §5.3.1.
const (
	BearerReleased              uint32 = 0
	InsufficientBearerResources uint32 = 2
)

// FlowStatus values, TS 29.214 §5.3.11.
const (
	EnabledUplink   uint32 = 0
	EnabledDownlink uint32 = 1
	Enabled         uint32 = 2
	Disabled        uint32 = 3
	Removed         uint32 = 4
)

// Flow is one Media-Sub-Component.
type Flow struct {
	Number       uint32
	Descriptions []string // IPFilterRule, one for each direction
	RTCP         bool
}

// Media is one Media-Component-Description. Zero bandwidth pointers are left out.
type Media struct {
	Number    uint32
	Type      uint32
	Status    uint32
	MaxUL     *uint32
	MaxDL     *uint32
	RR, RS    *uint32
	CodecData []string // at most two
	Flows     []Flow
}

// Request is the content of one AA-Request.
type Request struct {
	UE      netip.Addr
	SIPURI  string // Subscription-Id, or ""
	AppID   string // AF-Application-Identifier, or ""
	Media   []Media
	Several bool // SIP-Forking-Indication
	// Signalling asks for news about the signalling path; with UE only.
	Signalling bool
	// ServiceURN is the service of an emergency call, such as "sos" or
	// "sos.police", or "" (TS 29.214 A.1, §5.3.23).
	ServiceURN string
	// Events are the Specific-Actions to be told about for the whole session.
	// They are sent until the server has accepted the session, not later.
	Events []uint32
}

// Event is what the server reports in a RAR.
type Event struct {
	Actions []uint32 // Specific-Action
	Flows   []AffectedFlows
}

// AffectedFlows is one Flows AVP (TS 29.214 §5.3.10).
type AffectedFlows struct {
	Media   uint32   // Media-Component-Number
	Numbers []uint32 // Flow-Number; none means all flows of the component
	Status  *uint32  // Media-Component-Status, or nil when not sent
}

// Sender sends a request and waits for its answer; diameter.Pool is one.
type Sender interface {
	Request(ctx context.Context, m *codec.Message) (*codec.Message, error)
}

// Config holds the settings. Every field is required.
type Config struct {
	LocalFQDN, LocalRealm, DestinationRealm string
	AnswerTimeout                           time.Duration
	// A Session-Termination that gets no final answer is sent again every
	// RetryInterval, for at most RetryFor. RetryFor 0 never sends it again.
	RetryInterval, RetryFor time.Duration
}

// Validate reports every problem at once.
func (c Config) Validate() error {
	var errs []error
	if c.LocalFQDN == "" || c.LocalRealm == "" || c.DestinationRealm == "" {
		errs = append(errs, errors.New("local and destination names are required"))
	}
	if c.AnswerTimeout <= 0 {
		errs = append(errs, errors.New("answer timeout must be positive"))
	}
	if c.RetryFor < 0 || c.RetryFor > 0 && c.RetryInterval <= 0 {
		errs = append(errs, errors.New("retry time must not be negative, and the retry interval must be positive when it is set"))
	}
	return errors.Join(errs...)
}

// Refused means that the server said no.
type Refused struct{ Code uint32 }

func (r *Refused) Error() string { return fmt.Sprintf("rx: refused with %d", r.Code) }

// ErrNoAnswer means that no server gave a decision: none was connected, it did
// not answer in time, or the request was not delivered.
var ErrNoAnswer = errors.New("rx: no answer")

// ErrEnded means that the session has already ended.
var ErrEnded = errors.New("rx: session ended")

// Counters are totals since start.
type Counters struct {
	Requests, Refused, NoAnswer, Aborts, TerminateFailed atomic.Uint64
	// Restores counts restoration requests; RestoreFailed those with no
	// success answer; RestoreUnsupported those whose answer did not show the
	// PCSCF-Restoration-Enhancement feature.
	Restores, RestoreFailed, RestoreUnsupported atomic.Uint64
}

// Client opens sessions and answers requests from the server.
type Client struct {
	Counters
	cfg  Config
	send Sender
	log  *slog.Logger

	mu       sync.Mutex
	sessions map[string]*Session
	ending   sync.WaitGroup
}

// New creates a Client. Attach must be called before the first session.
func New(cfg Config, log *slog.Logger) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("rx: %w", err)
	}
	return &Client{cfg: cfg, log: log, sessions: map[string]*Session{}}, nil
}

// Attach sets the way to the server.
func (c *Client) Attach(s Sender) { c.send = s }

// Open returns the number of sessions the server may know.
func (c *Client) Open() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sessions)
}

// Wait waits until every ended session is closed at the server, or ctx ends.
func (c *Client) Wait(ctx context.Context) {
	done := make(chan struct{})
	go func() { c.ending.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Session is one Rx session.
type Session struct {
	c       *Client
	id      string
	aborted func(cause uint32)
	event   func(Event)

	// mu is held while a request waits for its answer.
	// TS 29.214 §4.4.2, §4.4.4 — the next one is sent only after that.
	mu     sync.Mutex
	opened bool   // the server may know the session
	last   string // what the server has accepted
	host   string // the server that answered

	state sync.Mutex
	ended bool
}

// NewSession creates a session; nothing is sent yet. aborted is called when the
// server aborts it.
func (c *Client) NewSession(aborted func(cause uint32)) *Session {
	return &Session{c: c, id: codec.NewSessionID(c.cfg.LocalFQDN), aborted: aborted}
}

// OnEvent sets what is called when the server reports events (RAR). It must be
// called before the first request.
func (s *Session) OnEvent(f func(Event)) { s.event = f }

func (s *Session) isEnded() bool {
	s.state.Lock()
	defer s.state.Unlock()
	return s.ended
}

func u32(code, vendor, v uint32) *codec.AVP {
	return codec.NewUint32(code, vendor, codec.FlagMandatory, v)
}
func str(code, vendor uint32, v string) *codec.AVP {
	return codec.NewString(code, vendor, codec.FlagMandatory, v)
}
func group(code, vendor uint32, list []*codec.AVP) *codec.AVP {
	a, _ := codec.NewGrouped(code, vendor, codec.FlagMandatory, list) // Encode has no error cases
	return a
}

// gpp is the vendor of the Rx AVPs (TS 29.214 §5.3.0).
const gpp = codec.Vendor3GPP

func (s *Session) base(cmd uint32) *codec.Builder {
	// RFC 6733 §8.1, TS 29.214 §5.6.1 — Session-Id comes first.
	b := codec.NewRequest(cmd, AppID).Add(
		str(codec.CodeSessionID, 0, s.id),
		u32(codec.CodeAuthApplicationID, 0, AppID),
		str(codec.CodeOriginHost, 0, s.c.cfg.LocalFQDN),
		str(codec.CodeOriginRealm, 0, s.c.cfg.LocalRealm),
		str(codec.CodeDestinationRealm, 0, s.c.cfg.DestinationRealm))
	if s.host != "" {
		// RFC 6733 §6.1.1 — later requests name the server that has the session.
		b.Add(str(codec.CodeDestinationHost, 0, s.host))
	}
	return b
}

func optional(list []*codec.AVP, code uint32, v *uint32) []*codec.AVP {
	if v != nil {
		list = append(list, u32(code, gpp, *v))
	}
	return list
}

// avps encodes one Media-Component-Description (TS 29.214 §5.3.16, §5.3.18).
func (m Media) avps() *codec.AVP {
	list := []*codec.AVP{u32(avpMediaNumber, gpp, m.Number)}
	for _, f := range m.Flows {
		sub := []*codec.AVP{u32(avpFlowNumber, gpp, f.Number)}
		for _, d := range f.Descriptions {
			sub = append(sub, str(avpFlowDescription, gpp, d))
		}
		if f.RTCP {
			sub = append(sub, u32(avpFlowUsage, gpp, flowUsageRTCP))
		}
		list = append(list, group(avpMediaSub, gpp, sub))
	}
	list = append(list, u32(avpMediaType, gpp, m.Type))
	list = optional(list, avpMaxBandwidthUL, m.MaxUL)
	list = optional(list, avpMaxBandwidthDL, m.MaxDL)
	list = append(list, u32(avpFlowStatus, gpp, m.Status))
	list = optional(list, avpRSBandwidth, m.RS)
	list = optional(list, avpRRBandwidth, m.RR)
	for _, d := range m.CodecData {
		list = append(list, str(avpCodecData, gpp, d))
	}
	return group(avpMediaComponent, gpp, list)
}

// signallingAVPs is TS 29.214 §4.4.5: nothing else is used in the component.
// §5.6.1 — Specific-Action comes as often as needed.
func signallingAVPs() []*codec.AVP {
	sub := group(avpMediaSub, gpp, []*codec.AVP{u32(avpFlowNumber, gpp, 0), u32(avpFlowUsage, gpp, flowUsageAFSignalling)})
	return []*codec.AVP{
		group(avpMediaComponent, gpp, []*codec.AVP{u32(avpMediaNumber, gpp, 0), sub}),
		u32(avpSpecificAction, gpp, LossOfBearer),
		u32(avpSpecificAction, gpp, ReleaseOfBearer),
	}
}

func (r Request) serviceAVPs() []*codec.AVP {
	var list []*codec.AVP
	if r.AppID != "" {
		list = append(list, str(avpAFApplicationID, gpp, r.AppID))
	}
	for _, m := range r.Media {
		list = append(list, m.avps())
	}
	list = append(list, u32(avpServiceInfo, gpp, finalServiceInfo))
	if r.Several {
		list = append(list, u32(avpSIPForking, gpp, severalDialogues))
	}
	if r.SIPURI != "" {
		list = append(list, group(avpSubscriptionID, 0, []*codec.AVP{
			u32(avpSubscriptionType, 0, subscriptionSIPURI), str(avpSubscriptionData, 0, r.SIPURI)}))
	}
	if r.ServiceURN != "" {
		// TS 29.214 table 5.3.1 — OctetString, M and V set.
		list = append(list, codec.NewOctetString(avpServiceURN, gpp, codec.FlagMandatory, []byte(r.ServiceURN)))
	}
	return list
}

// eventAVPs subscribes to Events. TS 29.214 §5.3.13 — such values "may only be
// provided in the initial AA-Request". §5.4.1 — the features are in the first
// request too, M not set, so that a Rel-7 PCRF still answers.
func (r Request) eventAVPs() []*codec.AVP {
	if len(r.Events) == 0 {
		return nil
	}
	list := []*codec.AVP{features(featureListBase, featureRel8)}
	for _, v := range r.Events {
		list = append(list, u32(avpSpecificAction, gpp, v))
	}
	return list
}

func (r Request) avps() []*codec.AVP {
	var list []*codec.AVP
	if r.Signalling {
		list = signallingAVPs()
	} else {
		list = r.serviceAVPs()
	}
	// TS 29.214 §4.4.1 — the full address of the UE.
	if a := r.UE.Unmap(); a.Is4() {
		list = append(list, codec.NewOctetString(avpFramedIPAddress, 0, codec.FlagMandatory, a.AsSlice()))
	} else if a.Is6() {
		// RFC 3162 §2.3 — reserved byte, prefix length, prefix.
		list = append(list, codec.NewOctetString(avpFramedIPv6Prefix, 0, codec.FlagMandatory, append([]byte{0, 128}, a.AsSlice()...)))
	}
	return list
}

func (s *Session) request(m *codec.Message) (*codec.Message, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.c.cfg.AnswerTimeout)
	defer cancel()
	return s.c.send.Request(ctx, m)
}

// result returns the result of an answer. TS 29.214 §5.5 — the Rx values are in
// Experimental-Result.
func result(m *codec.Message) uint32 {
	if a := m.FindAVP(codec.CodeResultCode, 0); a != nil {
		v, _ := a.Uint32()
		return v
	}
	if a := m.FindAVP(codec.CodeExperimentalResult, 0); a != nil {
		list, _ := codec.DecodeGrouped(a)
		for _, x := range list {
			if x.Code == codec.CodeExperimentalResultCode {
				v, _ := x.Uint32()
				return v
			}
		}
	}
	return 0
}

// Authorize sends r, unless the server has already accepted the same. It
// returns nil, *Refused, ErrNoAnswer or ErrEnded.
func (s *Session) Authorize(r Request) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isEnded() {
		return ErrEnded
	}
	list := r.avps()
	raw := ""
	for _, a := range list {
		b, _ := codec.Encode(a)
		raw += string(b)
	}
	// TS 29.213 §6.2 NOTE 7 — nothing needs to be sent again when unchanged.
	if raw == s.last {
		return nil
	}
	if s.last == "" {
		// Until an answer has set the session up, every request may be the
		// first one that the server sees.
		list = append(list, r.eventAVPs()...)
	}
	m := s.base(cmdAA).Add(list...).Build()
	first := !s.opened
	if first {
		s.opened = true
		s.c.mu.Lock()
		s.c.sessions[s.id] = s
		s.c.mu.Unlock()
	}
	s.c.Requests.Add(1)
	ans, err := s.request(m)
	if err != nil {
		// The server may have it: the session still counts as open.
		s.c.NoAnswer.Add(1)
		s.c.log.Warn("rx no answer", "session", s.id, "err", err)
		return ErrNoAnswer
	}
	code := result(ans)
	switch code / 1000 {
	case 2: // RFC 6733 §7.1.2
		if h := ans.FindAVP(codec.CodeOriginHost, 0); h != nil {
			s.host, _ = h.String()
		}
		s.last = raw
		s.c.log.Info("rx accepted", "session", s.id, "result", code, "first", first)
		return nil
	case 4, 5: // RFC 6733 §7.1.4, §7.1.5; TS 29.214 §5.5
		s.c.Refused.Add(1)
		if first {
			// TS 29.214 §4.4.4 — only a successful answer is followed by STR.
			s.opened = false
			s.c.forget(s)
		}
		s.c.log.Warn("rx refused", "session", s.id, "result", code)
		return &Refused{code}
	}
	// RFC 6733 §7.1.3 — protocol errors come from an agent on the way.
	s.c.NoAnswer.Add(1)
	s.c.log.Warn("rx not delivered", "session", s.id, "result", code)
	return ErrNoAnswer
}

func (c *Client) forget(s *Session) {
	c.mu.Lock()
	delete(c.sessions, s.id)
	c.mu.Unlock()
}

// End closes the session. It does not block and may be called more than once.
func (s *Session) End() {
	s.state.Lock()
	done := s.ended
	s.ended = true
	if !done {
		s.c.ending.Add(1)
	}
	s.state.Unlock()
	if done {
		return
	}
	go func() {
		defer s.c.ending.Done()
		s.mu.Lock() // TS 29.214 §4.4.4 — wait for the AA-Answer
		defer s.mu.Unlock()
		defer s.c.forget(s)
		if !s.opened {
			return
		}
		m := s.base(cmdST).Add(u32(avpTerminationCause, 0, terminationLogout)).Build()
		give := time.Now().Add(s.c.cfg.RetryFor)
		for try := 1; ; try++ {
			ans, err := s.request(m)
			again := err != nil
			if err == nil {
				switch code := result(ans); code / 1000 {
				case 2:
					s.c.log.Info("rx closed", "session", s.id, "try", try)
					return
				case 3, 4:
					// RFC 6733 §7.1.3 — not delivered; §7.1.4 — may work later.
					err, again = fmt.Errorf("result %d", code), true
				default:
					err = fmt.Errorf("result %d", code) // §7.1.5: permanent
				}
			}
			if !again || s.c.cfg.RetryFor == 0 || time.Now().Add(s.c.cfg.RetryInterval).After(give) {
				s.c.TerminateFailed.Add(1)
				s.c.log.Warn("rx session not closed at the server", "session", s.id, "err", err, "tries", try)
				return
			}
			if try == 1 {
				s.c.log.Warn("rx session not closed yet; trying again", "session", s.id, "err", err, "every", s.c.cfg.RetryInterval)
			}
			time.Sleep(s.c.cfg.RetryInterval)
			// RFC 6733 §3, §5.5.4 — a request that may have been sent before is
			// sent with the T flag and the same End-to-End Identifier, with a
			// new Hop-by-Hop Identifier.
			c := *m
			c.Header.Flags |= codec.FlagRetransmit
			c.Header.HopByHop = codec.NextHopByHop()
			m = &c
		}
	}()
}

// upper is a Sender that can tell whether a server is connected.
type upper interface{ Up() bool }

// Reachable reports whether a request can be sent now. It is true when the
// Sender cannot tell.
func (c *Client) Reachable() bool {
	if u, ok := c.send.(upper); ok {
		return u.Up()
	}
	return true
}

// Handle answers a request from the server. It is a diameter.RequestHandler.
func (c *Client) Handle(req *codec.Message) *codec.Message {
	if req.Header.AppID != AppID || req.Header.CommandCode != cmdRA && req.Header.CommandCode != cmdAS {
		return nil
	}
	id := ""
	if a := req.FindAVP(codec.CodeSessionID, 0); a != nil {
		id, _ = a.String()
	}
	c.mu.Lock()
	s := c.sessions[id]
	c.mu.Unlock()
	code := codec.DiameterSuccess
	if s == nil {
		code = resultUnknownSession
	}
	ans := codec.NewAnswer(req).Add(str(codec.CodeSessionID, 0, id), u32(codec.CodeResultCode, 0, code),
		str(codec.CodeOriginHost, 0, c.cfg.LocalFQDN), str(codec.CodeOriginRealm, 0, c.cfg.LocalRealm))
	ans.Add(req.FindAVPs(codec.CodeProxyInfo, 0)...) // RFC 6733 §6.2
	if req.Header.CommandCode == cmdAS {
		c.Aborts.Add(1)
		var cause uint32
		if a := req.FindAVP(avpAbortCause, gpp); a != nil {
			cause, _ = a.Uint32()
		}
		c.log.Warn("rx session aborted by the server", "session", id, "known", s != nil, "cause", cause)
		if s != nil && s.aborted != nil {
			// TS 29.214 §4.4.6.1 — the answer goes first.
			go s.aborted(cause)
		}
		return ans.Build()
	}
	ev := readEvent(req)
	if s != nil && s.event != nil {
		c.log.Info("rx notification", "session", id, "actions", ev.Actions)
		go s.event(ev) // TS 29.214 §4.4.6.3 — the answer goes first
	} else {
		c.log.Warn("rx notification ignored", "session", id, "known", s != nil, "actions", ev.Actions)
	}
	return ans.Build()
}

// readEvent reads a RAR (TS 29.214 §5.6.3). What cannot be read is left out.
func readEvent(m *codec.Message) (e Event) {
	for _, a := range m.FindAVPs(avpSpecificAction, gpp) {
		if v, err := a.Uint32(); err == nil {
			e.Actions = append(e.Actions, v)
		}
	}
	for _, a := range m.FindAVPs(avpFlows, gpp) {
		list, err := codec.DecodeGrouped(a)
		if err != nil {
			continue
		}
		var f AffectedFlows
		known := false
		for _, x := range list {
			v, err := x.Uint32()
			if err != nil || x.VendorID != gpp {
				continue
			}
			switch x.Code {
			case avpMediaNumber:
				f.Media, known = v, true
			case avpFlowNumber:
				f.Numbers = append(f.Numbers, v)
			case avpMediaStatus:
				f.Status = &v
			}
		}
		if known { // §5.3.10 — Media-Component-Number is mandatory
			e.Flows = append(e.Flows, f)
		}
	}
	return e
}

// ErrNotSupported means the PCRF answered a restoration request without
// showing that it supports P-CSCF restoration.
var ErrNotSupported = errors.New("rx: the PCRF does not show support for P-CSCF restoration")

// Restore asks the PCRF to make the phone with this IMSI on this APN connect
// again, so that it registers again (TS 29.214 §4.4.7; TS 23.380 §5.5.2 step
// 5). The request keeps no session at the PCRF. It returns nil, *Refused,
// ErrNoAnswer or ErrNotSupported.
//
// The phone's IP address is not known: there is no registration for it.
// §4.4.7 then asks for the IMSI and the APN.
func (c *Client) Restore(imsi, apn string) error {
	c.Restores.Add(1)
	s := c.NewSession(nil)
	m := s.base(cmdAA).Add(
		// TS 29.214 table 5.3.1 — Rx-Request-Type: V set, M not set.
		codec.NewUint32(avpRxRequestType, gpp, 0, requestRestoration),
		// §4.4.7 — the PCRF keeps no state for this request.
		u32(codec.CodeAuthSessionState, 0, codec.AuthSessionStateNoStateMaintained),
		group(avpSubscriptionID, 0, []*codec.AVP{u32(avpSubscriptionType, 0, subscriptionIMSI), str(avpSubscriptionData, 0, imsi)}),
		str(avpCalledStation, 0, apn),
		// §5.4.1 — the features we support, M not set, so that a PCRF
		// without them still answers. TS 29.229 table 6.3.1: Feature-List-ID
		// and Feature-List never have M.
		features(featureListRestoration, featureRestoration),
	).Build()
	ans, err := s.request(m)
	if err != nil {
		c.RestoreFailed.Add(1)
		return ErrNoAnswer
	}
	if code := result(ans); code/1000 != 2 {
		c.RestoreFailed.Add(1)
		return &Refused{Code: code}
	}
	// §5.4.1 — the answer lists the features both sides support.
	if supported(ans, featureListRestoration)&featureRestoration == 0 {
		c.RestoreUnsupported.Add(1)
		return ErrNotSupported
	}
	return nil
}

// features is a Supported-Features AVP (TS 29.229 §6.3.29) for 3GPP features.
func features(list, bits uint32) *codec.AVP {
	a, _ := codec.NewGrouped(avpSupportedFeat, gpp, 0, []*codec.AVP{
		u32(codec.CodeVendorID, 0, gpp),
		codec.NewUint32(avpFeatureListID, gpp, 0, list),
		codec.NewUint32(avpFeatureList, gpp, 0, bits),
	})
	return a
}

// supported returns the Feature-List of a feature list in an answer, or 0.
func supported(m *codec.Message, list uint32) uint32 {
	for _, a := range m.AVPs {
		if a.Code != avpSupportedFeat || a.VendorID != gpp {
			continue
		}
		inner, err := codec.DecodeGrouped(a)
		if err != nil {
			continue
		}
		var id, bits uint32
		for _, x := range inner {
			switch {
			case x.Code == avpFeatureListID && x.VendorID == gpp:
				id, _ = x.Uint32()
			case x.Code == avpFeatureList && x.VendorID == gpp:
				bits, _ = x.Uint32()
			}
		}
		if id == list {
			return bits
		}
	}
	return 0
}
