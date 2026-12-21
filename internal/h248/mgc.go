package h248

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Gateway registration and maintenance: the non-call procedures of TS 29.332
// table A.17.1/1, which are those of TS 29.232 §14.1, which are those of
// ITU-T Q.1950 §8.2 and §8.3, on top of H.248.1 §11.

// ServiceChange is the content of a Services descriptor (H.248.1 §7.2.8).
type ServiceChange struct {
	Method     Token // RestartToken, GracefulToken, ...; zero if absent
	Reason     int   // the numeric code of the reason, 0 if absent
	ReasonText string
	Version    int    // ServiceChangeVersion, 0 if absent
	Profile    string // ServiceChangeProfile "name/version"
	MgcID      string
	Address    string
	Delay      string
	TimeStamp  string
}

var methods = []Token{RestartToken, FailoverToken, ForcedToken, GracefulToken, DisconnectedToken, HandOffToken}

// ParseServiceChange reads a ServiceChange command's Services descriptor.
func ParseServiceChange(c *Command) (*ServiceChange, error) {
	if !c.Type.Is(ServiceChangeToken.Long) || len(c.Desc) != 1 || !c.Desc[0].Is(ServicesToken) {
		return nil, fmt.Errorf("%w: ServiceChange without a Services descriptor", ErrSyntax)
	}
	sc := &ServiceChange{}
	for _, p := range c.Desc[0].Body {
		switch {
		case p.Is(MethodToken):
			for _, m := range methods {
				if m.Is(p.Value) {
					sc.Method = m
				}
			}
			if sc.Method == (Token{}) {
				return nil, fmt.Errorf("%w: service change method %q", ErrSyntax, p.Value)
			}
		case p.Is(ReasonToken):
			// Annex B.2 serviceChangeReason: "a decimal reason code, optionally
			// followed by a single space character and a textual description".
			code, text, _ := strings.Cut(p.Value, " ")
			n, err := strconv.Atoi(code)
			if err != nil || n <= 0 {
				return nil, fmt.Errorf("%w: service change reason %q", ErrSyntax, p.Value)
			}
			sc.Reason, sc.ReasonText = n, text
		case p.Is(VersionToken):
			n, err := strconv.Atoi(p.Value)
			if err != nil || n < 1 || n > 99 {
				return nil, fmt.Errorf("%w: service change version %q", ErrSyntax, p.Value)
			}
			sc.Version = n
		case p.Is(ProfileToken):
			sc.Profile = p.Value
		case p.Is(MgcIdToken):
			sc.MgcID = p.Value
		case p.Is(ServiceChangeAddressToken):
			sc.Address = p.Value
		case p.Is(DelayToken):
			sc.Delay = p.Value
		case strings.Contains(p.Name, "T") && p.Op == 0 && len(p.Name) == 17:
			sc.TimeStamp = p.Name // Annex B.2 TimeStamp = Date "T" Time
		}
	}
	// Annex B.2: "serviceChangeMethod and serviceChangeReason are REQUIRED".
	if sc.Method == (Token{}) || sc.Reason == 0 {
		return nil, fmt.Errorf("%w: service change without method or reason", ErrSyntax)
	}
	return sc, nil
}

// Service change reasons used here (H.248.1 §7.2.8.1.2, listed in TS 29.332
// tables A.8.8/1 and A.8.8/2).
const (
	ReasonServiceRestored   = 900
	ReasonColdBoot          = 901
	ReasonWarmBoot          = 902
	ReasonMGCDirectedChange = 903
)

var reasonText = map[int]string{
	ReasonServiceRestored: "Service Restored", ReasonColdBoot: "Cold Boot", ReasonWarmBoot: "Warm Boot",
	ReasonMGCDirectedChange: "MGC Directed Change",
}

func serviceChangeCommand(terms []string, sv ...*Node) *Command {
	return &Command{Type: ServiceChangeToken, Terms: terms, Desc: []*Node{{Name: ServicesToken.Long, HasBody: true, Body: sv}}}
}

func prop(t Token, v string) *Node { return &Node{Name: t.Long, Op: '=', Value: v} }

func reasonNode(code int) *Node {
	return &Node{Name: ReasonToken.Long, Op: '=', Value: strconv.Itoa(code) + " " + reasonText[code], Quoted: true}
}

// serviceChanges answers a transaction made only of ServiceChange commands.
// It returns the reply's actions or error, and the version to encode the
// reply with.
func (g *Gateway) serviceChanges(t *Transaction) ([]*Action, *Error, int) {
	version := g.version()
	var out []*Action
	for _, a := range t.Actions {
		ra := &Action{Context: a.Context}
		for _, c := range a.Commands {
			sc, err := ParseServiceChange(c)
			if err != nil {
				// H.248.1 §8.2.2: "If the end of a command cannot be reliably
				// determined, it will return 442 ("Syntax Error in Command")".
				ra.Error = &Error{Code: 442, Text: err.Error()}
				break
			}
			if len(c.Terms) == 1 && strings.EqualFold(c.Terms[0], "ROOT") {
				rc, e, v := g.rootServiceChange(sc)
				if e != nil {
					ra.Error = e
					break
				}
				if v != 0 {
					version = v
				}
				ra.Commands = append(ra.Commands, rc)
				continue
			}
			g.terminationServiceChange(a.Context, c, sc)
			ra.Commands = append(ra.Commands, &Command{Type: ServiceChangeToken, Wildcard: c.Wildcard, Terms: c.Terms})
		}
		out = append(out, ra)
	}
	return out, nil, version
}

// rootServiceChange handles a ServiceChange on the whole gateway. v, if not
// zero, is the version to encode the reply with.
func (g *Gateway) rootServiceChange(sc *ServiceChange) (reply *Command, e *Error, v int) {
	g.stopRestoreWait()
	switch sc.Method {
	case GracefulToken, ForcedToken:
		// TS 29.232 §14.1.1 MGW Out of Service, Q.1950 §8.3.1.5: no new
		// connections; Forced: the existing ones are gone now.
		g.mu.Lock()
		g.inService = false
		g.mu.Unlock()
		g.c.event(Event{Kind: EventOutOfService, Gateway: g.cfg.Name, Forced: sc.Method == ForcedToken, Reason: sc.Reason,
			Text: fmt.Sprintf("gateway out of service: %s %d %s", sc.Method, sc.Reason, sc.ReasonText)})
		return &Command{Type: ServiceChangeToken, Terms: []string{"ROOT"}}, nil, 0
	case FailoverToken:
		// TS 29.332 table A.8.8/2 does not list Failover among the methods a
		// gateway sends; §A.2: an unsupported element gets an error such as
		// 501 "Not Implemented".
		return nil, &Error{Code: 501, Text: "Not Implemented: Failover"}, 0
	}
	// Restart (register, restoration, capability change), Disconnected
	// (communication up), HandOff (re-register): the gateway is ours again.
	// TS 29.232 §14.1.4, §14.1.5: MGW Register and Re-register carry the
	// profile; A.17.1.2 decides on it.
	needProfile := sc.Method == HandOffToken || sc.Method == RestartToken && (sc.Reason == ReasonColdBoot || sc.Reason == ReasonWarmBoot)
	var sv []*Node
	g.mu.Lock()
	version := g.negotiated
	if sc.Version != 0 {
		// H.248.1 §11.3: the MGC answers with the lower version if it supports
		// only that; the registration and its reply are version 1 messages.
		version = min(sc.Version, g.c.cfg.Version)
		v = 1
		sv = append(sv, prop(VersionToken, strconv.Itoa(version)))
	} else if version == 0 {
		// OPEN: H.248.1 §11.3 — a registering MG "shall" send its version;
		// without one we use ours until told otherwise.
		version = g.c.cfg.Version
	}
	ok := true
	if needProfile || sc.Profile != "" {
		ok = g.c.profileOK(sc.Profile)
	}
	if !ok {
		// TS 29.332 §A.17.1.2: the reply carries the profile we support; the
		// gateway stays out of service until it registers with one we take.
		sv = append(sv, prop(ProfileToken, g.c.cfg.Profiles[0]))
		g.registered, g.inService = false, false
	} else {
		g.registered, g.inService, g.negotiated, g.restored = true, true, version, true
		if sc.Profile != "" {
			g.profile = sc.Profile
		}
		g.regAt = time.Now()
	}
	g.mu.Unlock()
	if !ok {
		g.c.event(Event{Kind: EventError, Gateway: g.cfg.Name, Text: fmt.Sprintf("registration with profile %q refused; offered %s", sc.Profile, g.c.cfg.Profiles[0])})
	} else {
		g.c.event(Event{Kind: EventRegistered, Gateway: g.cfg.Name, Reason: sc.Reason, Method: sc.Method.Long,
			Text: fmt.Sprintf("gateway registered: %s %d %s, version %d, profile %s", sc.Method, sc.Reason, sc.ReasonText, version, sc.Profile)})
	}
	if len(sv) == 0 {
		return &Command{Type: ServiceChangeToken, Terms: []string{"ROOT"}}, nil, v
	}
	return serviceChangeCommand([]string{"ROOT"}, sv...), nil, v
}

func (c *Controller) profileOK(p string) bool {
	for _, x := range c.cfg.Profiles {
		if strings.EqualFold(x, p) {
			return true
		}
	}
	return false
}

// terminationServiceChange reports TS 29.232 §14.1.8 Termination
// Out-of-Service and §14.1.9 Termination Restoration to the caller.
func (g *Gateway) terminationServiceChange(ctx ContextID, c *Command, sc *ServiceChange) {
	in := sc.Method == RestartToken
	g.c.event(Event{Kind: EventTermination, Gateway: g.cfg.Name, Terms: c.Terms, Context: ctx, InService: in,
		Forced: sc.Method == ForcedToken, Reason: sc.Reason, Method: sc.Method.Long,
		Text: fmt.Sprintf("terminations %v: %s %d %s", c.Terms, sc.Method, sc.Reason, sc.ReasonText)})
}

// onlyServiceChanges reports whether a transaction holds nothing else.
func onlyServiceChanges(t *Transaction) bool {
	for _, a := range t.Actions {
		if len(a.Commands) == 0 || len(a.Props) > 0 {
			return false
		}
		for _, c := range a.Commands {
			if !c.Type.Is(ServiceChangeToken.Long) {
				return false
			}
		}
	}
	return len(t.Actions) > 0
}

// registering reports whether a message is a ServiceChange on Root, which
// may come in another version than the negotiated one (H.248.1 §11.3).
func registering(m *Message) bool {
	for _, t := range m.Transactions {
		if t.Kind != Request || !onlyServiceChanges(t) {
			return false
		}
		for _, a := range t.Actions {
			for _, c := range a.Commands {
				if len(c.Terms) != 1 || !strings.EqualFold(c.Terms[0], "ROOT") {
					return false
				}
			}
		}
	}
	return len(m.Transactions) > 0
}

// startRestoreWait starts Tw (Q.1950 §9.1.2.1): if the gateway does not
// register or report itself within it, we send MGCF Restoration.
func (g *Gateway) startRestoreWait(a *assoc) {
	if g.c.cfg.Timers.RestoreWait <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tw = time.AfterFunc(g.c.cfg.Timers.RestoreWait, func() { g.restore(a) })
}

func (g *Gateway) stopRestoreWait() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.tw != nil {
		g.tw.Stop()
		g.tw = nil
	}
}

// restore is TS 29.232 §14.1.7 (G)MSC Server Restoration (TS 29.332 table
// A.17.1/1, optional), Q.1950 §8.2.1.2: ServiceChange Restart on Root. If
// the gateway has not been ours since we started, we hold nothing of it:
// Cold Boot; else Warm Boot.
func (g *Gateway) restore(a *assoc) {
	g.mu.Lock()
	if g.as != a || g.registered {
		g.mu.Unlock()
		return
	}
	reason := ReasonWarmBoot
	if !g.restored {
		reason = ReasonColdBoot
	}
	g.mu.Unlock()
	act := []*Action{{Context: NullContext, Commands: []*Command{serviceChangeCommand([]string{"ROOT"},
		prop(MethodToken, RestartToken.Long), reasonNode(reason))}}}
	if _, err := g.request(a.ctx, act, false); err != nil {
		g.c.event(Event{Kind: EventError, Gateway: g.cfg.Name, Text: "MGCF restoration failed: " + err.Error()})
		return
	}
	g.mu.Lock()
	g.registered, g.inService, g.restored, g.regAt = true, true, true, time.Now()
	if g.negotiated == 0 {
		g.negotiated = g.c.cfg.Version
	}
	g.mu.Unlock()
	g.c.event(Event{Kind: EventRegistered, Gateway: g.cfg.Name, Reason: reason, Method: RestartToken.Long,
		Text: fmt.Sprintf("gateway restored by us: Restart %d %s", reason, reasonText[reason])})
}

// OrderReregister is TS 29.232 §14.1.6 (G)MSC Server Ordered Re-register
// (mandatory, TS 29.332 table A.17.1/1), Q.1950 §8.2.1.1: ServiceChange
// HandOff, "903 MGC Directed Change", on Root. The gateway then registers
// again with HandOff (TS 29.232 §14.1.5); until then it is not registered.
func (g *Gateway) OrderReregister(ctx context.Context) error {
	act := []*Action{{Context: NullContext, Commands: []*Command{serviceChangeCommand([]string{"ROOT"},
		prop(MethodToken, HandOffToken.Long), reasonNode(ReasonMGCDirectedChange))}}}
	if _, err := g.Request(ctx, act); err != nil {
		return err
	}
	g.mu.Lock()
	g.registered = false
	g.mu.Unlock()
	return nil
}

// ServiceState is a termination's service state (H.248.1 §7.1.5).
type ServiceState struct {
	Termination string
	State       string // "InService", "OutOfService", "Test", as the gateway wrote it
}

// AuditServiceState is TS 29.232 §14.1.10 Audit Value of the service state of
// terminations in the Null context (mandatory, TS 29.332 table A.17.1/1):
// AuditValue with Media{TerminationState{ServiceStates}}. term may be
// wildcarded; then the reply is wildcarded too (TS 29.332 table A.10/4).
func (g *Gateway) AuditServiceState(ctx context.Context, term string) ([]ServiceState, error) {
	audit := &Node{Name: AuditToken.Long, HasBody: true, Body: []*Node{{Name: MediaToken.Long, HasBody: true, Body: []*Node{
		{Name: TerminationStateToken.Long, HasBody: true, Body: []*Node{{Name: ServiceStatesToken.Long}}}}}}}
	cmd := &Command{Type: AuditValueToken, Terms: []string{term}, Desc: []*Node{audit}, Wildcard: strings.ContainsAny(term, "*$")}
	rep, err := g.Request(ctx, []*Action{{Context: NullContext, Commands: []*Command{cmd}}})
	if err != nil {
		return nil, err
	}
	var out []ServiceState
	for _, a := range rep.Actions {
		if a.Error != nil {
			return nil, a.Error
		}
		for _, c := range a.Commands {
			for _, d := range c.Desc {
				if d.Is(ErrorToken) {
					if e, err := parseError(d); err == nil {
						return nil, e
					}
				}
				if si := d.Find(TerminationStateToken).Find(ServiceStatesToken); d.Is(MediaToken) && si != nil {
					st := si.Value
					for _, t := range []Token{InSvcToken, OutOfSvcToken, TestToken} {
						if t.Is(st) {
							st = t.Long
						}
					}
					for _, term := range c.Terms {
						out = append(out, ServiceState{Termination: term, State: st})
					}
				}
			}
		}
	}
	return out, nil
}

// AuditRoot is the periodic audit of a gateway (TS 29.332 table A.17.1/1,
// H.248.1 §11.6): AuditValue on Root with an empty Audit descriptor.
func (g *Gateway) AuditRoot(ctx context.Context) error {
	cmd := &Command{Type: AuditValueToken, Terms: []string{"ROOT"}, Desc: []*Node{{Name: AuditToken.Long, HasBody: true}}}
	_, err := g.Request(ctx, []*Action{{Context: NullContext, Commands: []*Command{cmd}}})
	return err
}

// ErrNotRegistered: the gateway is connected but has not registered.
var ErrNotRegistered = errors.New("h248: gateway not registered")
