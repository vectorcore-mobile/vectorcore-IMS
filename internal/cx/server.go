package cx

import (
	"errors"

	"vectorcore-ims/internal/diameter/codec"
)

// Requests from the HSS to the S-CSCF: network initiated de-registration
// (RTR/RTA, TS 29.228 §6.1.3, TS 29.229 §6.1.9, §6.1.10) and the user
// profile update (PPR/PPA, TS 29.228 §6.2.2, TS 29.229 §6.1.11, §6.1.12).

// TS 29.229 table 6.1 — command codes.
const (
	cmdRT uint32 = 304
	cmdPP uint32 = 305
)

// TS 29.229 table 6.3.1 — AVP codes (vendor 3GPP).
const (
	avpDeregReason uint32 = 615
	avpReasonCode  uint32 = 616
	avpReasonInfo  uint32 = 617
	avpChargingInf uint32 = 618
)

// Reason is Reason-Code (TS 29.229 §6.3.17).
type Reason uint32

const (
	PermanentTermination Reason = 0
	NewServerAssigned    Reason = 1
	ServerChange         Reason = 2
	RemoveSCSCF          Reason = 3
)

func (r Reason) String() string {
	switch r {
	case PermanentTermination:
		return "PERMANENT_TERMINATION"
	case NewServerAssigned:
		return "NEW_SERVER_ASSIGNED"
	case ServerChange:
		return "SERVER_CHANGE"
	case RemoveSCSCF:
		return "REMOVE_S-CSCF"
	}
	return "unknown"
}

// TS 29.229 §6.2.2 — more Experimental-Result-Code values (vendor 3GPP).
const (
	TooMuchData      uint32 = 5008
	NotSupportedData uint32 = 5009
)

// Termination is an RTR (TS 29.228 table 6.1.3.1).
type Termination struct {
	Private    string   // User-Name
	Associated []string // Associated-Identities: more private identities
	Public     []string // Public-Identity entries; none: every one of the private identities
	Reason     Reason
	Info       string // Reason-Info, text for the user; "" when absent
}

// TerminationAnswer is what the S-CSCF puts in the RTA (TS 29.228 table 6.1.3.2).
type TerminationAnswer struct {
	Result Result
	// Deregistered lists the private identities deregistered together with
	// the one in User-Name; sent only when there is more than one in all.
	Deregistered []string
}

// Push is a PPR (TS 29.228 table 6.2.2.1).
type Push struct {
	Private  string
	UserData []byte // nil when absent
	// Charging and SIPAuth report the other parts the request may carry.
	Charging, SIPAuth bool
}

// Server handles the HSS's requests.
type Server interface {
	Terminate(Termination) TerminationAnswer
	Push(Push) Result
}

// ErrMalformed means a required AVP is missing or unreadable.
var ErrMalformed = errors.New("cx: malformed request")

// ParseTermination reads an RTR.
func ParseTermination(m *codec.Message) (Termination, error) {
	var t Termination
	if x := m.FindAVP(codec.CodeUserName, 0); x != nil {
		t.Private, _ = x.String()
	}
	if t.Private == "" {
		return t, ErrMalformed
	}
	if x := m.FindAVP(avpAssociatedIDs, gpp); x != nil {
		list, _ := codec.DecodeGrouped(x)
		for _, y := range list {
			if y.Code == codec.CodeUserName && y.VendorID == 0 {
				if v, err := y.String(); err == nil && v != "" && v != t.Private {
					t.Associated = append(t.Associated, v)
				}
			}
		}
	}
	for _, x := range m.FindAVPs(avpPublicIdentity, gpp) {
		if v, err := x.String(); err == nil && v != "" {
			t.Public = append(t.Public, v)
		}
	}
	g := m.FindAVP(avpDeregReason, gpp)
	if g == nil {
		return t, ErrMalformed
	}
	list, err := codec.DecodeGrouped(g)
	if err != nil {
		return t, ErrMalformed
	}
	code := false
	for _, y := range list {
		if y.VendorID != gpp {
			continue
		}
		switch y.Code {
		case avpReasonCode:
			v, err := y.Uint32()
			if err != nil {
				return t, ErrMalformed
			}
			t.Reason, code = Reason(v), true
		case avpReasonInfo:
			t.Info, _ = y.String()
		}
	}
	if !code {
		return t, ErrMalformed
	}
	return t, nil
}

// ParsePush reads a PPR.
func ParsePush(m *codec.Message) (Push, error) {
	var p Push
	if x := m.FindAVP(codec.CodeUserName, 0); x != nil {
		p.Private, _ = x.String()
	}
	if p.Private == "" {
		return p, ErrMalformed
	}
	if x := m.FindAVP(avpUserData, gpp); x != nil {
		p.UserData = x.Data
	}
	p.Charging = m.FindAVP(avpChargingInf, gpp) != nil
	p.SIPAuth = m.FindAVP(avpAuthDataItem, gpp) != nil
	return p, nil
}

// Serve makes Handle pass the HSS's requests to h.
func (c *Client) Serve(h Server) { c.server.Store(&h) }

// Handle answers an RTR or PPR; it returns nil for any other request (the
// peer then answers DIAMETER_UNABLE_TO_COMPLY, RFC 6733 §7.1.5).
func (c *Client) Handle(req *codec.Message) *codec.Message {
	if req.Header.AppID != AppID || req.Header.CommandCode != cmdRT && req.Header.CommandCode != cmdPP {
		return nil
	}
	hp := c.server.Load()
	var res Result
	var deregistered []string
	switch {
	case hp == nil:
		res = Result{Code: codec.DiameterUnableToComply}
	case req.Header.CommandCode == cmdRT:
		c.RTRs.Add(1)
		t, err := ParseTermination(req)
		if err != nil {
			// RFC 6733 §7.1.5 — a required AVP missing: DIAMETER_MISSING_AVP.
			res = Result{Code: codeMissingAVP}
			break
		}
		a := (*hp).Terminate(t)
		res = a.Result
		if len(a.Deregistered) > 0 {
			deregistered = append([]string{t.Private}, a.Deregistered...)
		}
	default:
		c.PPRs.Add(1)
		p, err := ParsePush(req)
		if err != nil {
			res = Result{Code: codeMissingAVP}
			break
		}
		res = (*hp).Push(p)
	}
	return c.answer(req, res, deregistered)
}

// codeMissingAVP is DIAMETER_MISSING_AVP (RFC 6733 §7.1.5).
const codeMissingAVP uint32 = 5005

// answer builds an RTA or PPA (TS 29.229 §6.1.10, §6.1.12).
func (c *Client) answer(req *codec.Message, res Result, deregistered []string) *codec.Message {
	id := ""
	if a := req.FindAVP(codec.CodeSessionID, 0); a != nil {
		id, _ = a.String()
	}
	vsai, _ := codec.NewGrouped(codec.CodeVendorSpecificApplicationID, 0, codec.FlagMandatory, []*codec.AVP{
		u32(codec.CodeVendorID, 0, gpp), u32(codec.CodeAuthApplicationID, 0, AppID)})
	b := codec.NewAnswer(req).Add(str(codec.CodeSessionID, 0, id), vsai)
	if res.Experimental {
		// TS 29.228 tables 6.1.3.2, 6.2.2.2 — Cx errors in Experimental-Result.
		er, _ := codec.NewGrouped(codec.CodeExperimentalResult, 0, codec.FlagMandatory, []*codec.AVP{
			u32(codec.CodeVendorID, 0, gpp), u32(codec.CodeExperimentalResultCode, 0, res.Code)})
		b.Add(er)
	} else {
		b.Add(u32(codec.CodeResultCode, 0, res.Code))
	}
	b.Add(u32(codec.CodeAuthSessionState, 0, codec.AuthSessionStateNoStateMaintained),
		str(codec.CodeOriginHost, 0, c.cfg.LocalFQDN),
		str(codec.CodeOriginRealm, 0, c.cfg.LocalRealm))
	if len(deregistered) > 1 {
		// TS 29.228 table 6.1.3.2 — "present if the S-CSCF de-registered more
		// than one Private Identity".
		var names []*codec.AVP
		for _, p := range deregistered {
			names = append(names, str(codec.CodeUserName, 0, p))
		}
		// TS 29.229 table 6.3.1 — Associated-Identities: V set, M not set.
		g, _ := codec.NewGrouped(avpAssociatedIDs, gpp, 0, names)
		b.Add(g)
	}
	b.Add(req.FindAVPs(codec.CodeProxyInfo, 0)...) // RFC 6733 §6.2
	return b.Build()
}
