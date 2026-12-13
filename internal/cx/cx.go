// Package cx is the client side of Cx: the user registration status query
// (UAR/UAA), the user location query (LIR/LIA), authentication (MAR/MAA) and
// server assignment with the user profile (SAR/SAA); and the answers to the
// HSS's requests: de-registration (RTR/RTA) and profile update (PPR/PPA).
// TS 29.228 §6.1.1-§6.1.4, §6.2.2, §6.3; TS 29.229 §6.1.1-§6.1.12.
package cx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/diameter/codec"
)

// AppID is the Cx application (TS 29.229 §5.1, header of every command in §6.1).
const AppID uint32 = 16777216

// TS 29.229 table 6.1 — command codes.
const (
	cmdUA uint32 = 300
	cmdSA uint32 = 301
	cmdLI uint32 = 302
	cmdMA uint32 = 303
)

// TS 29.229 table 6.3.1 — AVP codes (vendor 3GPP).
const (
	avpVisitedNetwork   uint32 = 600
	avpPublicIdentity   uint32 = 601
	avpServerName       uint32 = 602
	avpServerCaps       uint32 = 603
	avpMandatoryCap     uint32 = 604
	avpOptionalCap      uint32 = 605
	avpUserData         uint32 = 606
	avpNumberAuthItems  uint32 = 607
	avpAuthScheme       uint32 = 608
	avpAuthenticate     uint32 = 609
	avpAuthorization    uint32 = 610
	avpAuthDataItem     uint32 = 612
	avpItemNumber       uint32 = 613
	avpAssignmentType   uint32 = 614
	avpDataAvailable    uint32 = 624
	avpConfidentiality  uint32 = 625
	avpIntegrity        uint32 = 626
	avpAssociatedIDs    uint32 = 632
	avpUserAuthType     uint32 = 623
	avpOriginatingReq   uint32 = 633
	avpWildcardedPublic uint32 = 634
	avpUARFlags         uint32 = 637
	avpLIAFlags         uint32 = 653
)

const gpp = codec.Vendor3GPP

// Authorization is User-Authorization-Type (TS 29.229 §6.3.24).
type Authorization uint32

const (
	Registration                Authorization = 0
	DeRegistration              Authorization = 1
	RegistrationAndCapabilities Authorization = 2
)

// TS 29.229 §6.2 — Experimental-Result-Code values (vendor 3GPP).
const (
	FirstRegistration      uint32 = 2001
	SubsequentRegistration uint32 = 2002
	UnregisteredService    uint32 = 2003
	UserUnknown            uint32 = 5001
	IdentitiesDontMatch    uint32 = 5002
	IdentityNotRegistered  uint32 = 5003
	RoamingNotAllowed      uint32 = 5004
	// TS 29.229 §6.2.2.5, §6.2.2.7.
	IdentityAlreadyRegistered uint32 = 5005
	InAssignmentType          uint32 = 5007
)

// Result is the outcome of an answer. A base protocol Result-Code and a Cx
// Experimental-Result-Code can have the same number (DIAMETER_SUCCESS and
// DIAMETER_FIRST_REGISTRATION are both 2001), so the kind is kept.
type Result struct {
	Code         uint32
	Experimental bool // from Experimental-Result with Vendor-Id 3GPP
}

// Success reports a 2xxx result of either kind.
func (r Result) Success() bool { return r.Code/1000 == 2 }

func (r Result) String() string {
	if r.Experimental {
		return fmt.Sprintf("experimental %d", r.Code)
	}
	return fmt.Sprintf("%d", r.Code)
}

// Capabilities is Server-Capabilities (TS 29.229 §6.3.4).
type Capabilities struct {
	Mandatory, Optional []uint32
	Names               []string // S-CSCFs to steer to (TS 29.228 §6.7)
}

// Answer is what a UAA or LIA says.
type Answer struct {
	Result       Result
	ServerName   string        // "" when absent
	Capabilities *Capabilities // nil when absent; empty means any S-CSCF
	Wildcarded   string        // LIA only
	// PSIDirect is LIA-Flags bit 0, PSI Direct Routing Indication (TS 29.229
	// §6.3.59): ServerName is the AS hosting a PSI. LIA only.
	PSIDirect bool
}

// UserAuthorization is a UAR (TS 29.228 table 6.1.1.1).
type UserAuthorization struct {
	Public, Private string
	Visited         string // Visited-Network-Identifier
	Type            Authorization
	Emergency       bool // UAR-Flags bit 0 (TS 29.229 §6.3.44)
}

// ErrNoAnswer means no server gave an answer: none was connected, it did not
// answer in time, or the request was not delivered.
var ErrNoAnswer = errors.New("cx: no answer")

// Sender sends a request and waits for its answer.
type Sender interface {
	Request(ctx context.Context, m *codec.Message) (*codec.Message, error)
}

// Config holds the settings. Every field is required.
type Config struct {
	LocalFQDN, LocalRealm, DestinationRealm string
	AnswerTimeout                           time.Duration
}

func (c Config) validate() error {
	if c.LocalFQDN == "" || c.LocalRealm == "" || c.DestinationRealm == "" || c.AnswerTimeout <= 0 {
		return errors.New("cx: local and destination names and a positive answer timeout are required")
	}
	return nil
}

// Counters are totals since start.
type Counters struct {
	UARs, LIRs, NoAnswer atomic.Uint64
}

// Client sends Cx queries.
type Client struct {
	Counters
	MARs, SARs atomic.Uint64
	RTRs, PPRs atomic.Uint64 // requests from the HSS
	server     atomic.Pointer[Server]
	cfg        Config
	send       Sender
	log        *slog.Logger
}

// New creates a Client. Attach must be called before the first query.
func New(cfg Config, log *slog.Logger) (*Client, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &Client{cfg: cfg, log: log}, nil
}

// Attach sets the way to the server.
func (c *Client) Attach(s Sender) { c.send = s }

// Reachable reports whether the way to the server is up, when it can tell.
func (c *Client) Reachable() bool {
	if u, ok := c.send.(interface{ Up() bool }); ok {
		return u.Up()
	}
	return c.send != nil
}

func u32(code, vendor, v uint32) *codec.AVP {
	return codec.NewUint32(code, vendor, codec.FlagMandatory, v)
}
func str(code, vendor uint32, v string) *codec.AVP {
	return codec.NewString(code, vendor, codec.FlagMandatory, v)
}

// base starts a request: Session-Id first and Vendor-Specific-Application-Id
// (TS 29.229 §6.1.1, §6.1.5 message formats); Auth-Session-State
// NO_STATE_MAINTAINED (TS 29.229 §5.3: no session termination request is
// sent). The HSS name is not known here, so only Destination-Realm is sent
// (TS 29.228 tables 6.1.1.1, 6.1.4.1: "Otherwise, only Destination-Realm AVP
// shall be present").
func (c *Client) base(cmd uint32) *codec.Builder {
	vsai, _ := codec.NewGrouped(codec.CodeVendorSpecificApplicationID, 0, codec.FlagMandatory, []*codec.AVP{
		u32(codec.CodeVendorID, 0, gpp), u32(codec.CodeAuthApplicationID, 0, AppID)})
	return codec.NewRequest(cmd, AppID).Add(
		str(codec.CodeSessionID, 0, codec.NewSessionID(c.cfg.LocalFQDN)),
		vsai,
		u32(codec.CodeAuthSessionState, 0, codec.AuthSessionStateNoStateMaintained),
		str(codec.CodeOriginHost, 0, c.cfg.LocalFQDN),
		str(codec.CodeOriginRealm, 0, c.cfg.LocalRealm),
		str(codec.CodeDestinationRealm, 0, c.cfg.DestinationRealm))
}

func (c *Client) request(m *codec.Message) (Answer, error) {
	ans, err := c.exchange(m)
	if err != nil {
		return Answer{}, err
	}
	return parse(ans), nil
}

func (c *Client) exchange(m *codec.Message) (*codec.Message, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.AnswerTimeout)
	defer cancel()
	ans, err := c.send.Request(ctx, m)
	if err != nil {
		c.NoAnswer.Add(1)
		return nil, ErrNoAnswer
	}
	return ans, nil
}

// UserAuthorization sends a UAR (TS 29.229 §6.1.1). The error is ErrNoAnswer;
// a refusal is in the Answer's Result.
func (c *Client) UserAuthorization(q UserAuthorization) (Answer, error) {
	c.UARs.Add(1)
	b := c.base(cmdUA).Add(
		str(codec.CodeUserName, 0, q.Private),
		str(avpPublicIdentity, gpp, q.Public),
		codec.NewOctetString(avpVisitedNetwork, gpp, codec.FlagMandatory, []byte(q.Visited)))
	// TS 29.228 table 6.1.1.1 — "may be absent" for REGISTRATION; sent always.
	b.Add(u32(avpUserAuthType, gpp, uint32(q.Type)))
	if q.Emergency {
		// TS 29.229 table 6.3.1 — UAR-Flags: V set, M must not be set.
		b.Add(codec.NewUint32(avpUARFlags, gpp, 0, 1))
	}
	return c.request(b.Build())
}

// LocationInfo sends a LIR (TS 29.229 §6.1.5). typ is sent only when not nil
// (TS 29.228 table 6.1.4.1: only for IMS restoration). originating sets
// Originating-Request (TS 29.229 §6.3.34: ORIGINATING (0)).
func (c *Client) LocationInfo(public string, originating bool, typ *Authorization) (Answer, error) {
	c.LIRs.Add(1)
	b := c.base(cmdLI)
	if originating {
		b.Add(u32(avpOriginatingReq, gpp, 0))
	}
	b.Add(str(avpPublicIdentity, gpp, public))
	if typ != nil {
		b.Add(u32(avpUserAuthType, gpp, uint32(*typ)))
	}
	return c.request(b.Build())
}

// parse reads a UAA or LIA. Values it cannot read are left out.
func parse(m *codec.Message) Answer {
	a := Answer{Result: result(m)}
	if s := m.FindAVP(avpServerName, gpp); s != nil {
		a.ServerName, _ = s.String()
	}
	if w := m.FindAVP(avpWildcardedPublic, gpp); w != nil {
		a.Wildcarded, _ = w.String()
	}
	if f := m.FindAVP(avpLIAFlags, gpp); f != nil {
		// Other bits are discarded (table 6.3.59.1 NOTE).
		v, _ := f.Uint32()
		a.PSIDirect = v&1 != 0
	}
	if g := m.FindAVP(avpServerCaps, gpp); g != nil {
		caps := &Capabilities{}
		list, _ := codec.DecodeGrouped(g)
		for _, x := range list {
			if x.VendorID != gpp {
				continue
			}
			switch x.Code {
			case avpMandatoryCap:
				if v, err := x.Uint32(); err == nil {
					caps.Mandatory = append(caps.Mandatory, v)
				}
			case avpOptionalCap:
				if v, err := x.Uint32(); err == nil {
					caps.Optional = append(caps.Optional, v)
				}
			case avpServerName:
				if v, err := x.String(); err == nil && v != "" {
					caps.Names = append(caps.Names, v)
				}
			}
		}
		a.Capabilities = caps
	}
	return a
}

// result reads Result-Code or Experimental-Result.
func result(m *codec.Message) Result {
	var res Result
	if r := m.FindAVP(codec.CodeResultCode, 0); r != nil {
		res.Code, _ = r.Uint32()
	} else if r := m.FindAVP(codec.CodeExperimentalResult, 0); r != nil {
		// TS 29.228 table 6.1.1.2 — Cx codes come with the 3GPP Vendor-Id.
		list, _ := codec.DecodeGrouped(r)
		var vendor, code uint32
		for _, x := range list {
			switch x.Code {
			case codec.CodeVendorID:
				vendor, _ = x.Uint32()
			case codec.CodeExperimentalResultCode:
				code, _ = x.Uint32()
			}
		}
		if vendor == gpp {
			res = Result{Code: code, Experimental: true}
		}
	}
	return res
}
