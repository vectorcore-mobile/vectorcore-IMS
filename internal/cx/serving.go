package cx

import (
	"sort"

	"vectorcore-ims/internal/diameter/codec"
)

// AKAScheme is the SIP-Authentication-Scheme for IMS AKA, used for both
// AKAv1-MD5 and AKAv2-SHA-256 (TS 29.229 §6.3.9 NOTE 1).
const AKAScheme = "Digest-AKAv1-MD5"

// AssignmentType is Server-Assignment-Type (TS 29.229 §6.3.15).
type AssignmentType uint32

const (
	NoAssignment               AssignmentType = 0
	AssignRegistration         AssignmentType = 1
	AssignReRegistration       AssignmentType = 2
	UnregisteredUser           AssignmentType = 3
	TimeoutDeregistration      AssignmentType = 4
	UserDeregistration         AssignmentType = 5
	TimeoutDeregistrationStore AssignmentType = 6
	UserDeregistrationStore    AssignmentType = 7
	AdministrativeDereg        AssignmentType = 8
	AuthenticationFailure      AssignmentType = 9
	AuthenticationTimeout      AssignmentType = 10
	DeregistrationTooMuchData  AssignmentType = 11
)

// Vector is one SIP-Auth-Data-Item of an MAA for IMS AKA (TS 29.228 table
// 6.3.5; TS 29.229 §6.3.10, §6.3.11, §6.3.27, §6.3.28).
type Vector struct {
	Item     uint32 // SIP-Item-Number; lower ones are used first
	Scheme   string
	RANDAUTN []byte // SIP-Authenticate: RAND || AUTN
	XRES     []byte // SIP-Authorization
	CK, IK   []byte
}

// RAND is the first 16 octets of RANDAUTN. TS 29.229 §6.3.10 — 32 octets: RAND,
// then AUTN. nil when the length is wrong.
func (v Vector) RAND() []byte {
	if len(v.RANDAUTN) != 32 {
		return nil
	}
	return v.RANDAUTN[:16]
}

// AuthRequest is an MAR (TS 29.228 table 6.3.1, 6.3.2).
type AuthRequest struct {
	Public, Private string
	ServerName      string // our SIP URI
	Items           uint32 // SIP-Number-Auth-Items
	Scheme          string
	// Resync, when set, is RAND || AUTS after a synchronisation failure
	// (TS 29.229 §6.3.11).
	Resync []byte
	// HSS, when known, is sent as Destination-Host (TS 29.228 table 6.3.1).
	HSS string
}

// AuthAnswer is what an MAA says.
type AuthAnswer struct {
	Result  Result
	HSS     string // Origin-Host
	Vectors []Vector
}

// MultimediaAuth sends an MAR (TS 29.229 §6.1.7). The error is ErrNoAnswer.
func (c *Client) MultimediaAuth(q AuthRequest) (AuthAnswer, error) {
	c.MARs.Add(1)
	b := c.base(cmdMA)
	if q.HSS != "" {
		b.Add(str(codec.CodeDestinationHost, 0, q.HSS))
	}
	item := []*codec.AVP{str(avpAuthScheme, gpp, q.Scheme)}
	if len(q.Resync) > 0 {
		item = append(item, codec.NewOctetString(avpAuthorization, gpp, codec.FlagMandatory, q.Resync))
	}
	g, err := codec.NewGrouped(avpAuthDataItem, gpp, codec.FlagMandatory, item)
	if err != nil {
		return AuthAnswer{}, err
	}
	b.Add(str(codec.CodeUserName, 0, q.Private),
		str(avpPublicIdentity, gpp, q.Public),
		g,
		u32(avpNumberAuthItems, gpp, q.Items),
		str(avpServerName, gpp, q.ServerName))
	m, err := c.exchange(b.Build())
	if err != nil {
		return AuthAnswer{}, err
	}
	a := AuthAnswer{Result: result(m), HSS: originHost(m)}
	for _, x := range m.FindAVPs(avpAuthDataItem, gpp) {
		list, err := codec.DecodeGrouped(x)
		if err != nil {
			continue
		}
		var v Vector
		for _, y := range list {
			if y.VendorID != gpp {
				continue
			}
			switch y.Code {
			case avpItemNumber:
				v.Item, _ = y.Uint32()
			case avpAuthScheme:
				v.Scheme, _ = y.String()
			case avpAuthenticate:
				v.RANDAUTN = y.Data
			case avpAuthorization:
				v.XRES = y.Data
			case avpConfidentiality:
				v.CK = y.Data
			case avpIntegrity:
				v.IK = y.Data
			}
		}
		a.Vectors = append(a.Vectors, v)
	}
	// TS 29.228 table 6.3.5 — low Item Numbers first.
	sort.SliceStable(a.Vectors, func(i, j int) bool { return a.Vectors[i].Item < a.Vectors[j].Item })
	return a, nil
}

// AssignRequest is an SAR (TS 29.228 table 6.1.2.1).
type AssignRequest struct {
	Public     []string // none, one or several, as the table allows for Type
	Private    string   // "" when not available
	ServerName string
	Type       AssignmentType
	HaveData   bool   // User-Data-Already-Available
	HSS        string // Destination-Host when known
}

// AssignAnswer is what an SAA says.
type AssignAnswer struct {
	Result     Result
	HSS        string // Origin-Host
	Private    string // User-Name
	UserData   []byte // the XML document of TS 29.228 Annex E; nil when absent
	ServerName string // present when another S-CSCF was assigned before
	Associated []string
}

// ServerAssignment sends an SAR (TS 29.229 §6.1.3). The error is ErrNoAnswer.
func (c *Client) ServerAssignment(q AssignRequest) (AssignAnswer, error) {
	c.SARs.Add(1)
	b := c.base(cmdSA)
	if q.HSS != "" {
		b.Add(str(codec.CodeDestinationHost, 0, q.HSS))
	}
	if q.Private != "" {
		b.Add(str(codec.CodeUserName, 0, q.Private))
	}
	for _, p := range q.Public {
		b.Add(str(avpPublicIdentity, gpp, p))
	}
	have := uint32(0) // USER_DATA_NOT_AVAILABLE (TS 29.229 §6.3.26)
	if q.HaveData {
		have = 1
	}
	b.Add(str(avpServerName, gpp, q.ServerName),
		u32(avpAssignmentType, gpp, uint32(q.Type)),
		u32(avpDataAvailable, gpp, have))
	m, err := c.exchange(b.Build())
	if err != nil {
		return AssignAnswer{}, err
	}
	a := AssignAnswer{Result: result(m), HSS: originHost(m)}
	if x := m.FindAVP(codec.CodeUserName, 0); x != nil {
		a.Private, _ = x.String()
	}
	if x := m.FindAVP(avpUserData, gpp); x != nil {
		a.UserData = x.Data
	}
	if x := m.FindAVP(avpServerName, gpp); x != nil {
		a.ServerName, _ = x.String()
	}
	if x := m.FindAVP(avpAssociatedIDs, gpp); x != nil {
		// TS 29.229 §6.3.33 — User-Name entries.
		list, _ := codec.DecodeGrouped(x)
		for _, y := range list {
			if y.Code == codec.CodeUserName && y.VendorID == 0 {
				if v, err := y.String(); err == nil {
					a.Associated = append(a.Associated, v)
				}
			}
		}
	}
	return a, nil
}

func originHost(m *codec.Message) string {
	if x := m.FindAVP(codec.CodeOriginHost, 0); x != nil {
		v, _ := x.String()
		return v
	}
	return ""
}
