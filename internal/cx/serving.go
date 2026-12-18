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
	// Restoration sets SAR-Flags bit 0, P-CSCF Restoration Indication
	// (TS 29.229 §6.3.63; TS 23.380 §5.4.2.1 step 4).
	Restoration bool
	// IMSRestoration says we support S-CSCF restoration, so the HSS may send
	// the stored information (restoration.go); Info is ours to store. Not
	// used together with Restoration.
	IMSRestoration bool
	Info           *RestorationInfo
}

// AssignAnswer is what an SAA says.
type AssignAnswer struct {
	Result     Result
	HSS        string // Origin-Host
	Private    string // User-Name
	UserData   []byte // the XML document of TS 29.228 Annex E; nil when absent
	ServerName string // present when another S-CSCF was assigned before
	Associated []string
	Info       []RestorationInfo // one for each private identity registered
}

// ServerAssignment sends an SAR (TS 29.229 §6.1.3). The error is ErrNoAnswer.
// An HSS that does not support S-CSCF restoration refuses the feature; the
// SAR is then sent again without it (§7.2.1).
func (c *Client) ServerAssignment(q AssignRequest) (AssignAnswer, error) {
	a, err := c.serverAssignment(q)
	if err == nil && q.IMSRestoration && (a.Result == Result{featureUnsupported, true} || a.Result == Result{avpUnsupported, false}) {
		c.log.Warn("the HSS does not support S-CSCF restoration", "result", a.Result.String())
		q.IMSRestoration, q.Info = false, nil
		return c.serverAssignment(q)
	}
	return a, err
}

func (c *Client) serverAssignment(q AssignRequest) (AssignAnswer, error) {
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
	features := uint32(0)
	if q.Restoration {
		features |= featureRestoration
	}
	if q.IMSRestoration {
		features |= featureIMSRestoration
	}
	if features != 0 {
		// TS 29.229 §7.2.1 — a request that uses a feature carries
		// Supported-Features naming it, M set: Feature-List-ID 1 (table
		// 7.1.1). Table 6.3.1: the children and SAR-Flags have V set, M not set.
		sf, _ := codec.NewGrouped(avpSupportedFeatures, gpp, codec.FlagMandatory, []*codec.AVP{
			u32(codec.CodeVendorID, 0, gpp),
			codec.NewUint32(avpFeatureListID, gpp, 0, 1),
			codec.NewUint32(avpFeatureList, gpp, 0, features)})
		b.Add(sf)
	}
	b.Add(str(avpServerName, gpp, q.ServerName),
		u32(avpAssignmentType, gpp, uint32(q.Type)),
		u32(avpDataAvailable, gpp, have))
	if q.Restoration {
		b.Add(codec.NewUint32(avpSARFlags, gpp, 0, 1))
	}
	if q.Info != nil {
		g, err := q.Info.avp()
		if err != nil {
			return AssignAnswer{}, err
		}
		b.Add(g)
	}
	m, err := c.exchange(b.Build())
	if err != nil {
		return AssignAnswer{}, err
	}
	a := AssignAnswer{Result: result(m), HSS: originHost(m), Info: restorationInfos(m)}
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

// TS 29.229 table 6.3.1 — AVPs for feature negotiation and SAR-Flags.
const (
	avpSupportedFeatures uint32 = 628
	avpFeatureListID     uint32 = 629
	avpFeatureList       uint32 = 630
	avpSARFlags          uint32 = 655
)

// featureRestoration is P-CSCF-Restoration-mechanism, bit 3 of Feature-List-ID 1
// (TS 29.229 table 7.1.1).
const featureRestoration uint32 = 1 << 3

// TS 29.229 §6.2.2.12 — DIAMETER_ERROR_SERVING_NODE_FEATURE_UNSUPPORTED.
const ServingNodeFeatureUnsupported uint32 = 5012
