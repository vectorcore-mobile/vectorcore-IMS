package cx

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// Profile is the user profile of an SAA's User-Data: the IMSSubscription
// document of TS 29.228 Annex E (schema CxDataType Rel-17).
type Profile struct {
	PrivateID string
	Services  []ServiceProfile
	// IMSI is the subscriber's IMSI, "" when absent (TS 29.228 Annex E,
	// tIMSSubscriptionExtension; table E.1: syntax of TS 23.003).
	IMSI string
}

// ServiceProfile is one ServiceProfile element (TS 29.228 Annex B.2).
type ServiceProfile struct {
	Identities []PublicIdentity
	Filters    []Filter // in document order; Priority orders them (Annex B.2.2)
}

// PublicIdentity is one PublicIdentity element (TS 29.228 Annex B.2.1).
type PublicIdentity struct {
	Identity     string
	Barred       bool   // BarringIndication
	Type         int    // IdentityType (Annex E table E.1); -1 when absent
	WildcardPSI  string // WildcardedPSI
	WildcardIMPU string // WildcardedIMPU
	DisplayName  string
	// AliasGroup is the AliasIdentityGroupID (Annex B.2.1), "" when absent.
	AliasGroup string
}

// Default handling of a filter (TS 29.228 Annex E table E.1, tDefaultHandling).
const (
	SessionContinued  = 0
	SessionTerminated = 1
)

// Session cases of a service point trigger (Annex E table E.1, tDirectionOfRequest).
const (
	OriginatingRegistered   = 0
	TerminatingRegistered   = 1
	TerminatingUnregistered = 2
	OriginatingUnregistered = 3
	OriginatingCDIV         = 4
)

// Registration types of a service point trigger (Annex E table E.1, tRegistrationType).
const (
	InitialRegistration = 0
	ReRegistration      = 1
	DeRegistrationType  = 2
)

// Filter is one InitialFilterCriteria (TS 29.228 Annex B.2.2).
type Filter struct {
	Priority int
	Trigger  *Trigger // nil: always matches (Annex B.2.2 "optional")
	Server   ApplicationServer
	// ProfilePart is 0 (REGISTERED), 1 (UNREGISTERED), or -1 when absent.
	ProfilePart int
}

// Trigger is a TriggerPoint (TS 29.228 Annex B.2.2, Annex C).
type Trigger struct {
	CNF  bool // ConditionTypeCNF: conjunctive normal form; else disjunctive
	SPTs []SPT
}

// SPT is one service point trigger (TS 29.228 Annex B.2.3). Exactly one of
// the condition fields is set; Kind says which.
type SPT struct {
	Negated    bool
	Groups     []int
	Kind       string // "RequestURI", "Method", "SIPHeader", "SessionCase", "SessionDescription"
	Value      string // RequestURI, Method; Header or Line name for the other two
	Content    string // SIPHeader or SessionDescription Content; "" when absent
	Case       int    // SessionCase
	HasContent bool
	// RegistrationTypes narrow a REGISTER Method trigger (Annex B.2.3);
	// empty means all.
	RegistrationTypes []int
}

// ApplicationServer is the AS of a filter (TS 29.228 Annex B.2.2).
type ApplicationServer struct {
	Name            string // ServerName, a SIP URI
	DefaultHandling int    // SessionContinued when absent
	ServiceInfo     string
	IncludeRequest  bool // IncludeRegisterRequest
	IncludeResponse bool // IncludeRegisterResponse
}

// The XML shape. Optional elements of later releases sit in nested Extension
// elements (Annex E).
type xmlSubscription struct {
	XMLName  xml.Name     `xml:"IMSSubscription"`
	Private  string       `xml:"PrivateID"`
	Profiles []xmlProfile `xml:"ServiceProfile"`
	Ext      struct {
		IMSI string `xml:"IMSI"`
	} `xml:"Extension"`
}

type xmlProfile struct {
	Identities []xmlIdentity `xml:"PublicIdentity"`
	Filters    []xmlFilter   `xml:"InitialFilterCriteria"`
}

type xmlIdentity struct {
	Barring  *string `xml:"BarringIndication"`
	Identity string  `xml:"Identity"`
	Ext      struct {
		Type *string `xml:"IdentityType"`
		PSI  string  `xml:"WildcardedPSI"`
		Ext  struct {
			Display string `xml:"DisplayName"`
			Alias   string `xml:"AliasIdentityGroupID"`
			Ext     struct {
				IMPU string `xml:"WildcardedIMPU"`
			} `xml:"Extension"`
		} `xml:"Extension"`
	} `xml:"Extension"`
}

type xmlFilter struct {
	Priority *string     `xml:"Priority"`
	Trigger  *xmlTrigger `xml:"TriggerPoint"`
	Server   struct {
		Name     string  `xml:"ServerName"`
		Handling *string `xml:"DefaultHandling"`
		Info     string  `xml:"ServiceInfo"`
		Ext      struct {
			Request  *struct{} `xml:"IncludeRegisterRequest"`
			Response *struct{} `xml:"IncludeRegisterResponse"`
		} `xml:"Extension"`
	} `xml:"ApplicationServer"`
	Part *string `xml:"ProfilePartIndicator"`
}

type xmlTrigger struct {
	CNF  string   `xml:"ConditionTypeCNF"`
	SPTs []xmlSPT `xml:"SPT"`
}

type xmlSPT struct {
	Negated *string  `xml:"ConditionNegated"`
	Groups  []string `xml:"Group"`
	URI     *string  `xml:"RequestURI"`
	Method  *string  `xml:"Method"`
	Header  *struct {
		Header  string  `xml:"Header"`
		Content *string `xml:"Content"`
	} `xml:"SIPHeader"`
	Case *string `xml:"SessionCase"`
	SDP  *struct {
		Line    string  `xml:"Line"`
		Content *string `xml:"Content"`
	} `xml:"SessionDescription"`
	Ext struct {
		Types []string `xml:"RegistrationType"`
	} `xml:"Extension"`
}

// ErrProfile means the user profile could not be used.
var ErrProfile = errors.New("cx: unusable user profile")

// ParseProfile reads the User-Data of an SAA. A value outside its schema range
// makes the whole profile unusable: guessing at a filter could send requests
// to the wrong server.
func ParseProfile(b []byte) (*Profile, error) {
	var x xmlSubscription
	d := xml.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(&x); err != nil {
		return nil, ErrProfile
	}
	// Nothing but whitespace may follow the document.
	if _, err := d.Token(); err != io.EOF {
		for {
			t, err := d.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, ErrProfile
			}
			if c, ok := t.(xml.CharData); !ok || len(bytes.TrimSpace(c)) != 0 {
				return nil, ErrProfile
			}
		}
	}
	p := &Profile{PrivateID: strings.TrimSpace(x.Private), IMSI: strings.TrimSpace(x.Ext.IMSI)}
	if len(x.Profiles) == 0 {
		return nil, ErrProfile // maxOccurs unbounded, minOccurs 1
	}
	for _, xp := range x.Profiles {
		sp, err := serviceProfile(xp)
		if err != nil {
			return nil, err
		}
		p.Services = append(p.Services, sp)
	}
	return p, nil
}

func serviceProfile(xp xmlProfile) (ServiceProfile, error) {
	var sp ServiceProfile
	if len(xp.Identities) == 0 {
		return sp, ErrProfile
	}
	for _, xi := range xp.Identities {
		id := PublicIdentity{Identity: strings.TrimSpace(xi.Identity), Type: -1,
			WildcardPSI: strings.TrimSpace(xi.Ext.PSI), WildcardIMPU: strings.TrimSpace(xi.Ext.Ext.Ext.IMPU),
			DisplayName: xi.Ext.Ext.Display, AliasGroup: strings.TrimSpace(xi.Ext.Ext.Alias)}
		if id.Identity == "" {
			return sp, ErrProfile
		}
		var err error
		if xi.Barring != nil {
			if id.Barred, err = boolean(*xi.Barring); err != nil {
				return sp, err
			}
		}
		if xi.Ext.Type != nil {
			if id.Type, err = enum(*xi.Ext.Type, 4); err != nil {
				return sp, err
			}
		}
		sp.Identities = append(sp.Identities, id)
	}
	for _, xf := range xp.Filters {
		f, err := filter(xf)
		if err != nil {
			return sp, err
		}
		sp.Filters = append(sp.Filters, f)
	}
	return sp, nil
}

func filter(xf xmlFilter) (Filter, error) {
	f := Filter{ProfilePart: -1, Server: ApplicationServer{Name: strings.TrimSpace(xf.Server.Name),
		ServiceInfo: xf.Server.Info, IncludeRequest: xf.Server.Ext.Request != nil, IncludeResponse: xf.Server.Ext.Response != nil}}
	var err error
	if xf.Priority == nil || f.Server.Name == "" {
		return f, ErrProfile
	}
	if f.Priority, err = number(*xf.Priority); err != nil {
		return f, err
	}
	if xf.Server.Handling != nil {
		if f.Server.DefaultHandling, err = enum(*xf.Server.Handling, 1); err != nil {
			return f, err
		}
	}
	if xf.Part != nil {
		if f.ProfilePart, err = enum(*xf.Part, 1); err != nil {
			return f, err
		}
	}
	if xf.Trigger == nil {
		return f, nil
	}
	t := &Trigger{}
	if t.CNF, err = boolean(xf.Trigger.CNF); err != nil {
		return f, err
	}
	if len(xf.Trigger.SPTs) == 0 {
		return f, ErrProfile
	}
	for _, xs := range xf.Trigger.SPTs {
		s, err := spt(xs)
		if err != nil {
			return f, err
		}
		t.SPTs = append(t.SPTs, s)
	}
	f.Trigger = t
	return f, nil
}

func spt(xs xmlSPT) (SPT, error) {
	var s SPT
	var err error
	if xs.Negated != nil {
		if s.Negated, err = boolean(*xs.Negated); err != nil {
			return s, err
		}
	}
	if len(xs.Groups) == 0 {
		return s, ErrProfile
	}
	for _, g := range xs.Groups {
		n, err := number(g)
		if err != nil {
			return s, err
		}
		s.Groups = append(s.Groups, n)
	}
	set := 0
	if xs.URI != nil {
		set++
		s.Kind, s.Value = "RequestURI", strings.TrimSpace(*xs.URI)
	}
	if xs.Method != nil {
		set++
		s.Kind, s.Value = "Method", strings.TrimSpace(*xs.Method)
	}
	if xs.Header != nil {
		set++
		s.Kind, s.Value = "SIPHeader", strings.TrimSpace(xs.Header.Header)
		if xs.Header.Content != nil {
			s.Content, s.HasContent = *xs.Header.Content, true
		}
	}
	if xs.Case != nil {
		set++
		s.Kind = "SessionCase"
		if s.Case, err = enum(*xs.Case, 4); err != nil {
			return s, err
		}
	}
	if xs.SDP != nil {
		set++
		s.Kind, s.Value = "SessionDescription", strings.TrimSpace(xs.SDP.Line)
		if xs.SDP.Content != nil {
			s.Content, s.HasContent = *xs.SDP.Content, true
		}
	}
	if set != 1 || s.Kind != "SessionCase" && s.Value == "" {
		return s, ErrProfile // an xs:choice of exactly one
	}
	if len(xs.Ext.Types) > 2 {
		return s, ErrProfile // maxOccurs 2
	}
	for _, v := range xs.Ext.Types {
		n, err := enum(v, 2)
		if err != nil {
			return s, err
		}
		s.RegistrationTypes = append(s.RegistrationTypes, n)
	}
	return s, nil
}

// boolean is xs:boolean: "true", "false", "1", "0".
func boolean(v string) (bool, error) {
	switch strings.TrimSpace(v) {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	}
	return false, ErrProfile
}

// number is a non-negative xs:int.
func number(v string) (int, error) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 9 || strings.TrimLeft(v, "0123456789") != "" {
		return 0, ErrProfile
	}
	n := 0
	for _, c := range v {
		n = n*10 + int(c-'0')
	}
	return n, nil
}

// enum is a number from 0 to max.
func enum(v string, max int) (int, error) {
	n, err := number(v)
	if err != nil || n > max {
		return 0, ErrProfile
	}
	return n, nil
}
