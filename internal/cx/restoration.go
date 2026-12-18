package cx

import (
	"encoding/binary"
	"time"

	"vectorcore-ims/internal/diameter/codec"
)

// S-CSCF Restoration Information: what an S-CSCF stores in the HSS to serve
// the user again after it, or another S-CSCF in its place, starts empty
// (TS 23.380 §4.6; TS 29.228 §7.21; TS 29.229 §6.3.46 to §6.3.52, §6.3.62,
// §6.3.70, §6.3.71).

// TS 29.229 table 6.3.1 — V set, M not set.
const (
	avpRestorationInfo   uint32 = 639 // SCSCF-Restoration-Info
	avpPath              uint32 = 640
	avpContact           uint32 = 641
	avpSubscription      uint32 = 642 // Subscription-Info
	avpCallID            uint32 = 643
	avpFrom              uint32 = 644
	avpTo                uint32 = 645
	avpRecordRoute       uint32 = 646
	avpOneRegistration   uint32 = 649 // Restoration-Info
	avpInitialCSeq       uint32 = 654
	avpPCSCFSubscription uint32 = 660
	avpTimeOut           uint32 = 661 // Registration-Time-Out
)

// featureIMSRestoration is IMSRestorationInd, bit 2 of Feature-List-ID 1
// (TS 29.229 table 7.1.1): "If the S-CSCF does not support this feature, the
// HSS shall not send the IMS Restoration Information to the S-CSCF."
const featureIMSRestoration uint32 = 1 << 2

// The two ways an HSS refuses features it does not support (TS 29.229 §7.2.1):
// Experimental-Result DIAMETER_ERROR_FEATURE_UNSUPPORTED (§6.2.2.11) and
// Result-Code DIAMETER_AVP_UNSUPPORTED (RFC 6733 §7.1.5).
const (
	featureUnsupported uint32 = 5011
	avpUnsupported     uint32 = 5001
)

// RestorationInfo is one SCSCF-Restoration-Info: the registration of one
// private user identity. Header field values are as in SIP.
type RestorationInfo struct {
	Private  string
	Contacts []RestoredContact
	Expires  time.Time // Registration-Time-Out; zero when absent
	Scheme   string    // SIP-Authentication-Scheme
}

// RestoredContact is one Restoration-Info.
type RestoredContact struct {
	Path    string // a comma separated list
	Contact string
	CSeq    uint32 // Initial-CSeq-Sequence-Number; sent with CallID
	CallID  string
	// UE and PCSCF are the reg event subscriptions of the UE and its P-CSCF.
	UE, PCSCF *RestoredSubscription
}

// RestoredSubscription is a Subscription-Info or a P-CSCF-Subscription-Info,
// which has no RecordRoute.
type RestoredSubscription struct {
	CallID, From, To, RecordRoute, Contact string
}

func ro(code uint32, v string) *codec.AVP { return codec.NewOctetString(code, gpp, 0, []byte(v)) }

func (s *RestoredSubscription) avp(code uint32) (*codec.AVP, error) {
	list := []*codec.AVP{ro(avpCallID, s.CallID), ro(avpFrom, s.From), ro(avpTo, s.To)}
	if code == avpSubscription {
		list = append(list, ro(avpRecordRoute, s.RecordRoute))
	}
	return codec.NewGrouped(code, gpp, 0, append(list, ro(avpContact, s.Contact)))
}

func (i *RestorationInfo) avp() (*codec.AVP, error) {
	list := []*codec.AVP{str(codec.CodeUserName, 0, i.Private)}
	for _, c := range i.Contacts {
		one := []*codec.AVP{ro(avpPath, c.Path), ro(avpContact, c.Contact)}
		if c.CallID != "" {
			one = append(one, codec.NewUint32(avpInitialCSeq, gpp, 0, c.CSeq), ro(avpCallID, c.CallID))
		}
		for _, w := range []struct {
			code uint32
			sub  *RestoredSubscription
		}{{avpSubscription, c.UE}, {avpPCSCFSubscription, c.PCSCF}} {
			if w.sub == nil {
				continue
			}
			g, err := w.sub.avp(w.code)
			if err != nil {
				return nil, err
			}
			one = append(one, g)
		}
		g, err := codec.NewGrouped(avpOneRegistration, gpp, 0, one)
		if err != nil {
			return nil, err
		}
		list = append(list, g)
	}
	if !i.Expires.IsZero() {
		list = append(list, codec.NewOctetString(avpTimeOut, gpp, 0, timeData(i.Expires)))
	}
	if i.Scheme != "" {
		list = append(list, str(avpAuthScheme, gpp, i.Scheme))
	}
	return codec.NewGrouped(avpRestorationInfo, gpp, 0, list)
}

// ntpOffset is the seconds from 1900 (NTP era 0) to 1970.
const ntpOffset = 2208988800

// timeData is the Time format of RFC 6733 §4.3.1: the seconds of an NTP
// timestamp in four octets, which start again at 0 in 2036.
func timeData(t time.Time) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(t.Unix()+ntpOffset))
}

func parseTime(b []byte) time.Time {
	if len(b) != 4 {
		return time.Time{}
	}
	v := int64(binary.BigEndian.Uint32(b))
	if v&(1<<31) == 0 {
		v += 1 << 32 // after 2036 (RFC 6733 §4.3.1; RFC 4330 §3)
	}
	return time.Unix(v-ntpOffset, 0)
}

// restorationInfos reads every SCSCF-Restoration-Info of an SAA. One without
// its required children is left out.
func restorationInfos(m *codec.Message) []RestorationInfo {
	var out []RestorationInfo
	for _, x := range m.FindAVPs(avpRestorationInfo, gpp) {
		list, err := codec.DecodeGrouped(x)
		if err != nil {
			continue
		}
		var i RestorationInfo
		for _, y := range list {
			switch {
			case y.Code == codec.CodeUserName && y.VendorID == 0:
				i.Private, _ = y.String()
			case y.VendorID != gpp:
			case y.Code == avpOneRegistration:
				if c, ok := restoredContact(y); ok {
					i.Contacts = append(i.Contacts, c)
				}
			case y.Code == avpTimeOut:
				i.Expires = parseTime(y.Data)
			case y.Code == avpAuthScheme:
				i.Scheme, _ = y.String()
			}
		}
		if i.Private != "" && len(i.Contacts) > 0 {
			out = append(out, i)
		}
	}
	return out
}

func restoredContact(x *codec.AVP) (c RestoredContact, ok bool) {
	list, err := codec.DecodeGrouped(x)
	if err != nil {
		return c, false
	}
	for _, y := range list {
		if y.VendorID != gpp {
			continue
		}
		switch y.Code {
		case avpPath:
			c.Path = string(y.Data)
		case avpContact:
			c.Contact = string(y.Data)
		case avpInitialCSeq:
			c.CSeq, _ = y.Uint32()
		case avpCallID:
			c.CallID = string(y.Data)
		case avpSubscription:
			c.UE = restoredSubscription(y)
		case avpPCSCFSubscription:
			c.PCSCF = restoredSubscription(y)
		}
	}
	return c, c.Contact != ""
}

func restoredSubscription(x *codec.AVP) *RestoredSubscription {
	list, err := codec.DecodeGrouped(x)
	if err != nil {
		return nil
	}
	var s RestoredSubscription
	for _, y := range list {
		if y.VendorID != gpp {
			continue
		}
		switch y.Code {
		case avpCallID:
			s.CallID = string(y.Data)
		case avpFrom:
			s.From = string(y.Data)
		case avpTo:
			s.To = string(y.Data)
		case avpRecordRoute:
			s.RecordRoute = string(y.Data)
		case avpContact:
			s.Contact = string(y.Data)
		}
	}
	if s.CallID == "" || s.From == "" || s.To == "" || s.Contact == "" {
		return nil
	}
	return &s
}
