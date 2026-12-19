package isup

import "fmt"

// Type is a message type code (Q.763 table 4).
type Type uint8

const (
	IAM  Type = 0x01 // initial address
	SAM  Type = 0x02 // subsequent address
	INR  Type = 0x03 // information request (national use)
	INF  Type = 0x04 // information (national use)
	COT  Type = 0x05 // continuity
	ACM  Type = 0x06 // address complete
	CON  Type = 0x07 // connect
	FOT  Type = 0x08 // forward transfer
	ANM  Type = 0x09 // answer
	REL  Type = 0x0C // release
	SUS  Type = 0x0D // suspend
	RES  Type = 0x0E // resume
	RLC  Type = 0x10 // release complete
	CCR  Type = 0x11 // continuity check request
	RSC  Type = 0x12 // reset circuit
	BLO  Type = 0x13 // blocking
	UBL  Type = 0x14 // unblocking
	BLA  Type = 0x15 // blocking acknowledgement
	UBA  Type = 0x16 // unblocking acknowledgement
	GRS  Type = 0x17 // circuit group reset
	CGB  Type = 0x18 // circuit group blocking
	CGU  Type = 0x19 // circuit group unblocking
	CGBA Type = 0x1A // circuit group blocking acknowledgement
	CGUA Type = 0x1B // circuit group unblocking acknowledgement
	FAR  Type = 0x1F // facility request
	FAA  Type = 0x20 // facility accepted
	FRJ  Type = 0x21 // facility reject
	LPA  Type = 0x24 // loop back acknowledgement (national use)
	GRA  Type = 0x29 // circuit group reset acknowledgement
	CQM  Type = 0x2A // circuit group query (national use)
	CQR  Type = 0x2B // circuit group query response (national use)
	CPG  Type = 0x2C // call progress
	USR  Type = 0x2D // user-to-user information
	UCIC Type = 0x2E // unequipped CIC (national use)
	CFN  Type = 0x2F // confusion
	OLM  Type = 0x30 // overload (national use)
	NRM  Type = 0x32 // network resource management
	FAC  Type = 0x33 // facility
	UPT  Type = 0x34 // user part test
	UPA  Type = 0x35 // user part available
	IDR  Type = 0x36 // identification request
	IRS  Type = 0x37 // identification response
	SGM  Type = 0x38 // segmentation
	LOP  Type = 0x40 // loop prevention
	APM  Type = 0x41 // application transport
	PRI  Type = 0x42 // pre-release information
	SDN  Type = 0x43 // subsequent directory number (national use)

	// ANSI only; see ansi.
	CVR Type = 0xEB // circuit validation response
	CVT Type = 0xEC // circuit validation test
	EXM Type = 0xED // exit
)

var typeNames = map[Type]string{
	IAM: "IAM", SAM: "SAM", INR: "INR", INF: "INF", COT: "COT", ACM: "ACM", CON: "CON", FOT: "FOT",
	ANM: "ANM", REL: "REL", SUS: "SUS", RES: "RES", RLC: "RLC", CCR: "CCR", RSC: "RSC", BLO: "BLO",
	UBL: "UBL", BLA: "BLA", UBA: "UBA", GRS: "GRS", CGB: "CGB", CGU: "CGU", CGBA: "CGBA", CGUA: "CGUA",
	FAR: "FAR", FAA: "FAA", FRJ: "FRJ", LPA: "LPA", GRA: "GRA", CQM: "CQM", CQR: "CQR", CPG: "CPG",
	USR: "USR", UCIC: "UCIC", CFN: "CFN", OLM: "OLM", NRM: "NRM", FAC: "FAC", UPT: "UPT", UPA: "UPA",
	IDR: "IDR", IRS: "IRS", SGM: "SGM", LOP: "LOP", APM: "APM", PRI: "PRI", SDN: "SDN",
	CVR: "CVR", CVT: "CVT", EXM: "EXM",
}

func (t Type) String() string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("message type %d", uint8(t))
}

// Code is a parameter name code (Q.763 table 5).
type Code uint8

const (
	TransmissionMediumRequirement  Code = 0x02
	AccessTransport                Code = 0x03
	CalledPartyNumber              Code = 0x04
	SubsequentNumber               Code = 0x05
	NatureOfConnectionIndicators   Code = 0x06
	ForwardCallIndicators          Code = 0x07
	OptionalForwardCallIndicators  Code = 0x08
	CallingPartysCategory          Code = 0x09
	CallingPartyNumber             Code = 0x0A
	RedirectingNumber              Code = 0x0B
	RedirectionNumber              Code = 0x0C
	InformationRequestIndicators   Code = 0x0E
	InformationIndicators          Code = 0x0F
	ContinuityIndicators           Code = 0x10
	BackwardCallIndicators         Code = 0x11
	CauseIndicators                Code = 0x12
	RedirectionInformation         Code = 0x13
	CircuitGroupSupervision        Code = 0x15
	RangeAndStatus                 Code = 0x16
	FacilityIndicator              Code = 0x18
	UserServiceInformation         Code = 0x1D
	UserToUserInformation          Code = 0x20
	ConnectedNumber                Code = 0x21
	SuspendResumeIndicators        Code = 0x22
	EventInformation               Code = 0x24
	CircuitStateIndicator          Code = 0x26
	AutomaticCongestionLevel       Code = 0x27
	OriginalCalledNumber           Code = 0x28
	OptionalBackwardCallIndicators Code = 0x29
	UserToUserIndicators           Code = 0x2A
	GenericNotificationIndicator   Code = 0x2C
	AccessDeliveryInformation      Code = 0x2E
	UserServiceInformationPrime    Code = 0x30
	PropagationDelayCounter        Code = 0x31
	TransmissionMediumUsed         Code = 0x35
	CallDiversionInformation       Code = 0x36
	MessageCompatibility           Code = 0x38
	ParameterCompatibility         Code = 0x39
	HopCounter                     Code = 0x3D
	TransmissionMediumPrime        Code = 0x3E
	LocationNumber                 Code = 0x3F
	RedirectionNumberRestriction   Code = 0x40
	ApplicationTransport           Code = 0x78
	GenericNumber                  Code = 0xC0 // ANSI: generic address

	// ANSI only; see ansi.
	Jurisdiction               Code = 0xC4
	GenericName                Code = 0xC7
	CircuitGroupCharacteristic Code = 0xE5
	CircuitValidationResponse  Code = 0xE6
	OriginatingLineInformation Code = 0xEA
	ChargeNumber               Code = 0xEB
)

var codeNames = map[Code]string{
	TransmissionMediumRequirement: "transmission medium requirement", AccessTransport: "access transport",
	CalledPartyNumber: "called party number", SubsequentNumber: "subsequent number",
	NatureOfConnectionIndicators: "nature of connection indicators", ForwardCallIndicators: "forward call indicators",
	OptionalForwardCallIndicators: "optional forward call indicators", CallingPartysCategory: "calling party's category",
	CallingPartyNumber: "calling party number", RedirectingNumber: "redirecting number",
	RedirectionNumber: "redirection number", InformationRequestIndicators: "information request indicators",
	InformationIndicators: "information indicators", ContinuityIndicators: "continuity indicators",
	BackwardCallIndicators: "backward call indicators", CauseIndicators: "cause indicators",
	RedirectionInformation: "redirection information", CircuitGroupSupervision: "circuit group supervision message type",
	RangeAndStatus: "range and status", FacilityIndicator: "facility indicator",
	UserServiceInformation: "user service information", UserToUserInformation: "user-to-user information",
	ConnectedNumber: "connected number", SuspendResumeIndicators: "suspend/resume indicators",
	EventInformation: "event information", CircuitStateIndicator: "circuit state indicator",
	AutomaticCongestionLevel: "automatic congestion level", OriginalCalledNumber: "original called number",
	OptionalBackwardCallIndicators: "optional backward call indicators", UserToUserIndicators: "user-to-user indicators",
	GenericNotificationIndicator: "generic notification indicator", AccessDeliveryInformation: "access delivery information",
	UserServiceInformationPrime: "user service information prime", PropagationDelayCounter: "propagation delay counter",
	TransmissionMediumUsed: "transmission medium used", CallDiversionInformation: "call diversion information",
	MessageCompatibility: "message compatibility information", ParameterCompatibility: "parameter compatibility information",
	HopCounter: "hop counter", TransmissionMediumPrime: "transmission medium requirement prime",
	LocationNumber: "location number", RedirectionNumberRestriction: "redirection number restriction",
	ApplicationTransport: "application transport", GenericNumber: "generic number",
	Jurisdiction: "jurisdiction", GenericName: "generic name",
	CircuitGroupCharacteristic: "circuit group characteristic indicator",
	CircuitValidationResponse:  "circuit validation response indicator",
	OriginatingLineInformation: "originating line information", ChargeNumber: "charge number",
}

func (c Code) String() string {
	if n, ok := codeNames[c]; ok {
		return n
	}
	return fmt.Sprintf("parameter %d", uint8(c))
}

// format is the layout of a message type: Q.763 §1.4 and tables 21 to 53.
type format struct {
	fixed    []fixed
	variable []Code
	optional bool // an optional part is possible, so its pointer is present (§1.6)
}

type fixed struct {
	code Code
	size int
}

var (
	none         = format{}
	optionalOnly = format{optional: true}
	group        = format{fixed: []fixed{{CircuitGroupSupervision, 1}}, variable: []Code{RangeAndStatus}}
	rangeOnly    = format{variable: []Code{RangeAndStatus}}
	facility     = format{fixed: []fixed{{FacilityIndicator, 1}}, optional: true}
	suspend      = format{fixed: []fixed{{SuspendResumeIndicators, 1}}, optional: true}
)

// itu has the formats of Q.763 tables 21 to 53. Pass-along (table 43) and
// charge information (table 4: "a national matter") are left out: both are for
// national use.
var itu = map[Type]format{
	ACM: {fixed: []fixed{{BackwardCallIndicators, 2}}, optional: true},                               // table 21
	ANM: optionalOnly,                                                                                // table 22
	CPG: {fixed: []fixed{{EventInformation, 1}}, optional: true},                                     // table 23
	CQR: {variable: []Code{RangeAndStatus, CircuitStateIndicator}},                                   // table 24
	GRA: rangeOnly,                                                                                   // table 25
	CFN: {variable: []Code{CauseIndicators}, optional: true},                                         // table 26
	CON: {fixed: []fixed{{BackwardCallIndicators, 2}}, optional: true},                               // table 27
	COT: {fixed: []fixed{{ContinuityIndicators, 1}}},                                                 // table 28
	FRJ: {fixed: []fixed{{FacilityIndicator, 1}}, variable: []Code{CauseIndicators}, optional: true}, // table 29
	INF: {fixed: []fixed{{InformationIndicators, 2}}, optional: true},                                // table 30
	INR: {fixed: []fixed{{InformationRequestIndicators, 2}}, optional: true},                         // table 31
	IAM: {fixed: []fixed{{NatureOfConnectionIndicators, 1}, {ForwardCallIndicators, 2},
		{CallingPartysCategory, 1}, {TransmissionMediumRequirement, 1}},
		variable: []Code{CalledPartyNumber}, optional: true}, // table 32
	REL:  {variable: []Code{CauseIndicators}, optional: true},       // table 33
	RLC:  optionalOnly,                                              // table 34
	SAM:  {variable: []Code{SubsequentNumber}, optional: true},      // table 35
	USR:  {variable: []Code{UserToUserInformation}, optional: true}, // table 36
	FOT:  optionalOnly,                                              // table 37
	RES:  suspend,                                                   // table 38
	SUS:  suspend,
	BLO:  none, // table 39
	BLA:  none,
	CCR:  none,
	LPA:  none,
	OLM:  none,
	RSC:  none,
	UBL:  none,
	UBA:  none,
	UCIC: none,
	CGB:  group, // table 40
	CGBA: group,
	CGU:  group,
	CGUA: group,
	GRS:  rangeOnly, // table 41
	CQM:  rangeOnly,
	FAA:  facility, // table 42
	FAR:  facility,
	UPT:  optionalOnly, // table 44
	UPA:  optionalOnly,
	FAC:  optionalOnly, // table 45
	NRM:  optionalOnly, // table 46
	IDR:  optionalOnly, // table 47
	IRS:  optionalOnly, // table 48
	SGM:  optionalOnly, // table 49
	LOP:  optionalOnly, // table 50
	APM:  optionalOnly, // table 51
	PRI:  optionalOnly, // table 52
	SDN:  optionalOnly, // table 53
}

// ansi has the messages whose ANSI format is known to differ from Q.763; the
// others are read as in itu.
//
// OPEN: ATIS-1000113 chapter 3 (T1.113.3) — none of this is checked against the
// standard, which we do not have. What it rests on:
//   - captures of calls between two Yate servers (2023, 2024): IAM with the user
//     service information in place of the transmission medium requirement, and
//     RLC without a pointer to optional parameters;
//   - ref: Yate libs/ysig/isup.cpp: the same, and CVT, CVR and EXM;
//   - ref: OpenSS7 src/drivers/isup.c: the codes, and CON not used in ANSI.
var ansi = map[Type]format{
	IAM: {fixed: []fixed{{NatureOfConnectionIndicators, 1}, {ForwardCallIndicators, 2}, {CallingPartysCategory, 1}},
		variable: []Code{UserServiceInformation, CalledPartyNumber}, optional: true},
	RLC: none,
	CVT: none,
	CVR: {fixed: []fixed{{CircuitValidationResponse, 1}, {CircuitGroupCharacteristic, 1}}, optional: true},
	EXM: optionalOnly,
}

// notANSI are the Q.763 messages not used in ANSI (see ansi).
var notANSI = map[Type]bool{CON: true}

func formatOf(v Variant, t Type) (format, bool) {
	if v == ANSI {
		if f, ok := ansi[t]; ok {
			return f, true
		}
		if notANSI[t] {
			return format{}, false
		}
	}
	f, ok := itu[t]
	return f, ok && (v == ITU || v == ANSI)
}
