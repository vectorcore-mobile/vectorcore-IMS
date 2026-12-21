package h248

import "strings"

// Token is a keyword of the text encoding in its long and short form
// (H.248.1 Annex B.2, the *Token rules). The ABNF is case insensitive; a
// receiver accepts both forms (TS 29.332 table A.9/1).
type Token struct{ Long, Short string }

// Is reports whether s is t in either form.
func (t Token) Is(s string) bool {
	return strings.EqualFold(s, t.Long) || (t.Short != "" && strings.EqualFold(s, t.Short))
}

func (t Token) String() string { return t.Long }

// H.248.1 Annex B.2 — the tokens, named after their ABNF rule.
var (
	AddToken                        = Token{"Add", "A"}
	AndAUDITSelectToken             = Token{"ANDLgc", ""}
	AuditToken                      = Token{"Audit", "AT"}
	AuditCapToken                   = Token{"AuditCapability", "AC"}
	AuditValueToken                 = Token{"AuditValue", "AV"}
	AuthToken                       = Token{"Authentication", "AU"}
	BothToken                       = Token{"Both", "B"}
	BothwayToken                    = Token{"Bothway", "BW"}
	BriefToken                      = Token{"Brief", "BR"}
	BufferToken                     = Token{"Buffer", "BF"}
	CtxToken                        = Token{"Context", "C"}
	ContextAuditToken               = Token{"ContextAudit", "CA"}
	ContextAttrToken                = Token{"ContextAttr", "CT"}
	ContextListToken                = Token{"ContextList", "CLT"}
	DigitMapToken                   = Token{"DigitMap", "DM"}
	DirectionToken                  = Token{"SPADirection", "SPADI"}
	DisconnectedToken               = Token{"Disconnected", "DC"}
	DelayToken                      = Token{"Delay", "DL"}
	DurationToken                   = Token{"Duration", "DR"}
	EmbedToken                      = Token{"Embed", "EM"}
	EmergencyToken                  = Token{"Emergency", "EG"}
	EmergencyOffToken               = Token{"EmergencyOff", "EGO"}
	EmergencyValueToken             = Token{"EmergencyValue", "EGV"}
	ErrorToken                      = Token{"Error", "ER"}
	EventBufferToken                = Token{"EventBuffer", "EB"}
	EventsToken                     = Token{"Events", "E"}
	ExternalToken                   = Token{"External", "EX"}
	FailoverToken                   = Token{"Failover", "FL"}
	ForcedToken                     = Token{"Forced", "FO"}
	GracefulToken                   = Token{"Graceful", "GR"}
	H221Token                       = Token{"H221", ""}
	H223Token                       = Token{"H223", ""}
	H226Token                       = Token{"H226", ""}
	HandOffToken                    = Token{"HandOff", "HO"}
	IEPSToken                       = Token{"IEPSCall", "IEPS"}
	ImmAckRequiredToken             = Token{"ImmAckRequired", "IA"}
	InactiveToken                   = Token{"Inactive", "IN"}
	InternalToken                   = Token{"Internal", "IT"}
	IntsigDelayToken                = Token{"Intersignal", "SPAIS"}
	IsolateToken                    = Token{"Isolate", "IS"}
	InSvcToken                      = Token{"InService", "IV"}
	InterruptByEventToken           = Token{"IntByEvent", "IBE"}
	InterruptByNewSignalsDescrToken = Token{"IntBySigDescr", "IBS"}
	IterationToken                  = Token{"Iteration", "IR"}
	KeepActiveToken                 = Token{"KeepActive", "KA"}
	LocalToken                      = Token{"Local", "L"}
	LocalControlToken               = Token{"LocalControl", "O"}
	LockStepToken                   = Token{"LockStep", "SP"}
	LoopbackToken                   = Token{"Loopback", "LB"}
	MediaToken                      = Token{"Media", "M"}
	MegacopToken                    = Token{"MEGACO", "!"}
	MessageSegmentToken             = Token{"Segment", "SM"}
	MethodToken                     = Token{"Method", "MT"}
	MgcIdToken                      = Token{"MgcIdToTry", "MG"}
	ModeToken                       = Token{"Mode", "MO"}
	ModifyToken                     = Token{"Modify", "MF"}
	ModemToken                      = Token{"Modem", "MD"}
	MoveToken                       = Token{"Move", "MV"}
	MTPToken                        = Token{"MTP", ""}
	MuxToken                        = Token{"Mux", "MX"}
	NeverNotifyToken                = Token{"NeverNotify", "NBNN"}
	NotifyToken                     = Token{"Notify", "N"}
	NotifyCompletionToken           = Token{"NotifyCompletion", "NC"}
	NotifyImmediateToken            = Token{"ImmediateNotify", "NBIN"}
	NotifyRegulatedToken            = Token{"RegulatedNotify", "NBRN"}
	Nx64kToken                      = Token{"Nx64Kservice", "N64"}
	ObservedEventsToken             = Token{"ObservedEvents", "OE"}
	OnewayToken                     = Token{"Oneway", "OW"}
	OnewayBothToken                 = Token{"OnewayBoth", "OWB"}
	OnewayExternalToken             = Token{"OnewayExternal", "OWE"}
	OnOffToken                      = Token{"OnOff", "OO"}
	OrAUDITselectToken              = Token{"ORLgc", ""}
	OtherReasonToken                = Token{"OtherReason", "OR"}
	OutOfSvcToken                   = Token{"OutOfService", "OS"}
	PackagesToken                   = Token{"Packages", "PG"}
	PendingToken                    = Token{"Pending", "PN"}
	PriorityToken                   = Token{"Priority", "PR"}
	ProfileToken                    = Token{"Profile", "PF"}
	ReasonToken                     = Token{"Reason", "RE"}
	RecvonlyToken                   = Token{"ReceiveOnly", "RC"}
	ReplyToken                      = Token{"Reply", "P"}
	ResetEventsDescriptorToken      = Token{"ResetEventsDescriptor", "RSE"}
	RestartToken                    = Token{"Restart", "RS"}
	RemoteToken                     = Token{"Remote", "R"}
	RequestIDToken                  = Token{"SPARequestID", "SPARQ"}
	ReservedGroupToken              = Token{"ReservedGroup", "RG"}
	ReservedValueToken              = Token{"ReservedValue", "RV"}
	SegmentationCompleteToken       = Token{"END", "&"}
	SendonlyToken                   = Token{"SendOnly", "SO"}
	SendrecvToken                   = Token{"SendReceive", "SR"}
	ServicesToken                   = Token{"Services", "SV"}
	ServiceStatesToken              = Token{"ServiceStates", "SI"}
	ServiceChangeIncompleteToken    = Token{"ServiceChangeInc", "SIC"}
	ServiceChangeToken              = Token{"ServiceChange", "SC"}
	ServiceChangeAddressToken       = Token{"ServiceChangeAddress", "AD"}
	SignalListToken                 = Token{"SignalList", "SL"}
	SignalsToken                    = Token{"Signals", "SG"}
	SignalTypeToken                 = Token{"SignalType", "SY"}
	StatsToken                      = Token{"Statistics", "SA"}
	StreamToken                     = Token{"Stream", "ST"}
	SubtractToken                   = Token{"Subtract", "S"}
	SynchISDNToken                  = Token{"SynchISDN", "SN"}
	TerminationStateToken           = Token{"TerminationState", "TS"}
	TestToken                       = Token{"Test", "TE"}
	TimeOutToken                    = Token{"TimeOut", "TO"}
	TopologyToken                   = Token{"Topology", "TP"}
	TransToken                      = Token{"Transaction", "T"}
	ResponseAckToken                = Token{"TransactionResponseAck", "K"}
	V18Token                        = Token{"V18", ""}
	V22Token                        = Token{"V22", ""}
	V22bisToken                     = Token{"V22b", ""}
	V32Token                        = Token{"V32", ""}
	V32bisToken                     = Token{"V32b", ""}
	V34Token                        = Token{"V34", ""}
	V76Token                        = Token{"V76", ""}
	V90Token                        = Token{"V90", ""}
	V91Token                        = Token{"V91", ""}
	VersionToken                    = Token{"Version", "V"}
)
