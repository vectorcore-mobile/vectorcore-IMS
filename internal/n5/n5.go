// Package n5 is the consumer side of Npcf_PolicyAuthorization (TS 29.514): an
// application function tells a PCF about the media of a session, so that the
// PDU session gets QoS flows for it.
//
// Implemented: §4.2.2.2 (create), §4.2.2.16 (signalling flow information),
// §4.2.2.18 (servUrn), §4.2.3.2 (update), §4.2.3.16 (sipForkInd), §4.2.4.2
// (delete), §4.2.5.3 (termination request from the PCF), §5.8 (features).
//
// OPEN: TS 29.514 §4.2.2.2 NOTE 10 — when a create gets no answer the PCF may
// have made the resource, but its address (Location) is unknown, so it cannot
// be deleted. The next request of the session creates again.
// OPEN: TS 29.514 §4.2.5.2 — event subscriptions ("evSubsc") and the "notify"
// callback are not used; only "terminate" is handled.
// OPEN: TS 29.514 §4.2.2.27 — P-CSCF restoration over N5 is not done.
package n5

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/sbi"
)

// collection is TS 29.514 §5.3.2: {apiRoot}/npcf-policyauthorization/v1/app-sessions.
const collection = "/npcf-policyauthorization/v1/app-sessions"

// serviceName is TS 29.514 §5.1, for discovery through an SCP.
const serviceName = "npcf-policyauthorization"

// Features are TS 29.514 table 5.8-1, by feature number.
const (
	FeatIMSSBI           = 5
	FeatProvAFsignalFlow = 7
	FeatPatchCorrection  = 28
)

// features encodes SupportedFeatures (TS 29.571 table 5.2.2-1): hexadecimal,
// features 1 to 4 in the last character.
func features(nums ...int) string {
	hi := 0
	for _, n := range nums {
		hi = max(hi, n)
	}
	digits := make([]byte, (hi+3)/4)
	for _, n := range nums {
		i := len(digits) - 1 - (n-1)/4
		digits[i] |= 1 << ((n - 1) % 4)
	}
	const hexd = "0123456789abcdef"
	for i, d := range digits {
		digits[i] = hexd[d]
	}
	return string(digits)
}

// hasFeature reads one feature from SupportedFeatures.
func hasFeature(s string, n int) bool {
	i := len(s) - 1 - (n-1)/4
	if n < 1 || i < 0 {
		return false
	}
	d, err := strconv.ParseUint(s[i:i+1], 16, 8)
	return err == nil && d&(1<<((n-1)%4)) != 0
}

// Flow is one MediaSubComponent (TS 29.514 §5.6.2.8).
type Flow struct {
	Number       int
	Descriptions []string // FlowDescription, at most two: one for each direction
	// Usage is "" (not sent), "RTCP" or "AF_SIGNALLING" (§5.6.3.14).
	Usage string
	// Status is "" (not sent) or a FlowStatus (§5.6.3.12).
	Status string
	// SigProtocol is "" (not sent) or "SIP" (AfSigProtocol of TS 29.512, table 5.6.1-2).
	SigProtocol string
}

// Media is one MediaComponent (TS 29.514 §5.6.2.7). Bandwidths are in bit/s;
// nil ones are left out.
type Media struct {
	Number       int
	Type         string // MediaType (§5.6.3.3), "" not sent
	Status       string // FlowStatus, "" not sent
	MaxUL, MaxDL *uint64
	RR, RS       *uint64
	Codecs       []string // at most two
	Flows        []Flow
}

// Request is the content of one create or update.
type Request struct {
	UE    netip.Addr
	AppID string // afAppId, or ""
	Media []Media
	// Several is sipForkInd SEVERAL_DIALOGUES; false sends SINGLE_DIALOGUE
	// after a request that had it (§4.2.3.16). Needs IMS_SBI.
	Several bool
	// ServiceURN is servUrn for an emergency session, such as "sos" (§4.2.2.18).
	ServiceURN string
	// Signalling marks a request for the signalling flows only (§4.2.2.16);
	// it announces ProvAFsignalFlow.
	Signalling bool
}

// Config holds the settings.
type Config struct {
	// PCF is the apiRoot of the PCF; "" lets the SCP find one (delegated
	// discovery, TS 29.500 §6.10.3).
	PCF string
	// DNN is sent for session binding when not "" (§4.2.2.2).
	DNN string
	// NotifyBase is the URI under which the PCF reaches us; each session's
	// notifUri is NotifyBase + "/" + its own name.
	NotifyBase string
	// AnswerTimeout is the longest wait for an answer.
	AnswerTimeout time.Duration
	// A delete that gets no final answer is sent again every RetryInterval,
	// for at most RetryFor. RetryFor 0 never sends it again.
	RetryInterval, RetryFor time.Duration
}

// Validate reports every problem at once.
func (c Config) Validate() error {
	var errs []error
	if c.PCF != "" {
		if _, err := sbi.APIRoot(c.PCF); err != nil {
			errs = append(errs, fmt.Errorf("pcf: %w", err))
		}
	}
	if _, err := sbi.APIRoot(c.NotifyBase); err != nil {
		errs = append(errs, fmt.Errorf("notify uri: %w", err))
	}
	if c.AnswerTimeout <= 0 {
		errs = append(errs, errors.New("answer timeout must be positive"))
	}
	if c.RetryFor < 0 || c.RetryFor > 0 && c.RetryInterval <= 0 {
		errs = append(errs, errors.New("retry time must not be negative, and the retry interval must be positive when it is set"))
	}
	return errors.Join(errs...)
}

// Refused means that the PCF said no: Status is the HTTP status, Cause the
// "cause" of the problem details, such as REQUESTED_SERVICE_NOT_AUTHORIZED or
// PDU_SESSION_NOT_AVAILABLE (§5.7). Status is 0 when the PCF asked for the end
// of the session before it answered the create; Cause is then the termination
// cause (§4.2.5.3).
type Refused struct {
	Status int
	Cause  string
}

func (r *Refused) Error() string { return fmt.Sprintf("n5: refused with %d %s", r.Status, r.Cause) }

// ErrNoAnswer means that no PCF gave a decision: nothing came back in time, the
// request was not delivered, or an SCP or the PCF answered with a server
// error other than a refusal.
var ErrNoAnswer = errors.New("n5: no answer")

// ErrEnded means that the session has already ended.
var ErrEnded = errors.New("n5: session ended")

// Counters are totals since start.
type Counters struct {
	Requests, Refused, NoAnswer, Terminations, DeleteFailed atomic.Uint64
}

// Doer sends one request; *sbi.Client is one.
type Doer interface {
	Do(ctx context.Context, r sbi.Request) (*sbi.Response, error)
}

// Client opens sessions and answers the PCF's callbacks.
type Client struct {
	Counters
	cfg  Config
	send Doer
	log  *slog.Logger

	mu       sync.Mutex
	sessions map[string]*Session // by our name for the session, in notifUri
	ending   sync.WaitGroup
}

// New creates a Client.
func New(cfg Config, send Doer, log *slog.Logger) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("n5: %w", err)
	}
	cfg.PCF = strings.TrimRight(cfg.PCF, "/")
	cfg.NotifyBase = strings.TrimRight(cfg.NotifyBase, "/")
	return &Client{cfg: cfg, send: send, log: log, sessions: map[string]*Session{}}, nil
}

// Open returns the number of sessions the PCF may know.
func (c *Client) Open() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sessions)
}

// Wait waits until every ended session is deleted at the PCF, or ctx ends.
func (c *Client) Wait(ctx context.Context) {
	done := make(chan struct{})
	go func() { c.ending.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Session is one Individual Application Session Context.
type Session struct {
	c          *Client
	name       string
	terminated func(cause string)

	// mu is held while a request waits for its answer, so that requests of a
	// session go one at a time.
	mu       sync.Mutex
	resource string                    // Location of the created resource; "" before
	sent     map[string]map[string]any // medComponents the PCF holds
	several  bool                      // sipForkInd SEVERAL_DIALOGUES was sent
	feats    string                    // suppFeat of the answer to the create

	state    sync.Mutex
	ended    bool
	creating bool   // the create waits for its answer
	early    string // termination cause that came while creating
}

// NewSession creates a session; nothing is sent yet. terminated is called when
// the PCF asks for the session to end (§4.2.5.3) with the termination cause;
// the session is then deleted already. It is not called when the request comes
// before the answer to the create: Authorize returns *Refused then.
func (c *Client) NewSession(terminated func(cause string)) *Session {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return &Session{c: c, name: hex.EncodeToString(b), terminated: terminated}
}

func (s *Session) isEnded() bool {
	s.state.Lock()
	defer s.state.Unlock()
	return s.ended
}

// beginCreate makes the session known to Handler. The PCF may ask for its end
// as soon as it has the create, before we have the answer: the PDU session can
// end while the PCF still waits for the SMF.
func (s *Session) beginCreate() {
	s.state.Lock()
	s.creating = true
	s.state.Unlock()
	s.c.mu.Lock()
	s.c.sessions[s.name] = s
	s.c.mu.Unlock()
}

// endCreate returns the cause of a termination request that came since
// beginCreate, or "".
func (s *Session) endCreate() string {
	s.state.Lock()
	defer s.state.Unlock()
	s.creating = false
	return s.early
}

// terminatedEarly keeps the cause for endCreate and returns true if the create
// has no answer yet.
func (s *Session) terminatedEarly(cause string) bool {
	s.state.Lock()
	defer s.state.Unlock()
	if s.creating {
		s.early = cause
	}
	return s.creating
}

func (s *Session) notifURI() string { return s.c.cfg.NotifyBase + "/" + s.name }

// bitRate is BitRate (TS 29.571 table 5.5.2-1): "<n> bps".
func bitRate(v *uint64) any {
	if v == nil {
		return nil
	}
	return strconv.FormatUint(*v, 10) + " bps"
}

// component is one MediaComponent as JSON. Attributes this package can send
// are always present; nil ones are null, so that a merge patch removes them
// (RFC 7396 §2). The create leaves the nulls out.
func (m Media) component() map[string]any {
	subs := map[string]any{}
	for _, f := range m.Flows {
		sub := map[string]any{"fNum": f.Number, "fDescs": nil, "flowUsage": nil, "fStatus": nil, "afSigProtocol": nil}
		if len(f.Descriptions) > 0 {
			sub["fDescs"] = f.Descriptions
		}
		if f.Usage != "" {
			sub["flowUsage"] = f.Usage
		}
		if f.Status != "" {
			sub["fStatus"] = f.Status
		}
		if f.SigProtocol != "" {
			sub["afSigProtocol"] = f.SigProtocol
		}
		subs[strconv.Itoa(f.Number)] = sub // §5.6.2.7 — keyed by fNum
	}
	out := map[string]any{"medCompN": m.Number, "medType": nil, "fStatus": nil, "marBwUl": bitRate(m.MaxUL),
		"marBwDl": bitRate(m.MaxDL), "rrBw": bitRate(m.RR), "rsBw": bitRate(m.RS), "codecs": nil, "medSubComps": nil}
	if len(subs) > 0 {
		out["medSubComps"] = subs
	}
	if m.Type != "" {
		out["medType"] = m.Type
	}
	if m.Status != "" {
		out["fStatus"] = m.Status
	}
	if len(m.Codecs) > 0 {
		out["codecs"] = m.Codecs
	}
	return out
}

// dropNulls removes null attributes, also in medSubComps.
func dropNulls(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		switch x := v.(type) {
		case nil:
		case map[string]any:
			out[k] = dropNulls(x)
		default:
			out[k] = v
		}
	}
	return out
}

func (r Request) components() map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, m := range r.Media {
		out[strconv.Itoa(m.Number)] = m.component() // §5.6.2.3 — keyed by medCompN
	}
	return out
}

// createBody is AppSessionContext with AppSessionContextReqData (§5.6.2.3).
func (s *Session) createBody(r Request, comps map[string]map[string]any) map[string]any {
	asc := map[string]any{
		"notifUri": s.notifURI(),
		// §5.8 — the features we support. IMS_SBI for sipForkInd and servUrn,
		// ProvAFsignalFlow for the signalling flows of §4.2.2.16.
		// PatchCorrection because updates use PATCH (§4.2.3.2): without it
		// they are only sure to work between some products (table 5.8-1). A PCF
		// that does not support it still gets the PATCH: there is no other way.
		"suppFeat": features(FeatIMSSBI, FeatPatchCorrection),
	}
	if r.Signalling {
		asc["suppFeat"] = features(FeatIMSSBI, FeatProvAFsignalFlow, FeatPatchCorrection)
	}
	// §4.2.2.2 — the UE address for session binding.
	if a := r.UE.Unmap(); a.Is4() {
		asc["ueIpv4"] = a.String()
	} else {
		asc["ueIpv6"] = a.String()
	}
	if s.c.cfg.DNN != "" {
		asc["dnn"] = s.c.cfg.DNN
	}
	if r.AppID != "" {
		asc["afAppId"] = r.AppID
	}
	if len(comps) > 0 {
		mc := map[string]any{}
		for k, v := range comps {
			mc[k] = dropNulls(v)
		}
		asc["medComponents"] = mc
	}
	if r.Several {
		asc["sipForkInd"] = "SEVERAL_DIALOGUES"
	}
	if r.ServiceURN != "" {
		asc["servUrn"] = r.ServiceURN
	}
	return map[string]any{"ascReqData": asc}
}

func subsOf(c map[string]any) map[string]any {
	m, _ := c["medSubComps"].(map[string]any)
	return m
}

// patchBody is AppSessionContextUpdateDataPatch (§5.6.2.5, merge patch,
// RFC 7396): changed components in full, dropped ones as null; nil when
// nothing changed.
func (s *Session) patchBody(r Request, comps map[string]map[string]any) map[string]any {
	mc := map[string]any{}
	for k, v := range comps {
		old, ok := s.sent[k]
		if ok && reflect.DeepEqual(old, v) {
			continue
		}
		c := map[string]any{}
		for a, x := range v {
			c[a] = x
		}
		// Sub-components the PCF holds and that are gone become null.
		subs := map[string]any{}
		for n, sub := range subsOf(v) {
			subs[n] = sub
		}
		if ok {
			for n := range subsOf(old) {
				if _, keep := subs[n]; !keep {
					subs[n] = nil
				}
			}
		}
		if len(subs) > 0 {
			c["medSubComps"] = subs
		}
		mc[k] = c
	}
	for k := range s.sent {
		if _, ok := comps[k]; !ok {
			mc[k] = nil
		}
	}
	asc := map[string]any{}
	if len(mc) > 0 {
		asc["medComponents"] = mc
	}
	// §4.2.3.16 — only with IMS_SBI.
	if hasFeature(s.feats, FeatIMSSBI) && r.Several != s.several {
		if r.Several {
			asc["sipForkInd"] = "SEVERAL_DIALOGUES"
		} else {
			asc["sipForkInd"] = "SINGLE_DIALOGUE"
		}
	}
	if len(asc) == 0 {
		return nil
	}
	return map[string]any{"ascReqData": asc}
}

func (s *Session) do(r sbi.Request) (*sbi.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.c.cfg.AnswerTimeout)
	defer cancel()
	return s.c.send.Do(ctx, r)
}

// outcome sorts an answer: nil for success, *Refused or ErrNoAnswer.
//
// §5.7, TS 29.500 §5.2.7 — 4xx is a refusal of the request; 500 with
// PDU_SESSION_NOT_AVAILABLE is the PCF's failed session binding (§4.2.2.2).
// Other 5xx, and anything else, say nothing about the service information.
func outcome(resp *sbi.Response) error {
	switch {
	case resp.Status/100 == 2:
		return nil
	case resp.Status/100 == 4:
		return &Refused{resp.Status, sbi.ProblemOf(resp).Cause}
	case resp.Status == http.StatusInternalServerError:
		if p := sbi.ProblemOf(resp); p.Cause == "PDU_SESSION_NOT_AVAILABLE" {
			return &Refused{resp.Status, p.Cause}
		}
	}
	return ErrNoAnswer
}

// Authorize creates the session at the PCF, or updates it with what changed.
// It returns nil, *Refused, ErrNoAnswer or ErrEnded.
func (s *Session) Authorize(r Request) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isEnded() {
		return ErrEnded
	}
	comps := r.components()
	var req sbi.Request
	first := s.resource == ""
	if first {
		b, _ := json.Marshal(s.createBody(r, comps))
		// §4.2.2.2 — POST to the collection. TS 29.500 §6.10.3.2 — through an SCP
		// that discovers the PCF, say what to look for.
		req = sbi.Request{Method: http.MethodPost, Target: s.c.cfg.PCF + collection, ContentType: "application/json", Body: b,
			Discovery: map[string]string{"target-nf-type": "PCF", "service-names": serviceName}}
	} else {
		body := s.patchBody(r, comps)
		if body == nil {
			return nil // TS 29.513 §7.2.3 / TS 29.213 §6.2 NOTE 7: nothing changed
		}
		b, _ := json.Marshal(body)
		// §4.2.3.2 — PATCH with a merge patch (§5.3.3.3.2).
		req = sbi.Request{Method: http.MethodPatch, Target: s.resource, ContentType: "application/merge-patch+json", Body: b}
	}
	if first {
		s.beginCreate()
		defer func() {
			if cause := s.endCreate(); cause != "" {
				// §4.2.5.3 — the session is over before it began. End, called by
				// Handler, deletes it.
				err = &Refused{Cause: cause}
			} else if err != nil {
				s.c.forget(s)
			}
		}()
	}
	s.c.Requests.Add(1)
	resp, err := s.do(req)
	if err != nil {
		s.c.NoAnswer.Add(1)
		s.c.log.Warn("n5 no answer", "session", s.name, "err", err)
		return ErrNoAnswer
	}
	if err := outcome(resp); err != nil {
		var no *Refused
		if errors.As(err, &no) {
			s.c.Refused.Add(1)
			s.c.log.Warn("n5 refused", "session", s.name, "status", resp.Status, "cause", no.Cause)
		} else {
			s.c.NoAnswer.Add(1)
			s.c.log.Warn("n5 no decision", "session", s.name, "status", resp.Status, "cause", sbi.ProblemOf(resp).Cause)
		}
		return err
	}
	if first {
		// §4.2.2.2 — 201 with the resource's URI in Location.
		loc := resp.Header.Get("Location")
		if resp.Status != http.StatusCreated || loc == "" {
			s.c.NoAnswer.Add(1)
			s.c.log.Warn("n5 create without a resource", "session", s.name, "status", resp.Status)
			return ErrNoAnswer
		}
		s.resource = loc
		var asc struct {
			AscRespData struct {
				SuppFeat string `json:"suppFeat"`
			} `json:"ascRespData"`
		}
		_ = json.Unmarshal(resp.Body, &asc)
		s.feats = asc.AscRespData.SuppFeat
	}
	s.sent = comps
	s.several = r.Several
	s.c.log.Info("n5 accepted", "session", s.name, "status", resp.Status, "first", first)
	return nil
}

func (c *Client) forget(s *Session) {
	c.mu.Lock()
	if c.sessions[s.name] == s {
		delete(c.sessions, s.name)
	}
	c.mu.Unlock()
}

// End deletes the session at the PCF. It does not block and may be called more
// than once.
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
		s.mu.Lock() // the answer to a request on the way comes first
		defer s.mu.Unlock()
		defer s.c.forget(s)
		if s.resource == "" {
			return
		}
		// §4.2.4.2 — POST {resource}/delete.
		req := sbi.Request{Method: http.MethodPost, Target: s.resource + "/delete"}
		give := time.Now().Add(s.c.cfg.RetryFor)
		for try := 1; ; try++ {
			resp, err := s.do(req)
			again := err != nil
			if err == nil {
				switch {
				case resp.Status/100 == 2:
					s.c.log.Info("n5 deleted", "session", s.name, "try", try)
					return
				case resp.Status == http.StatusNotFound:
					// The PCF no longer has it (TS 29.500 §5.2.7.2).
					s.c.log.Info("n5 already gone at the PCF", "session", s.name, "try", try)
					return
				case resp.Status/100 == 5, resp.Status == http.StatusTooManyRequests:
					// TS 29.500 §5.2.7.2 — may work later.
					err, again = fmt.Errorf("status %d", resp.Status), true
				default:
					err = fmt.Errorf("status %d", resp.Status)
				}
			}
			if !again || s.c.cfg.RetryFor == 0 || time.Now().Add(s.c.cfg.RetryInterval).After(give) {
				s.c.DeleteFailed.Add(1)
				s.c.log.Warn("n5 session not deleted at the PCF", "session", s.name, "err", err, "tries", try)
				return
			}
			if try == 1 {
				s.c.log.Warn("n5 session not deleted yet; trying again", "session", s.name, "err", err, "every", s.c.cfg.RetryInterval)
			}
			time.Sleep(s.c.cfg.RetryInterval)
		}
	}()
}

// Handler answers the PCF's callbacks under NotifyBase's path:
// POST {notifUri}/terminate (§5.5.3). Other requests get 404.
func (c *Client) Handler() http.Handler {
	base := "/"
	if u, err := url.Parse(c.cfg.NotifyBase); err == nil && u.Path != "" {
		base = strings.TrimRight(u.Path, "/") + "/"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, base)
		name, op, ok2 := strings.Cut(rest, "/")
		if !ok || !ok2 || r.Method != http.MethodPost || op != "terminate" {
			sbi.WriteProblem(w, http.StatusNotFound, "RESOURCE_URI_STRUCTURE_NOT_FOUND", "")
			return
		}
		c.mu.Lock()
		s := c.sessions[name]
		c.mu.Unlock()
		if s == nil {
			// TS 29.500 table 5.2.7.2-1 — the session is not known (any more).
			sbi.WriteProblem(w, http.StatusNotFound, "RESOURCE_CONTEXT_NOT_FOUND", "")
			return
		}
		var info struct {
			TermCause string `json:"termCause"`
			ResURI    string `json:"resUri"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&info); err != nil || info.TermCause == "" {
			sbi.WriteProblem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "TerminationInfo")
			return
		}
		// §5.5.3.3.1, Annex A (OpenAPI) — 204 No Content.
		w.WriteHeader(http.StatusNoContent)
		c.Terminations.Add(1)
		c.log.Warn("n5 session terminated by the PCF", "session", name, "cause", info.TermCause)
		early := s.terminatedEarly(info.TermCause)
		// §4.2.5.3 — the PCF expects the delete (§4.2.4.2) that follows.
		s.End()
		if !early && s.terminated != nil {
			go s.terminated(info.TermCause)
		}
	})
}
