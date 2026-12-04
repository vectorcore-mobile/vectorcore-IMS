package pcscf

import (
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/sip"
)

// Call is one call for the management API. Like Phone, it has numbers although
// the API has no login (lab decision 2026-12-03).
type Call struct {
	ID         string
	Outgoing   bool // the phone started it
	Number     string
	Far        string // "" if not known
	Withheld   bool   // the caller asked for privacy
	Started    time.Time
	Answered   time.Time // zero until then
	PhoneCodec string    // first one agreed; "" until then
	FarCodec   string
	Transcoded bool
	RTPEngine  bool
}

// callInfo is what is shown about a call.
type callInfo struct {
	far      string
	withheld bool
	started  time.Time
	answered time.Time // guarded by store.mu
}

// Calls lists the calls, oldest first.
func (p *PCSCF) Calls() []Call {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	out := []Call{}
	for _, d := range p.store.dialogs {
		if d.call == nil {
			continue
		}
		x := Call{ID: short(d.token), Outgoing: d.originated, Number: number(d.reg.identities), Far: d.call.far,
			Withheld: d.call.withheld, Started: d.call.started, Answered: d.call.answered}
		if c := d.media; c != nil {
			c.mu.Lock()
			x.PhoneCodec, x.FarCodec, x.Transcoded = c.phoneCodec, c.farCodec, c.transcoded
			x.RTPEngine = c.relay != nil && !c.direct
			c.mu.Unlock()
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b Call) int {
		if n := a.Started.Compare(b.Started); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// called is the far side of a call from a phone.
func called(m *sip.Message) *callInfo {
	return &callInfo{far: userOf(m.RequestURI), started: time.Now()}
}

// caller is the far side of a call to a phone. The network's identity is used
// (RFC 3325 §9.1), and neither it nor From when privacy is asked for (RFC 3323 §4.2).
func caller(m *sip.Message) *callInfo {
	c := &callInfo{started: time.Now()}
	for _, v := range strings.FieldsFunc(m.Get("Privacy"), func(r rune) bool { return r == ';' || r == ',' }) {
		if v = strings.ToLower(strings.TrimSpace(v)); v == "id" || v == "user" || v == "header" {
			c.withheld = true
			return c
		}
	}
	list, _ := m.List("P-Asserted-Identity")
	for _, v := range append(list, m.Get("From")) {
		if n, err := sip.ParseNameAddr(v); err == nil {
			if c.far = userOf(n.URI); c.far != "" {
				break
			}
		}
	}
	return c
}

// userOf is the number or name in a tel: or sip: URI.
func userOf(uri string) string {
	if len(uri) > 4 && strings.EqualFold(uri[:4], "tel:") {
		n, _, _ := strings.Cut(uri[4:], ";")
		return n
	}
	u, err := sip.ParseURI(uri)
	if err != nil {
		return ""
	}
	n, _, _ := strings.Cut(u.User, ";") // parameters of a telephone number, RFC 3261 §19.1.6
	return n
}

// agreed notes the codecs of an answer that is passed on. phone and far are the
// same unless the call is transcoded.
func (c *callMedia) agreed(phone, far string, transcoded bool) {
	c.mu.Lock()
	c.phoneCodec, c.farCodec, c.transcoded = phone, far, transcoded
	c.mu.Unlock()
}
