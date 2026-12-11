package scscf

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/sip"
)

// Initial filter criteria (TS 29.228 Annex B.2.2, B.2.3, C, F; TS 23.218 §5.2).

// service is one service profile of a registration, ready for matching.
type service struct {
	ids     []cx.PublicIdentity
	filters []filter // by Priority, lowest first
}

// filter is an initial filter criterion with its expressions compiled.
type filter struct {
	cx.Filter
	spts []spt
}

type spt struct {
	cx.SPT
	value, content *regexp.Regexp // nil when the SPT kind has none
}

// trigger is what a request is checked against: the request, its session
// case and, for a REGISTER, its registration type.
type trigger struct {
	m       *sip.Message
	session int
	regType int // cx.InitialRegistration, cx.ReRegistration or cx.DeRegistrationType
}

// compile prepares the service profiles of a user profile. An expression that
// does not compile, or two filters with one priority, make the profile
// unusable: either could send a request to the wrong server.
func compile(p *cx.Profile) ([]service, error) {
	var out []service
	for _, sp := range p.Services {
		s := service{ids: sp.Identities}
		for _, f := range sp.Filters {
			c := filter{Filter: f}
			if f.Trigger != nil {
				for _, x := range f.Trigger.SPTs {
					y, err := compileSPT(x)
					if err != nil {
						return nil, fmt.Errorf("filter priority %d: %w", f.Priority, err)
					}
					c.spts = append(c.spts, y)
				}
			}
			s.filters = append(s.filters, c)
		}
		// TS 29.228 Annex B.2.2 — filters are assessed by Priority, lowest
		// number first; "The same priority shall not be assigned to more than
		// one initial Filter Criterion."
		slices.SortStableFunc(s.filters, func(a, b filter) int { return a.Priority - b.Priority })
		for i := 1; i < len(s.filters); i++ {
			if s.filters[i].Priority == s.filters[i-1].Priority {
				return nil, fmt.Errorf("two filters with priority %d", s.filters[i].Priority)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// compileSPT compiles the expressions of TS 29.228 Annex F: POSIX extended
// regular expressions. Go's POSIX syntax is ERE; Match finds the expression
// anywhere in the text, as POSIX regexec does.
func compileSPT(x cx.SPT) (spt, error) {
	s := spt{SPT: x}
	var err error
	switch x.Kind {
	case "RequestURI":
		s.value, err = regexp.CompilePOSIX(x.Value)
	case "SIPHeader":
		// RFC 3261 §7.3.1 — header field names are case-insensitive, so the
		// name is matched without case. Annex F does not say; matching with
		// case would depend on how the sender spelled the name. POSIX syntax
		// has no case flag: the expression is checked as ERE, then compiled
		// with the flag (only whether it matches is used, and that is the
		// same for leftmost-first and leftmost-longest).
		if _, err = regexp.CompilePOSIX(x.Value); err == nil {
			s.value, err = regexp.Compile("(?i)" + x.Value)
		}
		if err == nil && x.HasContent {
			s.content, err = regexp.CompilePOSIX(x.Content)
		}
	case "SessionDescription":
		if s.value, err = regexp.CompilePOSIX(x.Value); err == nil && x.HasContent {
			s.content, err = regexp.CompilePOSIX(x.Content)
		}
	}
	if err != nil {
		return s, fmt.Errorf("%s expression: %w", x.Kind, err)
	}
	return s, nil
}

// registered reports whether a filter belongs to the registered profile:
// ProfilePartIndicator REGISTERED, or absent (the common part; Annex B.2.2).
func (f filter) registered() bool { return f.ProfilePart != 1 }

// part reports whether the filter belongs to the part of the profile in use:
// TS 29.228 Annex B — ProfilePartIndicator REGISTERED (0) or UNREGISTERED (1)
// "indicating if the iFC is a part of the registered or unregistered user
// profile"; "If ProfilePartIndicator is missing from the iFC, the iFC is
// considered to be relevant to both". unreg: the user is not registered.
func (f filter) part(unreg bool) bool {
	if unreg {
		return f.ProfilePart != 0
	}
	return f.registered()
}

// matches is TS 29.228 Annex B.2.2 and C: no trigger point always matches;
// CNF is an AND of groups that each OR their SPTs, DNF an OR of groups that
// each AND theirs. An SPT may be in several groups (Annex B.2.3).
func (f filter) matches(t trigger) bool {
	if f.Trigger == nil {
		return true
	}
	groups := map[int]bool{}
	var order []int
	for _, s := range f.spts {
		r := s.matches(t)
		for _, g := range s.Groups {
			v, seen := groups[g]
			if !seen {
				order = append(order, g)
				groups[g] = r
				continue
			}
			if f.Trigger.CNF {
				groups[g] = v || r
			} else {
				groups[g] = v && r
			}
		}
	}
	for _, g := range order {
		if f.Trigger.CNF && !groups[g] {
			return false
		}
		if !f.Trigger.CNF && groups[g] {
			return true
		}
	}
	return f.Trigger.CNF
}

// matches checks one SPT, negation included (Annex B.2.3).
func (s spt) matches(t trigger) bool {
	var r bool
	switch s.Kind {
	case "RequestURI":
		r = s.value.MatchString(uriTarget(t.m.RequestURI))
	case "Method":
		// RFC 3261 §7.1 — the method is case-sensitive.
		r = t.m.Method == s.Value
		// Annex B.2.3 — RegistrationType narrows a REGISTER Method SPT; on
		// any other SPT it may be discarded.
		if r && s.Value == "REGISTER" && len(s.RegistrationTypes) > 0 {
			r = slices.Contains(s.RegistrationTypes, t.regType)
		}
	case "SIPHeader":
		r = s.header(t.m)
	case "SessionCase":
		r = t.session == s.Case
	case "SessionDescription":
		r = s.sdp(t.m)
	}
	return r != s.Negated
}

// uriTarget is what a RequestURI SPT is matched against (Annex F): the
// hostport of a SIP URI, or the telephone-subscriber of a tel URI.
func uriTarget(v string) string {
	u, err := sip.ParseURI(v)
	switch {
	case err != nil:
		return v
	case u.Scheme == "tel":
		return u.Opaque
	case u.Port != 0:
		return fmt.Sprintf("%s:%d", u.Host, u.Port)
	}
	return u.Host
}

// header is a SIPHeader SPT (Annex F): each header field on its own, and
// each value of a comma-separated list on its own; a match of any is a match.
// Without Content the SPT is the presence of the header field.
//
// OPEN: TS 29.228 Annex F — "If the SIP header contains several header-values
// in a comma-separated list" does not say which header fields are lists. The
// value is split wherever it reads as a list, so a single value with a comma
// in it (User-Agent, for one) is matched in parts.
func (s spt) header(m *sip.Message) bool {
	for _, h := range m.Headers {
		if !s.value.MatchString(h.Name) {
			continue
		}
		if s.content == nil {
			return true
		}
		one := sip.Message{Headers: []sip.Header{h}}
		values, err := one.List(h.Name)
		if err != nil {
			values = []string{h.Value}
		}
		for _, v := range values {
			if s.content.MatchString(lws(v)) {
				return true
			}
		}
	}
	return false
}

// lws reduces linear white space to one space (Annex F).
func lws(v string) string { return strings.Join(strings.Fields(v), " ") }

// sdp is a SessionDescription SPT (Annex F): each "type=value" line of an
// SDP body on its own.
func (s spt) sdp(m *sip.Message) bool {
	ct, _, _ := strings.Cut(m.Get("Content-Type"), ";")
	if !strings.EqualFold(strings.TrimSpace(ct), "application/sdp") {
		return false // OPEN: SDP inside a multipart body is not looked at.
	}
	for _, line := range strings.Split(string(m.Body), "\n") {
		typ, value, ok := strings.Cut(strings.TrimRight(line, "\r"), "=")
		if !ok || !s.value.MatchString(typ) {
			continue
		}
		if s.content == nil || s.content.MatchString(value) {
			return true
		}
	}
	return false
}
