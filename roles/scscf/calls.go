package scscf

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/sip"
)

// Call is one answered call of one served user, for the management API. A
// call between two of our users is two calls here, one originating and one
// terminating (TS 24.229 §5.4.3.2, §5.4.3.3), as on the P-CSCF. Like the
// users list, it has numbers although the API has no login (lab decision
// 2026-12-03).
type Call struct {
	ID string
	// CallIDs are the SIP Call-IDs, first pass first: one, or more when an
	// application server acting as a B2BUA started a new dialog.
	CallIDs  []string
	Outgoing bool   // originating session: the served user called
	User     string // the served user's number or name
	Far      string // "" if not known
	Withheld bool   // the caller asked for privacy
	Started  time.Time
	Answered time.Time
}

// callInfo is the far side of a call, as seen from the served user.
type callInfo struct {
	far      string
	withheld bool
}

// farSide is the far side from the initial INVITE: the called party of an
// originating session (Request-URI), the caller of a terminating one, by the
// network's identity (RFC 3325 §9.1) and not at all when privacy is asked
// for (RFC 3323 §4.2).
func farSide(m *sip.Message, session int) callInfo {
	if session != cx.TerminatingRegistered {
		return callInfo{far: userOf(m.RequestURI)}
	}
	for _, v := range strings.FieldsFunc(m.Get("Privacy"), func(r rune) bool { return r == ';' || r == ',' }) {
		if v = strings.ToLower(strings.TrimSpace(v)); v == "id" || v == "user" || v == "header" {
			return callInfo{withheld: true}
		}
	}
	ids, _ := m.List("P-Asserted-Identity")
	for _, v := range append(ids, m.Get("From")) {
		if n, err := sip.ParseNameAddr(v); err == nil {
			if f := userOf(n.URI); f != "" {
				return callInfo{far: f}
			}
		}
	}
	return callInfo{}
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

// passOf is the pass number in a leg name made by leg: "orig" 1, "term3" 3.
func passOf(leg string) int {
	n, err := strconv.Atoi(strings.TrimLeft(leg, "abcdefghijklmnopqrstuvwxyz"))
	if err != nil || n < 1 {
		return 1
	}
	return n
}

// Calls lists the answered calls, oldest first. A request that came back
// from an application server is record-routed again (§5.4.3.2 step 13), so
// one call of one user can hold several dialogs here, one per pass, and an
// application server acting as a B2BUA can change the Call-ID between them.
// They are one call: dialogs of the same chain are shown once, from the
// first pass, the one nearest the served user's side on the originating
// side and nearest the caller on the terminating side.
func (s *SCSCF) Calls() []Call {
	s.dlgMu.Lock()
	first := map[*chain]*dialog{}
	all := map[*chain][]*dialog{}
	for _, d := range s.dialogs {
		if d.ch == nil {
			continue
		}
		all[d.ch] = append(all[d.ch], d)
		if f := first[d.ch]; f == nil || d.pass < f.pass || d.pass == f.pass && d.key < f.key {
			first[d.ch] = d
		}
	}
	out := make([]Call, 0, len(first))
	for _, d := range first {
		id := sha256.Sum256([]byte(d.key))
		user := userOf(d.ch.served)
		if user == "" {
			user = d.ch.served
		}
		ds := all[d.ch]
		slices.SortFunc(ds, func(a, b *dialog) int { return a.pass - b.pass })
		var ids []string
		for _, x := range ds {
			if !slices.Contains(ids, x.callID) {
				ids = append(ids, x.callID)
			}
		}
		out = append(out, Call{ID: hex.EncodeToString(id[:6]), CallIDs: ids, Outgoing: d.ch.session != cx.TerminatingRegistered,
			User: user, Far: d.info.far, Withheld: d.info.withheld, Started: d.started, Answered: d.answered})
	}
	s.dlgMu.Unlock()
	slices.SortFunc(out, func(a, b Call) int {
		if n := a.Started.Compare(b.Started); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}
