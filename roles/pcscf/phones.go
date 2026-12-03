package pcscf

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/sip"
)

// Phone is one registration for the management API. It has the phone's number
// although the API has no login (lab decision 2026-12-03).
type Phone struct {
	Registration string
	Number       string
	Model        string // User-Agent
	Address      netip.Addr
	Network      string
	Until        time.Time
	SignedOff    bool
	Dialogs      int
	// The rest is set only with IPsec, for the set in use.
	IPsec           bool
	Integrity       string
	Encryption      string
	PhoneClientPort uint16
	PhoneServerPort uint16
	OurClientPort   uint16
	OurServerPort   uint16
	RenewalWaiting  bool // a newer set exists that the phone has not used yet
}

// Phones lists the registrations by address.
func (p *PCSCF) Phones() []Phone {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	out := make([]Phone, 0, len(p.store.byToken))
	for _, r := range p.store.byToken {
		x := Phone{Registration: short(r.token), Number: number(r.identities), Model: r.agent, Address: r.addr, Network: r.network, Until: r.until, SignedOff: r.signedOff, Dialogs: len(r.dialogs)}
		if s := r.cur; s != nil {
			x.IPsec, x.Integrity, x.Encryption = true, s.phone.Alg, s.phone.EAlg
			x.PhoneClientPort, x.PhoneServerPort = s.phone.PortC, s.phone.PortS
			x.OurClientPort, x.OurServerPort = s.ours.PortC, s.ours.PortS
			x.RenewalWaiting = r.next != nil
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b Phone) int { return a.Address.Compare(b.Address) })
	return out
}

// number is the first tel: identity, or else the default one.
func number(ids []sip.NameAddr) string {
	for _, id := range ids {
		if u, ok := strings.CutPrefix(strings.ToLower(id.URI), "tel:"); ok {
			n, _, _ := strings.Cut(u, ";")
			return n
		}
	}
	if len(ids) == 0 {
		return ""
	}
	if u, err := sip.ParseURI(ids[0].URI); err == nil {
		return u.User
	}
	return ""
}
