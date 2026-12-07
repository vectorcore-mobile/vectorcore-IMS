package pcscf

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// place says which phone a request is from. Behind a NAT many phones share
// one source address (TS 24.229 F.4, F.2.2.2 NOTE 2); the phone's own address
// in its top Via tells them apart. own is "" when the phone is not behind a NAT.
type place struct {
	addr netip.Addr // the source address: the NAT's, or the phone's own
	own  string     // the phone's own address from Via, lower case
}

// placeOf is where a request from a phone comes from.
//
// TS 24.229 F.2.2.2 2) b) — the phone is behind a NAT when the sent-by host of
// its top Via is a domain name, or an address other than the source address.
func placeOf(remote netip.AddrPort, m *sip.Message) place {
	p := place{addr: remote.Addr().Unmap()}
	v, err := m.TopVia()
	if err != nil || v.Host == "" {
		return p
	}
	host := strings.Trim(v.Host, "[]")
	if a, err := netip.ParseAddr(host); err == nil && a.Unmap() == p.addr {
		return p
	}
	p.own = strings.ToLower(host)
	return p
}

// behindNAT reports whether the phone sent through a NAT.
func (w place) behindNAT() bool { return w.own != "" }

// ueAddr is the phone's own address, which the PCRF knows it by.
//
// TS 29.214 §4.4.1 NOTE 6 — "If a NAT is used, the AF obtains the IP address
// allocated to the UE via application level signalling and supplies it for the
// session binding as Framed-IP-Address". The phone wrote it in Via.
//
// OPEN: TS 29.214 §4.4.1 NOTE 6 — the AF "supplies an IP-Domain-Id value
// denoting the IP address domain behind the NAT in addition" (operator
// configurable). Not sent yet: which value would the PCRF expect?
//
// OPEN: TS 24.229 F.2.2.2 allows a domain name in Via. Which address must the
// AAR carry then? The source address is used, which the PCRF will not know.
func (w place) ueAddr() netip.Addr {
	if a, err := netip.ParseAddr(w.own); err == nil {
		return a.Unmap()
	}
	return w.addr
}

// offersTunnel reports whether Security-Client offers UDP encapsulated tunnel
// mode (TS 33.203 annex H: mod=UDP-enc-tun).
func offersTunnel(m *sip.Message) bool {
	list, _ := m.List("Security-Client")
	for _, v := range list {
		for _, p := range strings.Split(v, ";") {
			k, val, _ := strings.Cut(strings.TrimSpace(p), "=")
			if strings.EqualFold(strings.TrimSpace(k), "mod") && strings.EqualFold(strings.TrimSpace(val), "UDP-enc-tun") {
				return true
			}
		}
	}
	return false
}

// dropBehindNAT reports whether a REGISTER must be dropped without an answer.
//
// TS 24.229 F.2.2.2 2) a) — for a REGISTER "received without integrity
// protection": with IMS AKA, a phone behind a NAT that does not
// offer "UDP-enc-tun" is dropped silently, as IPsec transport mode cannot pass
// the NAT. We do not support UDP encapsulated tunnel mode, so a phone that
// offers it is dropped too.
//
// OPEN: TS 24.229 F.2.2.2 — a phone that offers UDP-enc-tun should get it.
// Not built (decision 2026-12-04: IPsec is off behind NATs).
func (p *PCSCF) dropBehindNAT(src transport.Source, w place, m *sip.Message) bool {
	return p.sec != nil && !p.protected(src) && w.behindNAT() && m.Count("Security-Client") > 0
}

// keepAlive adds RFC 6223 "keep" to the phone's Via in a response to REGISTER,
// when the phone asked for it and is behind a NAT.
//
// TS 24.229 F.4.2 — "if the UE has indicated ... support of the keep-alive
// mechanism ... according to RFC 6223, the P-CSCF shall indicate to the UE
// that it supports the keep-alive mechanism". RFC 6223 §4.4 — the value is the
// recommended keep-alive frequency in seconds.
//
// OPEN: TS 24.229 F.4.2 a), b) — a phone behind a NAT without keep-alives
// should register more often, with the P-CSCF answering some REGISTERs
// itself. Not built: NATs usually close UDP paths sooner than that helps.
func (p *PCSCF) keepAlive(r *sip.Message, w place, network string) {
	if !w.behindNAT() || r.StatusCode < 200 || r.StatusCode >= 300 {
		return
	}
	v, err := r.TopVia()
	if err != nil {
		return
	}
	if val, ok := v.Params.Get("keep"); !ok || val != "" {
		return // not asked for, or already answered
	}
	every := p.cfg().KeepUDP
	if network != "udp" {
		every = p.cfg().KeepTCP
	}
	v.Params.Set("keep", strconv.Itoa(int(every/time.Second)))
	r.SetTopVia(&v)
}
