package ibcf

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/sipreg"
	"vectorcore-ims/internal/transport"
)

// Registration with peers (Peer.Register): plain RFC 3261 §10.2, one
// address-of-record per peer, our Contact on the outside interface with the
// AOR's user part (operator decision 2026-12-13: not RFC 6140).
//
// Calls toward a peer with no valid binding (never registered, or expired)
// get 503 here, so the BGCF can try its next exit; while a refresh fails and
// the binding has not expired yet, calls still go (operator decision
// 2026-12-13; RFC 3261 says nothing on it: local policy).
//
// OPEN: our Contact is the outside listen address; behind NAT the peer
// would need the public one (RFC 5626 outbound / a configured address):
// not built.

type peerReg struct {
	key     string // the settings it was started with
	contact string
	user    string // the Contact's user part: requests to it are for us
	c       *sipreg.Client
}

// reconcile starts, restarts and stops registrations to match set. Stopped
// ones remove their binding in the background.
func (x *IBCF) reconcile(set *Settings) {
	if x.outside == nil {
		return // before Attach: started there
	}
	x.regMu.Lock()
	defer x.regMu.Unlock()
	keep := map[string]bool{}
	for i := range set.Peers {
		p := &set.Peers[i]
		if !p.Register {
			continue
		}
		key := fmt.Sprintf("%+v|%v", *p.Registration, p.Auth)
		keep[p.Name] = true
		if old := x.regs[p.Name]; old != nil {
			if old.key == key {
				continue
			}
			go x.stopReg(old)
		}
		x.regs[p.Name] = x.startReg(set, p, key)
	}
	for name, r := range x.regs {
		if !keep[name] {
			delete(x.regs, name)
			go x.stopReg(r)
		}
	}
}

func (x *IBCF) startReg(set *Settings, p *Peer, key string) *peerReg {
	r := p.Registration
	aor, _ := sip.ParseURI(r.AOR) // checked by Validate
	registrar := r.Registrar
	if registrar == "" {
		// RFC 3261 §10.2.6 — no registrar configured: the AOR's host.
		registrar = "sip:" + hostPort(aor)
	}
	// Our Contact (§10.2.1): the outside address with the AOR's user part,
	// so that requests the peer sends to it are known as ours; the
	// registrar's transport if it names one (§19.1.1: else UDP).
	contact := strings.Replace(x.outside.Contact, "sip:", "sip:"+aor.User+"@", 1)
	if g, err := sip.ParseURI(registrar); err == nil {
		if t, ok := g.Params.Get("transport"); ok && t != "" && !strings.Contains(contact, ";transport=") {
			contact += ";transport=" + strings.ToLower(t)
		}
	}
	cfg := sipreg.Config{Registrar: registrar, AOR: r.AOR, Contact: contact,
		Expires: r.Expires, RefreshBefore: r.RefreshBefore, Retry: r.Retry, RetryMax: r.RetryMax, Timers: set.Timers,
		Resolve: func() []transport.Dest { return x.resolve(registrar) }}
	if p.Auth != nil {
		cfg.User, cfg.Password = p.Auth.User, p.Auth.Password
	}
	x.log.Info("registering with peer", "peer", p.Name, "aor", r.AOR, "registrar", registrar)
	return &peerReg{key: key, contact: contact, user: aor.User, c: sipreg.Start(cfg, x.outside.Layer, x.log.With("peer", p.Name))}
}

// stopReg removes a binding, waiting at most one transaction timeout.
func (x *IBCF) stopReg(r *peerReg) {
	ctx, cancel := context.WithTimeout(context.Background(), 64*x.set.Load().Timers.T1)
	defer cancel()
	r.c.Stop(ctx)
}

func hostPort(u sip.URI) string {
	h := u.Host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if u.Port != 0 {
		h += fmt.Sprintf(":%d", u.Port)
	}
	return h
}

// Close removes every binding (RFC 3261 §10.2.2), for a program that is
// stopping; it returns when all are answered or ctx ends.
func (x *IBCF) Close(ctx context.Context) {
	x.regMu.Lock()
	regs := x.regs
	x.regs = map[string]*peerReg{}
	x.regMu.Unlock()
	var wg sync.WaitGroup
	for _, r := range regs {
		wg.Add(1)
		go func() { defer wg.Done(); r.c.Stop(ctx) }()
	}
	wg.Wait()
}

func (x *IBCF) reg(peer string) *peerReg {
	x.regMu.Lock()
	defer x.regMu.Unlock()
	return x.regs[peer]
}

// RegStatus is the registration with a peer, if it registers.
func (x *IBCF) RegStatus(peer string) (sipreg.Status, bool) {
	if r := x.reg(peer); r != nil {
		return r.c.Status(), true
	}
	return sipreg.Status{}, false
}

// toContact reports whether a request from peer p is addressed to the
// Contact we registered with it: then the called party is in To (operator
// decision 2026-12-13, with plain registration; RFC 3261 §10 does not say
// how a trunk carries it).
func (x *IBCF) toContact(set *Settings, p *Peer, ruri string) bool {
	r := x.reg(p.Name)
	if r == nil {
		return false
	}
	u, err := sip.ParseURI(ruri)
	return err == nil && u.IsSIP() && u.HasUser && u.User == r.user && x.hostIsUs(set, u)
}
