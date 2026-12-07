package scscf

import (
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/sip"
)

// Settings returns the settings in use.
func (s *SCSCF) Settings() Settings { return *s.cfg() }

// Counts returns the subscribers held and the public identities registered.
func (s *SCSCF) Counts() (subscribers, registered int) {
	s.mu.Lock()
	list := make([]*subscriber, 0, len(s.subs))
	for _, sub := range s.subs {
		list = append(list, sub)
	}
	s.mu.Unlock()
	for _, sub := range list {
		sub.mu.Lock()
		if !sub.gone {
			subscribers++
			registered += len(sub.regs)
		}
		sub.mu.Unlock()
	}
	return subscribers, registered
}

// Subscriptions returns the reg event subscriptions held.
func (s *SCSCF) Subscriptions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.watches)
}

// User is one registered public identity, for the API.
type User struct {
	Private    string
	Public     string
	Associated []string // P-Associated-URI, the default first
	UserAgent  string   // of the last REGISTER
	Contacts   []Contact
	Servers    []Server // application servers of its filters, by priority
	Watches    int      // reg event subscriptions to the user
}

// Contact is one bound contact address.
type Contact struct {
	URI     string
	PCSCF   string // the first Path entry: the P-CSCF the phone uses
	Expires time.Time
}

// Server is the application server of one initial filter criterion.
type Server struct {
	Priority          int
	Name              string
	SessionTerminated bool // DefaultHandling
	Unregistered      bool // filter of the unregistered profile part
}

// Users returns the registrations held, sorted by private, then public identity.
func (s *SCSCF) Users() []User {
	s.mu.Lock()
	list := make([]*subscriber, 0, len(s.subs))
	for _, sub := range s.subs {
		list = append(list, sub)
	}
	s.mu.Unlock()
	var out []User
	for _, sub := range list {
		sub.mu.Lock()
		if sub.gone {
			sub.mu.Unlock()
			continue
		}
		for _, r := range sub.regs {
			u := User{Private: sub.private, Public: r.public, Associated: append([]string(nil), r.associated...), Watches: len(sub.watches)}
			if r.last != nil {
				u.UserAgent = r.last.Get("User-Agent")
			}
			for _, b := range r.bindings {
				c := Contact{URI: b.contact.URI, Expires: b.expires}
				if len(b.path) > 0 {
					if n, err := sip.ParseNameAddr(b.path[0]); err == nil {
						c.PCSCF = n.URI
					}
				}
				u.Contacts = append(u.Contacts, c)
			}
			for _, sv := range r.services {
				for _, f := range sv.filters {
					u.Servers = append(u.Servers, Server{Priority: f.Priority, Name: f.Server.Name,
						SessionTerminated: f.Server.DefaultHandling == cx.SessionTerminated, Unregistered: !f.registered()})
				}
			}
			out = append(out, u)
		}
		sub.mu.Unlock()
	}
	slices.SortFunc(out, func(a, b User) int {
		if c := strings.Compare(a.Private, b.Private); c != 0 {
			return c
		}
		return strings.Compare(a.Public, b.Public)
	})
	return out
}
