package scscf

// Settings returns the settings in use.
func (s *SCSCF) Settings() Settings { return s.set }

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
