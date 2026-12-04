# Quirks

Each one needs an evidence pcap (CLAUDE.md §5).

## Security-Server lists only suites the phone also offers

- Behaviour: `roles/pcscf/ipsec.go`, always on, no flag (operator decision 2026-12-04;
  CLAUDE.md §5 asks for a flag). The admin chooses our suites in `ipsec.suites`.
- Departs from: RFC 3329 §2.3.1 (the list must not depend on the phone's), TS 24.229
  §5.2.2.2 3) (static list), TS 33.203 §7.2 (all we support).
- Device: Sonim XP5800. It closes the connection after a 401 whose list has AES-GCM,
  which it does not offer. It registers when the list has only AES-CBC and NULL. Lists
  with AES-GMAC failed too, but there is no capture of that.
- Why not leave AES-GCM out for everyone: phones that have it would get AES-CBC.
- Risk: if a phone's first message is cut to weaker suites on the way, the phone no
  longer sees the stronger ones in our list. The phone repeats its real list under
  IPsec and a difference is refused, so this relies on the integrity algorithm.
- Evidence: lab captures of 2026-12-04, failing and working. Not in `testdata/pcaps/`
  yet: they need anonymising first (CLAUDE.md §6).
