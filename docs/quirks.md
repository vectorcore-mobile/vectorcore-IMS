# Quirks

None implemented. Each one needs an evidence pcap (CLAUDE.md §5).

## Known devices

The admin chooses the IPsec list (`ipsec.suites`); the code supports all four suites.

- Sonim XP5800: closes the connection after a 401 whose Security-Server list has
  AES-GCM. Registers with AES-CBC and NULL only. Lists with AES-GMAC also failed, but
  there is no capture of that. Seen in lab captures of 2026-12-04 (not in `testdata/`).
- Leaving AES-GCM or AES-GMAC out departs from TS 33.203 §7.1 (TS 33.210 §5.3.3,
  §5.3.4, RFC 8221), and phones with AES-GCM then get a weaker choice.
