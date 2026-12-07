# Quirks

Each one needs an evidence pcap.

## Security-Server lists only suites the phone also offers

- Behaviour: `roles/pcscf/ipsec.go`, always on, no flag (operator decision 2026-12-04;
  quirks normally have an on/off flag). The admin chooses our suites in `ipsec.suites`.
- Departs from: RFC 3329 §2.3.1 (the list must not depend on the phone's), TS 24.229
  §5.2.2.2 3) (static list), TS 33.203 §7.2 (all we support).
- Device: Sonim XP5800. It closes the connection after a 401 whose list has AES-GCM,
  which it does not offer. It registers when the list has only AES-CBC and NULL. Lists
  with AES-GMAC failed too, but there is no capture of that.
- Why not leave AES-GCM out for everyone: phones that have it would get AES-CBC.
- Risk: if a phone's first message is cut to weaker suites on the way, the phone no
  longer sees the stronger ones in our list. The phone repeats its real list under
  IPsec and a difference is refused, so this relies on the integrity algorithm.
- Evidence: lab captures of 2026-12-04, anonymised, SIP only:
  `testdata/pcaps/volte-sonim-ipsec-gcm-gives-up.pcap` (our 401 lists AES-GCM; the
  phone starts over three times) and `testdata/pcaps/volte-sonim-ipsec-shared-suites.pcap`
  (only shared suites; its protected REGISTER follows). The TCP close after each 401
  is in the original captures only.
- Test: `TestSonimSharedSuites` in `roles/pcscf/ipsec_test.go` replays the phone's REGISTER.

## S-CSCF: IMS AKA without IPsec

- Behaviour: `roles/scscf/registrar.go` (`register`), always on, no flag (operator
  decision 2026-12-05: "many UEs do not use IPSec it's not required so we should not
  have a on/off setting we should just accept it"; quirks normally have an on/off flag).
- Departs from: TS 24.229 §5.4.1.1 items 9 and 10. Without IPsec the P-CSCF marks a
  REGISTER as for SIP digest (§5.2.2.1 4B): no `integrity-protected` on the first one,
  `ip-assoc-pending` on the challenge response, `ip-assoc-yes` on a reregistration from
  the same address. The spec sends these to SIP digest procedures; the phones answer an
  IMS AKA challenge (AKAv1-MD5), so we run the IMS AKA procedures (§5.4.1.2.1,
  §5.4.1.2.2). A challenge response with no parameter at all (Kamailio's P-CSCF) is
  checked against the challenge.
- Devices: iPhone (iOS 16) without IPsec; many UEs do not use it.
- Evidence: `testdata/pcaps/volte-iphone-mo-remote-bye.pcap` frames 3 and 9 (AKA, no
  sec-agree, no `integrity-protected`); lab 2026-12-05: the iPhone's first REGISTER
  through our P-CSCF had no parameter and our S-CSCF answered 403.
- Test: `TestAKAWithoutIPsec` in `roles/scscf/noipsec_test.go` replays frame 3.

## S-CSCF: local number analysis (lab option, off by default)

- Behaviour: `roles/scscf/numbers.go` (`translate`, `localRule`), setting
  `routing.local_number_analysis.enabled` (default off) and its rules: a local number
  (no "+") that matches a rule gets the rule's prefix and is then translated as an E.164
  number. Operator decision 2026-12-05: "a lot of people will use this in a lab".
- Departs from: TS 24.229 §5.4.3.2 step 10. Local numbers are for "local number
  analysis and handling" in "the appropriate AS"; without one the S-CSCF forwards the
  request to a BGCF (our `routing.default_route`) or answers with an error. Off, we do
  exactly that.
- Devices: not a device quirk. Phones dial national numbers (10 or 11 digits) and a TAS
  normally turns them into E.164; a lab without a TAS has nothing else to do it.
- Evidence: the operator's TAS (Asterisk) dialplan matches 10- and 11-digit numbers
  and adds the country code; no pcap, as this is no device behaviour.
- Test: `TestOriginating` in `roles/scscf/routing_test.go` (refused when off,
  translated when on).

## N5 (VoNR): departures from the spec

Done to work with our 5G core (the VectorCore HSS's PCF) and Open5GS, which others run with the
Kamailio `WITH_N5` script. These are things not built yet rather than device workarounds, so
there is no flag and no device capture. Local interop test against the VectorCore HSS PCF:
2026-12-07, `TestInterop` in `internal/n5/n5_test.go` (needs `N5_INTEROP_*`, see the test).
No capture with Open5GS or real 5G phones yet.

- **No TLS on our callback server.** `n5.listen` speaks HTTP/2 without TLS only (requests to
  the PCF may use `https://`). Departs from: TS 33.501 §13.1 (NFs support TLS on the SBI);
  TS 29.500 §5.2.1. Both the HSS PCF and Open5GS use `http://` by default. Keep N5 on a
  protected network.
- **No OAuth2 access tokens.** Requests carry no `Authorization` header. Departs from:
  TS 33.501 §13.4.1, TS 29.500 §6.7.3, when the PCF demands tokens. The HSS PCF has OAuth2 off
  by default (`oauth2_enabled: false`); Open5GS does not demand tokens by default.
- **Signalling flows without ports.** For `n5.registration` the flow is all IP packets between
  the phone and us, with flow number 1. TS 29.514 §4.2.2.16 asks for the signalling IP flows,
  numbered by Annex C; which ports are meant is open (`OPEN:` in `roles/pcscf/n5.go`). The HSS
  PCF installs no rule for signalling either way.
