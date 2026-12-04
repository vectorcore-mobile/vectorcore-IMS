# Deliberate differences from Kamailio

| We | Kamailio (our config) | Source |
|---|---|---|
| Add P-Charging-Vector with orig-ioi to REGISTER | Adds none to REGISTER | TS 24.229 §5.2.2.1 |
| Add to Require; leave Supported alone | Replaces both headers | TS 24.229 §5.2.2.1 |
| Own Path token per phone | `sip:term@` for everyone | TS 24.229 §5.2.2.1 |
| Pass the Contact on unchanged | Adds `;alias=` | RFC 3261 §16.6 (a proxy does not change Contact) |
| Put no Service-Route or P-Associated-URI in a 401 | Adds cached ones | TS 24.229 §5.2.2 |
| Remove P-Preferred-Identity from in-dialog requests | Passes it on | TS 24.229 §5.2.6.3 |
| No answer, not even 100, to unregistered phones | - (not compared) | TS 24.229 §5.2.6.3.2A |
| Only listed core servers are trusted or reached | - (not compared) | local policy |
| Rx filters carry no source port; RTCP is its own Media-Sub-Component | Source ports; RTP and RTCP in one | TS 29.213 table 6.2.2 |
| A cancelled or failed call closes its Rx session | Not seen | TS 29.214 §4.4.4 |
| No Authorization-Lifetime, Session-Timeout, Reservation-Priority | Sends them | TS 29.214 §5.6.1: not in the AA-Request or optional |
| Bandwidth only from b=AS | Fixed values when absent | TS 29.213 table 6.2.1 |
| Calls: asks for no Specific-Action | Asks for seven | TS 29.214 §4.4.1: optional |
| Know a phone by its IP address only | - (not compared) | TS 33.203 §N.2.1.1 NOTE 5 |
| IPsec: list every suite in Security-Server, with q | One suite, chosen for the phone | RFC 3329 §2.3.1, TS 33.203 §7.2 |
| IPsec: 4 associations per set | Tries to add 8 | TS 33.203 §7.1 |
| Registration Rx: after the 200, one session, a refusal does not matter | Before each REGISTER is passed on, 403 on refusal | TS 29.213 §B.1 |
| Registration Rx: no signalling flows, only loss and release of bearer | Flows and six Specific-Actions | TS 29.214 §4.4.5 |
