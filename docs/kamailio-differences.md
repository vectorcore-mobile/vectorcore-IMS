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
