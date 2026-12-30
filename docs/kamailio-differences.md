# Deliberate differences from Kamailio

| We | Kamailio (our config) | Source |
|---|---|---|
| Add P-Charging-Vector with orig-ioi to REGISTER | Adds none to REGISTER | TS 24.229 §5.2.2.1 |
| P-CSCF IOIs written as type 1: `"Type 1<value>"`, quoted | Bare value | TS 24.229 §7.2A.5.2.1 |
| S-CSCF adds its own IOIs (type 1, 2, 3 by next hop) | Adds none; only reads them (ims_charging) | TS 24.229 §4.5.4, §5.4 |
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
| Calls: asks for two Specific-Actions, release of bearer (4) and failed resources (9) | Asks for seven | TS 29.214 §4.4.1: optional; §4.4.6.2 |
| Know a phone by its IP address only | - (not compared) | TS 33.203 §N.2.1.1 NOTE 5 |
| IPsec: list every suite we share with the phone, with q | One suite, chosen for the phone | docs/quirks.md |
| IPsec: 4 associations per set | Tries to add 8 | TS 33.203 §7.1 |
| Registration Rx: after the 200, one session, a refusal does not matter | Before each REGISTER is passed on, 403 on refusal | TS 29.213 §B.1 |
| Registration Rx: no signalling flows, only loss and release of bearer | Flows and six Specific-Actions | TS 29.214 §4.4.5 |
| Flood limit on: more than 16 new requests (no To tag) in 2 s from one address outside the core bans it for 5 min; dropped without an answer, emergency included. Fixed 2 s windows | pike (smoothed counting over sampling units) and an ipban table, switched off (WITH_ANTIFLOOD); also bans a source that sends INVITE or REGISTER with our own address as Request-URI | local policy, operator decision 2026-12-05; the "own address" ban is not copied (a REGISTER Request-URI may name us) |
| rtpengine: every unencrypted call uses it | FORCE_RTPRELAY is commented out in pcscf.cfg; calls outside NAT handling do not | TS 24.229 §6.7.2.1 |
| rtpengine: an encrypted call (SAVP) does not use it, and this is logged; an encrypted offer in a call that already uses it gets 488 | Sends it to rtpengine, which adds its own keys | TS 24.229 §6.7.2.2 (no "mediasec": end-to-end); rtpengine tests 2026-12-05, operator decision |
| rtpengine: RTP and ICE stay as offered, except that ICE is removed on both sides | Rewrites the profile; forces ICE on some sides | TS 24.229 §6.7.2.7.1 (candidates are not forwarded) |
| rtpengine: call named by Call-ID and our dialog token; no loop-protect | extra_id mo or mt; loop-protect | a call between two phones here passes twice |
| rtpengine: no answer means the call fails (`no_answer: reject`) | Not seen | local policy, decision 2026-12-04 |
| rtpengine: only addresses, ports and RTCP are taken from its reply; codecs stay as sent unless the call is transcoded | Takes the whole reply | rtpengine removes EVS from answers; lab test 10 |
| rtpengine: can transcode; codecs are added to the end of the first offer, and used only when the answer has none of those offered | No transcoding in its config | TS 24.229 §6.7.2.8, annex T.2 |
| Rx filters name rtpengine's address | - (not compared) | TS 29.213 table 6.2.2 NOTE 8 |
| TCP connections to phones start from a random local port, and close after `sip.tcp_idle_timeout` | Starts them from port 5060; `tcp_connection_lifetime=5` closes them after 5 s | Lab capture 2026-12-04: an iPhone opens its TCP connections from its port 5060. While Kamailio's connection 5060 to 5060 was open, the iPhone's own got "Address already in use" and the call failed. With a random port the two never clash, so a short lifetime is not needed. |
| Phones behind a NAT between the PGW and us are known by the NAT address plus their own address from Via, and the PCRF gets their own address | ims_ipsec_pcscf uses the source address; no IPsec through a NAT (transport mode only) | TS 24.229 annex F, TS 29.214 §4.4.1 NOTE 6 |
| STUN and CRLF keep-alives are answered on the SIP port | Not answered in our config | RFC 5626 §8: our Path has `ob` |
| I-CSCF: the S-CSCF Route from the HSS gets `;lr` | Adds `Route: <Server-Name>` without lr and sets the destination itself | TS 24.229 §4.3 (every IMS entity routes loosely), RFC 3261 §19.1.1, §16.6 item 6 |
| I-CSCF: identities sent on Cx in canonical form (`sip:user@host`, `tel:+digits` without parameters or separators) | `sip:user@host`, `tel:` + user part as received | TS 23.003 §13.4 |
| I-CSCF: S-CSCF reselection on 3xx, 480 or no answer for REGISTER only under the conditions of TS 24.229 §5.3.1.3 (integrity-protected, restoration support); on no answer only for terminating requests | Reselects on timeout or any 5xx/6xx for REGISTER; on 408 for terminating requests | TS 24.229 §5.3.1.3, §5.3.2.2 |
| I-CSCF: REGISTER from outside `ims.trusted` gets 403 | Accepts REGISTER from any source | TS 24.229 §5.3.1.2 |
| S-CSCF: a new initial registration of a private identity from another contact address ends its earlier registrations, and the HSS is told about the other public identities | ims_registrar_scscf save.c keeps the old contact too | TS 24.229 §5.4.1.2.2 step 4A, §5.4.1.2.1 NOTE 5; lab 2026-12-05: phones showed twice in the registrations table |
| S-CSCF: one Service-Route per registration (`;orig=<token>`) | `sip:orig@scscf` for all | TS 24.229 §5.4.1.2.2F c) A) ("a different SIP URI for each registration") |
| S-CSCF iFC: a RequestURI pattern is matched against the host and port of a SIP URI, or the number of a tel URI | ims_isc checker.c matches against the whole Request-URI | TS 29.228 Annex F |
| S-CSCF iFC: patterns are case-sensitive, except for header names; the method must be equal | ims_isc compiles every pattern with REG_ICASE and compares the method as a prefix without case | TS 29.228 Annex F; RFC 3261 §7.1 (methods), §7.3.1 (header names) |
| S-CSCF reg event: the final NOTIFY when every registration is gone has `Subscription-State: terminated;reason=noresource` | ims_registrar_scscf sends `terminated` with no reason | RFC 6665 §4.2.2 (a reason SHOULD be given), §4.1.3 |
| S-CSCF iFC: SIPHeader/SessionDescription `<Content>` is used as written; surrounding quotes are literal characters | ims_registrar_scscf strips surrounding quotes and spaces when it reads the profile (`userdata_parser.c` space_quotes_trim_dup) | TS 29.228 Annex F: Content is a POSIX ERE matched against the header value |
| S-CSCF iFC: `<Content>` matches with case | ims_isc compiles Content with REG_ICASE (`checker.c`) | TS 29.228 Annex F names ERE and no case rule; header values such as URIs are not all case-insensitive. OPEN: confirm with operator data |

## N5 (VoNR), compared with the Kamailio `WITH_N5` script

Kamailio does N5 in its config script; we compared with that script, not with Kamailio code.

| We | Kamailio (`WITH_N5` script) | Source |
|---|---|---|
| Rx and N5 at the same time, chosen per phone by the REGISTER's access type | One or the other for every phone | local policy (operator decision 2026-12-07) |
| A failed N5 request for a registration leaves the registration alone | Answers the REGISTER with 412 | TS 29.214 A.4 / TS 29.514 §4.2.2.16: the registration does not depend on it |
| Media components from the SDP: bandwidth from b=AS, filters from both SDPs, RTCP its own sub-component, codecs from the SDP | Fixed 5000/3000 Kbps, `from any` filters, fixed codec text, `qosReference` | TS 29.513 §7.2.3, table 7.2.3-1 |
| medComponents and medSubComps keyed by medCompN and fNum | Keyed "0", "1" | TS 29.514 §5.6.2.3, §5.6.2.7 |
| suppFeat names what we use: IMS_SBI, PatchCorrection, and ProvAFsignalFlow for signalling | "2" or "4" | TS 29.514 §5.8 |
| No evSubsc (QOS_NOTIF, ANI_REPORT not asked for) | Asks for both | TS 29.514 §4.2.2.2: optional; not used yet |
| Updates as merge patches with only what changed; removed media as null | — | TS 29.514 §4.2.3.2 |
| One notifUri per session; the PCF's "terminate" ends that session | One notifUri for all | TS 29.514 §4.2.5.3 |
| Through an SCP: 3gpp-Sbi-Target-apiRoot on requests to a known session | Sends to the SCP with the path only | TS 29.500 §6.10.2.5 |
| Not registered with an NRF | Registers as NF type AF and sends heartbeats | TS 29.510: optional for a consumer; not needed for direct or delegated discovery |
| A delete with no answer is sent again (n5.retry_*) | Sent once | local policy, as for Rx |
