# Specifications

3GPP release: **Rel-17** (decided 2026-12-03). These are the newest Rel-17 versions in the
3GPP archive on that date. Clause numbers in comments refer to them.

| Document | Version |
|---|---|
| TS 24.229 | V17.19.0 |
| TS 33.203 | V17.1.0 |
| TS 29.214 | V17.6.0 |
| TS 29.213 | V17.2.0 |
| TS 23.228 | V17.3.0 |
| TS 23.167 | V17.2.0 |
| TS 29.514 | V17.16.0 |
| TS 23.380 | V17.3.0 |
| TS 29.229 | V17.3.0 |
| TS 29.228 | V17.1.0 |
| TS 23.003 | V17.11.0 |
| TS 23.218 | V17.0.0 |
| TS 29.500 | V17.16.0 (added 2026-12-07, N5) |
| TS 29.501 | V17.9.0 (added 2026-12-07, N5) |
| TS 29.510 | V17.16.0 (added 2026-12-07, NF types only) |
| TS 29.513 | V17.14.0 (added 2026-12-07, N5) |
| TS 29.571 | V17.13.0 (added 2026-12-07, N5 data types) |
| TS 33.501 | V17.16.0 (added 2026-12-31, N5: TLS) |
| TS 33.310 | V17.9.0 (added 2026-12-31, N5: certificate profile) |
| TS 23.271 | V17.0.0 (added 2026-12-12, LRF: location QoS) |
| TS 24.607 | V17.0.0 (added 2026-12-23, P-CSCF: withheld caller identity) |
| TS 24.390 | V17.0.0 (added 2026-12-26, P-CSCF: USSD sessions have no media) |

Implemented for Rx: TS 29.214 §4.4.1, §4.4.2, §4.4.4, §4.4.5, §4.4.6.1, §4.4.6.2, §4.4.6.3, §5.3, §5.4.1 (Rel8), §5.5, §5.6 and Annex A.1, A.2.0, A.3, A.4 (TS 29.213 §B.1);
TS 29.213 §6.2 (UDP media); TS 24.229 §5.2.7.2, §5.2.8.1 (release by the P-CSCF).

Implemented for N5 (VoNR): TS 29.514 §4.2.2.2, §4.2.2.16, §4.2.2.18, §4.2.3.2, §4.2.3.16,
§4.2.4.2, §4.2.5.3, §5.8; TS 29.513 §7.2.3 (SDP to media components); TS 29.500 §5.2.1, §5.2.3.2.7,
§6.10.2.4, §6.10.2.5, §6.10.3.2 (HTTP/2, SCP routing and discovery headers); TS 29.571 (BitRate,
SupportedFeatures, ProblemDetails); TS 33.501 §13.1.0, §13.3.2.2, TS 33.310 §6.1.3c.3, TS 33.210 §6.2, RFC 9310 §3
(TLS with certificates on both sides) (`internal/sbi`, `internal/n5`, `roles/pcscf/n5.go`).

IPsec: TS 33.203 §7.1, §7.2, §7.4, Annex H and I; TS 24.229 §5.2.2.2; RFC 3329 (`internal/secagree`, `internal/xfrm/transport.go`, `roles/pcscf/ipsec.go`).

Implemented without IPsec: TS 33.203 Annex N.2.1 (IP address check table).

Also used: TS 32.260 V17.5.0 (charging ID).

BGCF (2026-12-12): TS 23.228 §4.6.4; TS 24.229 §5.6.1 (3xx: not recursed), §5.6.2 (routing, "rn",
local numbers, P-Served-User, no Record-Route); RFC 4694 §4 (rn); RFC 3966 §5.1.1, §5.1.4, §5.1.5
(`roles/bgcf`).

IBCF (2026-12-12): TS 23.228 §4.14; TS 24.229 §4.4 (trust domain), §5.10.1, §5.10.2 (exit:
§5.10.2.1, §5.10.2.2 steps 1A, 8, 9, §5.10.2.4), §5.10.3 (entry: §5.10.3.1, §5.10.3.2 steps 1A, 2C,
4, 9, §5.10.3.3 steps 5, 6, §5.10.3.4), §5.10.4, §5.10.5 (IMS-ALG as B2BUA), §5.10.6.2 (screening),
§5.10.8 (privacy), §5.10.10, §6.7.1.3 and annex T.2 (transcoding), §6.7.2 (media); RFC 3261 §12-15,
§19.1.6, §22.2; RFC 3262, 3263, 3264 §4, 3311 §5, 3323 §4.1.1.3, 3325 §5-7, 4028, 5031, 7315,
8760 (SHA-256 digest); SRTP per peer: TS 24.229 §4.2B.2, TS 33.210 §4.4 (NDS/IP not for the user
plane), RFC 3711, RFC 4568 §6.2.3, RFC 8643 (`internal/b2bua`, `roles/ibcf`, `roles/imsalg`).

LRF (lab, 2026-12-12): TS 24.229 §5.11.3 (E-CSCF), §5.12.1, §5.12.2 items 1-3 and 6 b) (location by
value); TS 23.167 §6.2.3; RFC 4119, RFC 4479, RFC 5491 §3.4, §5.2.3 (PIDF-LO); RFC 6442 §4.1
(Geolocation); RFC 3261 §19.1.1, §19.1.5, §25.1 (header fields in a URI); RFC 2046 §5.1.1;
OMA MLP 3.5 (OMA-TS-MLP-V3_5) §5.2.3.3, §5.2.3.7, §5.3.107, §5.3.144, §5.6 (`roles/lrf`,
`roles/ecscf/lrf.go`, `internal/sip/uriheaders.go`).

S-CSCF restoration in the P-CSCF: TS 23.380 §4.4.3, TS 24.229 §5.2.6.3.2A, §7.6 (`roles/pcscf/srestore.go`).

P-CSCF restoration: TS 23.380 §5.5.2 step 5; TS 24.229 §4.14.2, §5.2.6.4.1, §7.2.11;
TS 29.214 §4.4.7, §5.4.1 (Supported-Features, TS 29.229 §6.3.29-31). RFC 7155 §4.2.5
(Called-Station-Id), RFC 8506 §8.47 (END_USER_IMSI).

I-CSCF: TS 24.229 §5.3.1.1-§5.3.1.3, §5.3.2.1 (not the "orig", PSI, transit and P-Profile-Key
parts), §5.3.2.2, §5.3.5 (in part); TS 29.228 §6.1.1, §6.1.4, §6.7; TS 29.229 §5.3, §6.1.1,
§6.1.2, §6.1.5, §6.1.6, §6.3.24; TS 23.003 §13.4 (identities on Cx) (`internal/cx`, `roles/icscf`).

S-CSCF: TS 24.229 §5.4.1.1, §5.4.1.2 (IMS AKA only; RFC 3310, RFC 4169, RFC 7616 §3.4), §5.4.1.4, §5.4.1.7, §5.4.1.7A, §5.4.2.1 (reg event), §5.4.3.1, §5.4.3.2,
§5.4.3.3, §5.4.3.4 (routing, application servers), §7.6; RFC 5502 (P-Served-User); RFC 3680, RFC 6665 (notifier); RFC 6116, RFC 3402, RFC 3403 (ENUM,
`internal/resolve`);
TS 29.228 §6.1.2, §6.1.3, Annex B.2, C, E, F (iFC matching); TS 23.218 §5.2, §6.3;
S-CSCF restoration: TS 23.380 §4.3.2, §4.4.2, §4.5.2, §4.6, TS 24.229 §5.4.1.6, TS 29.229 §6.3.46-§6.3.52, §6.3.70, §6.3.71, §7.2.1 (`roles/scscf`, `internal/cx`).

Implemented from 3GPP so far: TS 24.229 §7.7 timers, and parts of §5.2.1, §5.2.2.1, §5.2.2.3, §5.2.3, §5.2.4,
§5.2.5.1 and §5.2.6 (P-CSCF without IPsec). `OPEN:` comments mark what is missing.

MGCF, SIP-I trunks only so far (`roles/mgcf`): TS 29.235 V17.0.0 clause 7 (SIP-I interworking), which takes the mapping from
TS 29.163 V17.3.0 §7.2.3 (tables 2 to 20, §7.2.3.1.4A early media, annex C calling party's category); TS 29.231 V17.0.0 §5 (the SIP-I
profile); ITU-T Q.1912.5 §5.4 (ISUP in SIP bodies, profile C); TS 24.229 §5.5; RFC 3312 (preconditions), RFC 3262.
ISUP messages: ITU-T Q.763 (12/1999) and Q.850 (10/2018),
Q.764 (12/1999) §2.9.5 (format errors, unrecognized information) (`internal/isup`). The ANSI variant is for lab use
and not checked against its standard, ATIS-1000113.
ISUP over SIGTRAN (`internal/m3ua`, `roles/mgcf` Signalling): TS 29.163 §7.2.2 (M3UA between the MGCF and signalling
gateways); RFC 4666 (M3UA, ASP side only); ITU-T Q.704 (07/96) §2.2 and §14.2 (routing label, SLS, service and network
indicators); Q.763 §1.1 and §1.2 (SLS from the CIC; the CIC). ANSI point codes are for lab use, as ANSI ISUP is.
ISUP circuits (`internal/circuit`): Q.764 §2.8.2 (blocking), §2.9.1.3 method 2 and §2.9.1.4 a) (circuit choice, dual
seizure control), §2.9.3 (reset), §2.9.4 (repeat), §2.12 (unequipped CIC), §2.13 (user part availability), §2.14 (MTP
pause/resume), table A.1 (T4, T12 to T23); Q.763 §3.13 and §3.43 (group supervision type, range and status); Q.704
§11.2.7.4 (user part unavailability causes).
H.248 (MEGACO) toward media gateways (`internal/h248`): ITU-T H.248.1 Annex B (text encoding; the 03/2013 edition's
ABNF, used at version 2), §A.1 (special context ids); TS 29.332 V17.0.0 Annex A (profile threegimscsiw version 7:
H.248.1 version 2, table A.9/1 encodings, table A.12/1 transport, table A.8.8 service changes, §A.17.1 call-independent
procedures). Transactions and transport: H.248.1 §8, §11 (cold start, version negotiation, §11.6 monitoring), Annex D.1
(at-most-once, LONG-TIMER, T-MAX, pending), Annex E.2.1 (pending timers and limits); ITU-T H.248.4 (12/2009) (SCTP: PPID 7,
port 2944, no TransactionResponseAck). Gateway registration and maintenance: TS 29.232 V17.0.0 §14.1.1 to §14.1.10, which
use ITU-T Q.1950 (12/2002) §8.2.1, §8.3.1 and §9 (Tw).

Calls over ISUP circuits through a media gateway (`roles/mgcf/ss7.go`): TS 29.163 §9.2.2.3 and §9.2.3.3 (what the MGCF asks of
the gateway), §7.2.3.1.7 (REL coding), §7.2.3.1.9 (reset during a call), §9.2.6 and §9.2.7 (release by the MGCF or the
gateway); TS 29.332 §A.6.1.3 (termination names), §A.15 (SDP in descriptors), §A.17.2 and §A.17.3 (IMS and TDM termination
procedures), table A.14.11/1 (ringing tone cg/rt); H.248.1 §7.1.4, §7.1.7, §7.1.8, §7.1.11, §7.2.1 to §7.2.3. The SIP-I kept in
memory between the two halves: ITU-T Q.1912.5 (01/2018) §6.5 to §6.11, tables 6-30 and 6-35 (profile C), on addresses of RFC
6666's discard-only prefix 100::/64. Circuits: ITU-T Q.764 (12/1999) §2.3.1 (release, collisions), §2.9.1.4 (dual seizure),
§2.9.6 and table A.1 (T1, T5). Static payload types: RFC 3551 table 4.

IETF documents used so far:

| Document | Used for |
|---|---|
| RFC 3261 | SIP parsing, transactions, proxy |
| RFC 3263 | NAPTR, SRV and address lookup, trying the next address |
| RFC 3403 | NAPTR order |
| RFC 3325 | Asserted identity |
| RFC 6050 | P-Asserted-Service, removed at the edge of the trust domain (TS 24.229 §4.4.5) |
| RFC 3327 | Path |
| RFC 3680 | Reg-event documents |
| RFC 6665 | Subscriptions |
| RFC 7315 | P-Charging-Vector |
| RFC 3581 | rport |
| RFC 4320 | Non-INVITE responses |
| RFC 6026 | INVITE transactions and 2xx |
| RFC 6733 | Diameter base protocol |
| RFC 3539 | Diameter watchdog; REOPEN carries no requests (§3.4.1 [5]) |
| RFC 4566, 3605, 5761 | Session descriptions |
| RFC 3204 | ISUP in a SIP body starts at the message type code |
| RFC 2045, 2046, 5621 | Multipart bodies: the SDP part next to a location object |
| RFC 3326 | Reason header; on CANCELs of a forked request (TS 24.229 §5.4.3.3); Q.850 causes (MGCF) |
| RFC 3262, 3312, 5009 | Reliable provisional responses, preconditions, P-Early-Media (MGCF) |
| RFC 4666 | M3UA: ISUP to signalling gateways over SCTP (MGCF; ASP only, no dynamic registration) |
| RFC 5393 | Max-Breadth: forking proxy (S-CSCF) |
| RFC 6228 | 199 Early Dialog Terminated (S-CSCF forking) |
| RFC 3841 | Request-Disposition "no-fork" only (S-CSCF); caller preferences not applied |
| RFC 5627 | GRUU: the "gr" parameter, public GRUU (I-CSCF) |
| RFC 3966 | tel URI: visual separators (I-CSCF) |
