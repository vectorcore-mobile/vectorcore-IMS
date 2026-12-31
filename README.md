# vectorcore-ims

[![CI](https://github.com/vectorcore-mobile/vectorcore-IMS/actions/workflows/ci.yml/badge.svg)](https://github.com/vectorcore-mobile/vectorcore-IMS/actions/workflows/ci.yml)

> [!WARNING]
> **Alpha software, under active development.** The core paths (registration, calls between
> phones and to outside numbers) are tested in a lab with real phones and work, but features are
> still missing and some that are built have only been tested with unit tests: see
> [Status](#status). The web UI is basic. Settings and the API may still change. Not yet for
> production use.

An IMS core for VoLTE and VoNR, written in Go. Each CSCF is its own program: the P-CSCF, I-CSCF,
S-CSCF and E-CSCF; the BGCF, which chooses the exit for numbers outside our network; the IBCF,
the border to carriers and other networks (a B2BUA with topology hiding and media through
rtpengine); also an LRF (location retrieval function) for emergency calls, for the lab.

Behaviour follows 3GPP Release 17 (TS 24.229 V17.19.0 and the other versions pinned in
[docs/specs.md](docs/specs.md)) and the RFCs those specifications cite. Each behaviour carries a
comment naming the clause it comes from.

The [operator manual (PDF)](docs/manual/VectorCore-IMS-Manual.pdf) explains every setting of each
config file, with call flows with and without a TAS and examples of initial filter criteria (iFC).

## Status

| Part | State |
|---|---|
| P-CSCF: registration, routing, IPsec (sec-agree), Rx to the PCRF, media through rtpengine, transcoding | Tested in a lab with real phones (iPhone, Nokia, Sonim) |
| P-CSCF: emergency calls to an E-CSCF, encrypted (SRTP) calls, multipart bodies, flood limit, P-CSCF restoration, 504 telling a phone to register again when its S-CSCF is down | Built and tested with unit and end-to-end tests; not yet tested in a lab |
| P-CSCF: N5 to the PCF for VoNR (Npcf_PolicyAuthorization, TS 29.514), alone or next to Rx (phones on NR use N5, others Rx); directly to the PCF or through an SCP | Built with unit tests and tested locally against the VectorCore HSS's PCF (with its test tool playing the SMF); not yet tested with real 5G phones, a real SMF or Open5GS |
| I-CSCF: registration (UAR, S-CSCF selection), calls to users (LIR), requests passed on; telephone numbers the HSS does not know (ported out) sent to the BGCF (`transit_route`); PSI subdomains sent straight to the application server hosting them (`psi_subdomains`, e.g. a conference factory on the TAS); S-CSCF restoration: another S-CSCF when the assigned one fails, after asking the HSS for capabilities (`scscf_restoration`); requests an application server starts for a user (`orig`), sent to that user's S-CSCF | Tested in a lab with real phones (registration, calls between phones and to outside numbers); the transit route, PSI subdomains, S-CSCF restoration and `orig` requests built with unit and end-to-end tests, not yet tested in a lab |
| S-CSCF: registration with IMS AKA (MAR, SAR, user profile), reregistration, deregistration, expiry; iFC matching and third-party REGISTER to application servers; reg event (SUBSCRIBE/NOTIFY); routing of calls and other requests (static rules, ENUM, default route); requests sent to application servers by iFC, with original dialog identifier and default handling; deregistration by the HSS (RTR), the operator or a failed application server, profile updates (PPR); P-CSCF restoration (HSS or PCRF based); S-CSCF restoration (registrations stored in the HSS and fetched back after a restart, TS 23.380 §4); session release when a registration ends; services for users who are not registered (SAR UNREGISTERED_USER, terminating unregistered iFCs) and for calls an application server forwards (ORIGINATING_CDIV, `orig-cdiv`); requests an application server starts for a user, registered or not (Route with `orig`, P-Served-User, ORIGINATING_UNREGISTERED iFCs); a number shared by several SIMs (private identities), with calls forked to all their phones in parallel (by q value; `no-fork` honoured; CANCEL with "Call completed elsewhere", 199, Max-Breadth); web UI (overview, users, logs) | Registration, reg event and calls between our phones tested in a lab with real phones; calls through the Asterisk TAS tested in the lab; deregistration by the HSS, the operator or an application server, profile updates, session release, unregistered users and forwarded calls built with unit tests, not yet tested in a lab; requests from an application server built with unit and end-to-end tests, not yet tested in a lab; shared numbers and forking built with unit and end-to-end tests, not usable in the lab until the HSS allows one number on several private identities; S-CSCF restoration after a restart tested in a lab with the VectorCore HSS; P-CSCF restoration unit-tested only (needs restoration support in the MME and the PGW) |
| E-CSCF: emergency calls routed to a PSAP chosen by emergency service (a SIP PSAP, through an IBCF, or a phone number through a BGCF or gateway), with the next PSAP tried on no answer or failure; charging headers; the emergency number as caller ID back to the phone; optional CPC/OLI; calls kept so that the operator can release them. For 911 service providers: OPTIONS answered and sent as a heartbeat, 302 redirects followed, RFC 7852 provider and service data (served over HTTPS), urn:service:sos only where asked | Built with unit tests, and tested end to end with all four CSCFs and rtpengine (fake HSS, PCRF, phone and PSAP): 911 by service URN and by number, location (cell ID, PIDF-LO) passed on, failover to a phone number through a BGCF, a 302 from a 911 router, heartbeat, release by the operator; not yet tested in a lab or against a real 911 service provider. Not built: location-based PSAP selection, EATF, the J-STD-036 callback number, privacy (not allowed for 911 here) |
| BGCF: exit for numbers the S-CSCF cannot place (its `default_route`); static routes by number (or ported-to routing number, `rn`), exits tried in order with failover on no response, 408, 500, 503 or 504; local-format numbers kept in our network; no Record-Route | Built with unit tests and end-to-end tests (with the real P-CSCF, I-CSCF and S-CSCF, fake HSS and exits); calls out through the BGCF and IBCF to an Asterisk server tested in a lab with real phones. Failover between exits not yet tested in a lab. Not built: number portability lookup, carrier selection (`cic`), roaming loopback, priority |
| IBCF: border to carriers and other IP networks, as a B2BUA (TS 24.229 §5.10.5) with an inside and an outside address; peers by IP address with per-peer trust, digest credentials, tel to SIP, header removal and codecs; calls out from the BGCF (its `ibcf` exit field) and in to a pool of I-CSCFs, tried in order; emergency calls from a peer only where the peer is allowed them, to a pool of E-CSCFs; topology hiding (own Call-ID, tags, Via, Contact), screening of P- headers by trust (§4.4, §5.10.6), privacy (RFC 3323); media through rtpengine as TrGW, with transcoding; SRTP per peer (`pass` end to end, or `terminate`/`osrtp` at the border for phones without SRTP; SDES keys); REFER and SUBSCRIBE/NOTIFY per peer (`refer`, `subscribe`), with call IDs in Replaces translated for transfers; registration with SIP trunks that want it (`register`, plain RFC 3261, calls held back with 503 while not registered); web UI (overview, peers, calls with a Release button) | Built with unit tests and end-to-end tests (real P-CSCF, I-CSCF, S-CSCF, BGCF and IBCF with rtpengine, fake HSS and carrier): a call out and a call in with media, nothing of the inside reaching the carrier, 911 and strangers refused, SRTP in each mode both ways (packets checked with our own SRTP code); calls both ways with an Asterisk server as the peer, registered with it as a SIP trunk, tested in a lab with real phones, without rtpengine at the IBCF; media through rtpengine at the IBCF, SRTP there and a real carrier not yet tested in a lab; REFER and SUBSCRIBE built with unit tests only. Not built: roaming (REGISTER), STIR/SHAKEN, DTLS-SRTP, load sharing in the pools |
| MGCF: calls to and from trunks that speak SIP-I, SIP with ISUP messages in it (ITU-T Q.1912.5 profile C, TS 29.235), as a B2BUA with an inside and an outside address; trunk chosen by number prefix; numbers, caller ID, release causes and call progress translated between SIP and ISUP by the tables of TS 29.163; for trunks that do not know preconditions, the phone's radio bearer is waited for before the trunk is called; media through rtpengine; API, no web UI yet | Built with unit tests, and run with a simulated trunk; not yet tested in a lab or with another vendor's SIP-I. SS7 links over M3UA (SIGTRAN) to signalling gateways come up and carry ISUP, and ISUP circuits are kept (reset at start, blocking and unblocking both ways, from the API too; tested with OsmoSTP), but no calls use them yet: call messages received are counted and logged. Media gateways speaking H.248 (MEGACO) over SCTP register with it, are audited and can be told to register again (TS 29.332). Calls go both ways over ISUP circuits, the speech through a media gateway (TS 29.163 §9.2.2.3, §9.2.3.3): a trunk named over a circuit group is the SS7 network, and the same TS 29.163 mapping as for SIP-I trunks applies; tested with stand-in exchange, gateway and SIP ends through OsmoSTP, not with real ones. Not built: continuity checks, overlap dialling, number portability, call forwarding information, SIP over SCTP. ANSI ISUP is for lab use: not checked against its standard |
| LRF (lab): the E-CSCF optionally asks it first (`emergency.lrf`); it answers 300 with the PSAPs for the emergency service and the caller's location from the GMLC (OMA MLP) as a PIDF-LO by value; the E-CSCF falls back to its own routes when the LRF does not answer | Built with unit tests and an end-to-end test (E-CSCF, LRF, fake GMLC and PSAP); not yet tested in a lab. Not built: reference identifiers (ESQK), location by reference, PSAP choice by location, Wi-Fi location (Sh) |

Open questions are marked `OPEN:` in the code. Places where we deliberately behave differently
from Kamailio are listed in [docs/kamailio-differences.md](docs/kamailio-differences.md), and
workarounds for phones that break the spec, and places where N5 departs from the spec to work
with Open5GS and our 5G core, in [docs/quirks.md](docs/quirks.md).

## Build and run

Needs Go 1.26. Node is needed only to rebuild the web UI.

    make build      # bin/pcscf, bin/icscf, bin/scscf, bin/ecscf, bin/bgcf, bin/ibcf, bin/mgcf and bin/lrf; also rebuilds the web UI (needs Node)
    make test       # gofmt, go vet, tests with the race detector
    make fuzz       # 30 s per parser fuzz test
    make clean      # removes bin/
    make distclean  # also removes web/node_modules (make web downloads it again)

    bin/pcscf -c config/pcscf.example.yaml
    bin/icscf -c config/icscf.example.yaml
    bin/scscf -c config/scscf.example.yaml
    bin/ecscf -c config/ecscf.example.yaml
    bin/bgcf -c config/bgcf.example.yaml
    bin/ibcf -c config/ibcf.example.yaml
    bin/mgcf -c config/mgcf.example.yaml    # API, no web UI
    bin/lrf -c config/lrf.example.yaml      # no API or web UI: logs only

`go build ./cmd/pcscf ./cmd/icscf ./cmd/scscf ./cmd/ecscf ./cmd/bgcf ./cmd/ibcf ./cmd/mgcf ./cmd/lrf` works without Node, because the built UI (`web/dist`) is
committed. `-d` also logs to the console. `-openapi` prints the API description. `-v` prints the version and exits.

Every setting in a config file is required, except the few whose comment in the example file says
what applies when it is left out. The example files explain each setting and use documentation addresses (192.0.2.0/24, example.net). IPsec needs root
or `CAP_NET_ADMIN`.

## VoNR (N5)

With `n5.enabled: true` the P-CSCF tells a PCF about each call of a phone on 5G, so the call gets
a voice QoS flow (5QI 1), as Rx does with a PCRF for VoLTE. `rx` and `n5` can both be on: a phone
whose REGISTER carries `P-Access-Network-Info: 3GPP-NR-...` uses N5, every other phone Rx. With
only one on, every phone uses it.

- `n5.pcf` is the PCF's address (for the VectorCore HSS, its 5GC SBI port, 7777 by default).
  With `n5.scp` set, requests go through that SCP instead (TS 29.500 §6.10); leave `n5.pcf`
  empty to let the SCP find a PCF.
- For TLS, use `https://` in `n5.pcf` (or `n5.scp`) with the name in the server's certificate, and
  set `n5.tls_ca_file` to its CA. A PCF or SCP that asks for a client certificate, such as the
  VectorCore HSS with `5gc.sbi.tls_client_ca_file`, also needs `n5.tls_cert_file` and
  `n5.tls_key_file` ([how to make one](#client-certificate-for-n5)).
- The PCF reaches the P-CSCF on `n5.listen` at `n5.notify_uri`, to end a session when the
  phone's PDU session ends. With `https://` and a name in our certificate there, this uses TLS too:
  it needs all three `n5.tls_*` files, and only a caller with a certificate from `n5.tls_ca_file` for
  the NF type `PCF` or `SCP` is answered. The VectorCore HSS then needs `tls_ca_file`,
  `tls_cert_file` and `tls_key_file` in `5gc.sbi.client`. With `http://`, keep `n5.listen` on a
  protected network: whoever reaches it and knows the name of a session can end it.
- `n5.registration` also sends each phone's signalling flows (TS 29.514 §4.2.2.16), so the
  P-CSCF hears when its PDU session ends.
- The I-CSCF and S-CSCF need nothing for VoNR: Cx to the HSS stays Diameter.
- Not done yet: OAuth2 tokens, NRF registration, event notifications
  from the PCF, and P-CSCF restoration over N5. See [docs/quirks.md](docs/quirks.md).

### Client certificate for N5

The certificate must have our NF type (`n5.nf_type`) in the extension of RFC 9310, or the P-CSCF
does not start: a PCF would refuse every call. The rest follows TS 33.310 table 6.1.3c.3-1. With
OpenSSL and the CA of the core:

```sh
cat > pcscf.ext <<'EOF'
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth, serverAuth
subjectAltName = critical, DNS:pcscf.example.net
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:http://pki.example.net/ca.crl
1.3.6.1.5.5.7.1.34 = ASN1:SEQUENCE:types
[types]
a = IA5STRING:PCSCF
EOF
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out pcscf.key
openssl req -new -key pcscf.key -subj "/C=US/O=5gc.mnc001.mcc001.3gppnetwork.org" -out pcscf.csr
openssl x509 -req -in pcscf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -extfile pcscf.ext -out pcscf.crt
```

A new certificate is used after a restart. The P-CSCF does not check CRLs.

## Management

Each program but the LRF serves, on the `api.listen` address:

- a REST API under `/api/v1`: `/health`, `/status` and `/logs`; for the P-CSCF also
  `/registrations` and `/calls`; for the S-CSCF also `/registrations` (GET lists the users,
  DELETE deregisters one when `registration.admin_deregister` is on) and `/calls` (answered
  calls; a call between two of our users is listed for each of them); for the E-CSCF also
  `/calls` (GET lists the emergency calls, DELETE releases one when `calls.admin_release` is on);
  for the IBCF also `/calls` (GET lists the calls, DELETE releases one);
  for all, `/settings` (GET reads the configuration file, PUT saves it)
- Prometheus metrics at `/metrics`
- a web UI: an overview and the recent logs; for the P-CSCF also the phones and calls; for the
  S-CSCF also the users (a search, and a click opens a user's details, with Deregister and Reject buttons); for the E-CSCF also the PSAP
  routes and the emergency calls, with a Release button; for the BGCF also the routes, with each
  exit's counts and last failure; for the IBCF also the peers (counts, last refusal) and the
  calls, with a Release button; for all, a Settings page

The Settings page edits the configuration file. Saving checks the whole file, keeps the old one
as `<file>.bak`, writes only the changed values (comments and layout stay), then re-reads the
file and puts in use what can be without a restart. Sockets, Diameter, IPsec, N5, the rtpengine
connection, names and DNS are put in use only by a restart; the page marks them and says when a
restart is needed. The `api` section is shown but cannot be changed there. The programs also
re-read the file on SIGHUP (`systemctl reload`).

The API has no login, and the Settings page can change everything but `api`. Keep it on
127.0.0.1 or a management network.

## Layout

    cmd/<role>/      main packages: wiring only
    roles/<role>/    the IMS behaviour of each CSCF
    internal/        protocol code with no CSCF logic: SIP, transactions, proxy, Diameter
                     (Rx, Cx), 5G service based interface (sbi) and N5, SDP, IPsec (xfrm),
                     rtpengine, DNS, config
    api/             REST handlers and metrics
    web/             web UI source (React) and its built files
    config/          example config files
    systemd/         example service units (P-CSCF, I-CSCF, S-CSCF, E-CSCF, BGCF, IBCF, LRF)
    testdata/pcaps/  anonymised captures used by the tests
    tools/           anonymize_pcap.py, used to anonymise captures before committing them
    docs/            pinned spec versions, quirks, differences from Kamailio, operator manual
                     (docs/manual: the PDF and build.py, which rebuilds it from config/*.example.yaml;
                     needs Python with reportlab: python3 docs/manual/build.py . docs/manual/VectorCore-IMS-Manual.pdf)

`internal/diameter` and `internal/xfrm` come from other VectorCore projects. Each has an
`ORIGIN.md` that records its source and the changes made here.

## Dependencies

huma (REST API), yaml/v3 (config), miekg/dns (DNS), netlink and netns (IPsec), sctp (Diameter
over SCTP). N5 uses only the standard library (HTTP/2 with and without TLS). The web UI uses React, React Router and TanStack Query.
