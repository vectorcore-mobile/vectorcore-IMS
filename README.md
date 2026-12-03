# vectorcore-ims

A Go IMS core, starting with the P-CSCF.

Status: Milestone 2 in progress. Registration and call routing without IPsec are built and tested
with replayed captures, not yet with a live network. Missing: reg-event subscription, emergency
calls, media, Rx, IPsec.

`testdata/pcaps` holds anonymised captures made with `tools/anonymize_pcap.py`.

    make build      # needs Go and Node; makes bin/pcscf
    make test
    bin/pcscf -c config/pcscf.example.yaml

`go build ./cmd/pcscf` works without Node because `web/dist` is committed.

Dependencies: huma (API), yaml/v3 (config), netlink/netns (IPsec), sctp (Diameter over SCTP).
The web UI uses React, React Router and TanStack Query.
