# vectorcore-ims

A Go IMS core, starting with the P-CSCF.

Status: Milestone 1. The SIP engine (parser, transactions, proxy core) is built and tested.
The program itself still only receives and logs SIP; routing comes with Milestone 2.

`testdata/pcaps` holds anonymised captures made with `tools/anonymize_pcap.py`.

    make build      # needs Go and Node; makes bin/pcscf
    make test
    bin/pcscf -c config/pcscf.example.yaml

`go build ./cmd/pcscf` works without Node because `web/dist` is committed.

Dependencies: huma (API), yaml/v3 (config), netlink/netns (IPsec), sctp (Diameter over SCTP).
The web UI uses React, React Router and TanStack Query.
