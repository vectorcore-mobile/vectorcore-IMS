# vectorcore-ims

A Go IMS core, starting with the P-CSCF.

Status: Milestone 0. The P-CSCF receives and logs SIP. It never sends any.

    make build      # needs Go and Node; makes bin/pcscf
    make test
    bin/pcscf -c config/pcscf.example.yaml

`go build ./cmd/pcscf` works without Node because `web/dist` is committed.

Dependencies: huma (API), yaml/v3 (config), netlink/netns (IPsec), sctp (Diameter over SCTP).
The web UI uses React, React Router and TanStack Query.
