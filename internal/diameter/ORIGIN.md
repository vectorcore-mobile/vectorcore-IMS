# Origin

- Source: vectorcore-smsc, `internal/diameter` (`peer.go`, `transport.go`, `codec/`)
- Commit: 55bb8b139ed800db7e1ee115db943b018c1c17dc

## Local changes

`peer.go` was rewritten from the SMSC design. `codec/` was edited.

| Problem in the source | Change |
|---|---|
| Queue outlived the connection; old messages could be sent before CER | Queues belong to one connection |
| End-to-End Identifier repeated after 256 requests | 32-bit counter (RFC 6733 §3) |
| Application code ran on the read loop | Separate handler; full queue answers DIAMETER_TOO_BUSY |
| Reconnect delay grew and never reset | Fixed Tc interval (RFC 6733 §2.1, §12) |
| Messages up to 16 MB accepted | Configured limit, checked before the body is read |
| Timers and product name fixed in code | Required configuration |
| SCTP sent PPID 0 | PPID 46 (RFC 6733 §2.1, §11.5) |
| Timed-out SCTP dial could leak a connection | Late connection is closed |
| Watchdog did not follow RFC 3539 | RFC 3539 §3.4.1 [1]-[4] |
| Any peer name or application accepted | Checked (RFC 6733 §5.3) |
| Answers lacked Session-Id and Proxy-Info | Copied (RFC 6733 §6.2) |
| Error (E) bit could be copied to answers | Only P is copied |

Added locally: `pool.go` (several peers, backup or round robin, failover; `Up` tells whether any peer is open) and the REOPEN state.

2026-12-05: a REOPEN peer is no longer used as a last resort when no peer is open;
RFC 3539 §3.4.1 [5] keeps it out of service until three watchdogs are answered (operator decision).
The watchdogLoop comment that gave this as the reason for handling messages received
in REOPEN was corrected; whether to throw them away instead is left OPEN.

2026-12-11: `Peer.request` takes the SUSPECT signal before sending, not after; a peer that
turned SUSPECT in between left the request waiting for its timeout instead of failing over
(seen in CI as TestPoolFailsOverOnSuspect timing out).

SMSC-only applications, commands and SMS code were not copied.
