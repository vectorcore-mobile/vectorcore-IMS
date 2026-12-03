# Origin

- Source: vectorcore-epdg, `internal/xfrm`
- Commit: 2bf6b44d7d3f9ae32e8537d877f503f400fab11d

## Local changes

- Removed `FlushAll`: it deletes every IPsec policy and ESP SA in the network
  namespace, including those of other programs.
- Added `transport.go`: transport mode SAs with port selectors and the caller's
  own reqid for each SA.

## Needed before P-CSCF use (Milestone 4)

- `MigrateChildSA` keeps keys and SPIs (MOBIKE), so it does not fit
  re-registration, which has new keys.
- `Stats` selects SAs by the ePDG's interface ID.
