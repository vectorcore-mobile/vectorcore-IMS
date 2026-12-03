# Origin

- Source: vectorcore-epdg, `internal/xfrm`
- Commit: 2bf6b44d7d3f9ae32e8537d877f503f400fab11d

## Local changes

- Removed `FlushAll`: it deletes every IPsec policy and ESP SA in the network
  namespace, including those of other programs.

## Needed before P-CSCF use (Milestone 4)

- Transport mode and port selectors.
- A distinct reqid per SA; `reqidFor` returns 0 for every IPv6 UE.
- `MigrateChildSA` keeps keys and SPIs (MOBIKE), so it does not fit
  re-registration, which has new keys.
- `Stats` selects SAs by the ePDG's interface ID.
