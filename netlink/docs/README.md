# Docs

High-level explanations of the concepts behind this crate. These are
deliberately written above the code level — kernel model, design decisions,
and how to use the API correctly — so they don't need updating every time a
function signature changes.

- [bridge-vlans.md](bridge-vlans.md) — how bridge VLAN filtering works
  (port entries vs bridge-self entries), the `BRIDGE_VLAN_INFO_MASTER` flag,
  and the recommended workflows for access ports, trunks, and SVIs.
- [devlink.md](devlink.md) — devlink port splitting: the three port
  identifiers, what split/unsplit do to netdevs, and what the kernel
  validates.
- [transport.md](transport.md) — the request/response lifecycle: socket
  setup, buffers, multipart receives, sequence/port-id validation, and why
  the unsafe code exists.
- [design.md](design.md) — why the crate exists, the arena/attribute-iterator
  architecture, parsing-safety stance, and where the implementation
  deliberately diverged from the original plan in
  `NETLINK_CRATE_DESIGN.md`.
