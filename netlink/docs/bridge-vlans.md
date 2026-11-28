# Bridge VLANs: the kernel model and how this crate maps to it

## Two kinds of VLAN entries

When VLAN filtering is enabled on a Linux bridge, *two* kinds of VLAN
membership exist, and keeping them separate is the key to everything else:

1. **Port entries** — "port swp1 is a member of VLAN 10, tagged or untagged,
   maybe PVID." These control layer-2 forwarding between ports. This is what
   you manage 99% of the time.

2. **Bridge-self entries** — the bridge device (`br0`) is itself a virtual
   port on its own bridge, with its own VLAN membership list. These entries
   only matter for traffic entering or leaving the bridge through `br0` —
   i.e. the CPU. You need them when you want an **SVI** (a VLAN interface on
   the switch itself, like `br0.10` with an IP address, for inter-VLAN
   routing or in-band management).

In `iproute2` terms:

```bash
bridge vlan add dev swp1 vid 10          # port entry (the normal thing)
bridge vlan add dev br0 vid 10 self     # bridge-self entry (for SVIs)
```

`bridge vlan show` displays both — the `br0` row is the self entries.

(If you know MikroTik RouterOS: port entries correspond to the bridge VLAN
table's tagged/untagged port lists, and a bridge-self entry corresponds to
including the bridge interface itself in a VLAN's tagged list.)

## Per-entry flags

Each VLAN entry carries flags:

- **PVID** — untagged frames *arriving* on this port are assigned this VLAN.
  At most one PVID per port.
- **UNTAGGED** — frames in this VLAN *leave* this port without a tag.
- An access port is PVID + UNTAGGED on one VLAN; a trunk carries tagged
  VLANs (no flags) plus optionally one untagged native VLAN (PVID +
  UNTAGGED). `BridgeVlanEntry::access()`, `trunk_tagged()`, and
  `trunk_untagged()` encode these combinations.

## The MASTER flag

Write requests carry one more flag bit: `BRIDGE_VLAN_INFO_MASTER`
(`BridgeVlanEntry::MASTER`). It means "besides the port I'm targeting,
*also* perform this operation on the bridge device itself" — a combo
shortcut, not the normal path. Plain `bridge vlan add` never sets it.

This crate previously OR-ed the flag into every add and delete, silently.
On add that's mostly harmless (extra bridge-self entries appear). On
delete it's dangerous: removing VLAN 10 from `swp1` also deleted VLAN 10
from the bridge device, even if other ports still carried it — silently
breaking any SVI routing for that VLAN. Since the 2026-07-01 audit, flags
pass through exactly as given: the crate does what you say and nothing
more, matching `bridge vlan` semantics.

## Recommended workflows

```rust
// 1. Create the bridge with VLAN filtering
netlink.apply(&NewLink::new("br0").bridge().vlan_filtering(true).up())?;

// 2. Enslave ports
netlink.apply(&SetLink::new(port).controller(br0))?;

// 3. Port membership — affects only that port
netlink.apply(&AddBridgeVlans {
    index: port,
    vlans: &[
        BridgeVlanEntry::access(10),       // access port on VLAN 10
        BridgeVlanEntry::trunk_tagged(20), // tagged member of VLAN 20
    ],
    on_self: false,
})?;
netlink.apply(&DelBridgeVlans { index: port, vids: &[20], on_self: false })?; // port only

// 4. SVI: give the bridge itself membership
netlink.apply(&AddBridgeVlans {
    index: br0,
    vlans: &[BridgeVlanEntry::trunk_tagged(10)],
    on_self: true,
})?;
```

Step 4 sets `on_self` because a flagless add on a bridge
looks for a master (the port path) and the bridge has none — the kernel
returns `EOPNOTSUPP`. The `self` flag tells the kernel to operate on the
addressed device's own entries. Prefer that over the MASTER flag — it
keeps every call's effect local to the interface it names.

## Reading VLAN state back

Bridge VLAN membership is not part of the normal link dump. It's a separate
`RTM_GETLINK` dump with `family = AF_BRIDGE` and the `RTEXT_FILTER_BRVLAN`
ext-mask attribute (`DumpBridgeVlans`). One quirk: the *single-interface*
`RTM_GETLINK` never returns bridge VLAN attributes regardless of what you
request, so per-port lookups go through the dump and a by-index binary
search.
