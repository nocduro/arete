# Netlink Crate TODOs

## Write support — replace rtnetlink in areted

### Link operations (RTM_NEWLINK / RTM_DELLINK / RTM_SETLINK)
- ~~Create bridge with VLAN filtering~~ ✓ (`NewLink::new("br0").bridge().vlan_filtering(true)`)
- ~~Delete link by index~~ ✓ (`SwitchManager::delete_link`)
- ~~Set link admin up/down~~ ✓ (`SetLink::new(idx).up()` / `.down()`)
- ~~Set link MTU~~ ✓ (`SetLink::new(idx).mtu(9216)`)
- ~~Set port controller/master~~ ✓ (`SetLink::new(port).controller(bridge)`)

### Bridge VLAN write (RTM_SETLINK with AF_SPEC_BRIDGE)
- ~~Add/remove VLAN on a bridge port~~ ✓ (`add_bridge_vlans` / `del_bridge_vlans`)
- ~~Set PVID (native VLAN) on a bridge port~~ ✓ (`BridgeVlanEntry::PVID` flag, `BridgeVlanEntry::access()`)
- Flags pass through as given; `BridgeVlanEntry::MASTER` opts into the
  bridge-device side effect (see audit finding 5)

### Ethtool SET operations
- ~~FEC SET~~ ✓
- ~~Link mode SET — speed, autoneg (ETHTOOL_MSG_LINKMODES_SET)~~ ✓ done
  2026-07-18 (`LinkModesConfig::Forced`/`Auto`; Auto uses a masked
  no-NOMASK bitset over speed-mode bit indices, preserving flag bits)

## Performance / scaling

- **Streaming receive.** `NetlinkSocket::receive` accumulates an entire
  multipart dump into one buffer (capped by `max_recv_buf`). Parsing into the
  arena already copies what it needs, so the parse path could instead consume
  each datagram as it arrives and discard it, making peak memory one datagram
  regardless of dump size. Would remove the recv-buffer ceiling as a concern
  for huge dumps (e.g. full BGP route tables).
- **Merge-join in `merge_link_ethtool`.** It calls `by_index` in a loop over
  links — O(n log n). All dumps are now sorted by index, so a two-pointer
  merge-join would make it O(n). Not worth it until interface counts get large.

## Robustness (deferred from audit)

- ~~**Compact ethtool bitsets.**~~ ✓ done 2026-07-18. LINKMODES GET/dump
  request `ETHTOOL_FLAG_COMPACT_BITSETS`; the OURS parser handles both the
  compact SIZE/VALUE/MASK form (MASK = supported, VALUE = advertised) and
  verbose form (old captures, notifications). FEC stays verbose. Verified
  live on the desktop kernel: compact vs verbose dumps parse identically,
  reply 736 → 200 bytes. Encoding is ethnl core (driver-independent), but
  a `dump_interfaces` spot-check against `ethtool` on the SN2410 is still
  worth doing.
- **`IFLA_STATS` (32-bit) fallback.** Only `IFLA_STATS64` is parsed; add a
  fallback for the rare kernel/interface that emits only 32-bit stats.
- **`attr_str` interior NUL.** Strips only a trailing NUL; could truncate at
  the first NUL (CStr-style) for defensiveness against malformed attrs.

## Fable 5 audit 2026-07-01

Full-crate read-through ahead of splitting into its own repo and publishing.
Tests pass (fixture-based), clippy clean. Core design is sound; findings below.

### Bugs (ranked)

1. ~~**`set_fec` hangs forever on success.**~~ ✓ fixed 2026-07-01.
   `build_fec_set_request` sent `NLM_F_REQUEST` without `NLM_F_ACK`, but the
   kernel only ACKs when the flag is set (or on failure) — so a successful
   set got no reply and `receive()` blocked in `recvmsg` indefinitely. Now
   sends `NLM_F_REQUEST | NLM_F_ACK`; tests updated.
2. ~~**`dump_links` fails outright on MAC-less interfaces.**~~ ✓ fixed
   2026-07-01. The kernel omits `IFLA_ADDRESS` for `addr_len == 0` devices
   (WireGuard, tun) and the whole dump failed with `MissingMac`.
   `LinkInfo.mac` / `FullInterface.mac` are now `Option<Mac>`; the
   `MissingMac` error variant is gone.
3. ~~**Unknown address family aborts whole dumps.**~~ ✓ fixed 2026-07-01.
   One MPLS route killed `dump_routes`. Address/route/neighbour visitors now
   use `attr_ip_opt` (unknown family → `None`); `attr_ip` itself returns a
   proper `UnsupportedFamily` error instead of `TruncatedMessage`.
4. ~~**No seq/pid validation → silent desync.**~~ ✓ fixed 2026-07-01. If a
   read aborted partway (e.g. `RecvOverflow` mid-multipart), leftover queued
   messages were parsed as the next request's response. `receive()` now
   discards datagrams whose first header doesn't match the outstanding seq
   and our kernel-assigned portid (getsockname result was previously
   ignored — its return value is now checked too). Verified against a live
   kernel. Streaming receive would shrink the overflow window further.
5. ~~**`del_bridge_vlans` silently forces `BRIDGE_VLAN_INFO_MASTER`**~~
   ✓ fixed 2026-07-01. Deleting a VLAN from one port also removed the bridge
   device's own VLAN entry. Both write builders now pass entry flags through
   unmodified (matching `bridge vlan add/del` semantics); callers who want
   the bridge-device side effect can OR in the new `BridgeVlanEntry::MASTER`
   const. **Behavior change for areted:** port VLAN adds no longer create
   bridge-self entries — if SVIs are added later, manage `br0`'s own VLANs
   by targeting the bridge ifindex.

### Robustness (smaller)

- ~~No `EINTR` retry in `sync_socket.rs`~~ ✓ fixed 2026-07-01 (`send` and
  `recvmsg` retry on EINTR). Optional read timeout still open (a timeout
  knob would also have surfaced bug 1).
- `send()` doesn't check for short writes — fine for netlink datagrams, but
  assert/document it.
- ~~Attribute type mask incomplete~~ ✓ fixed 2026-07-01. `walk_attributes`
  now masks with `NLA_TYPE_MASK` (0x3FFF), stripping `NLA_F_NET_BYTEORDER`
  too; both flag constants exported from `protocol::netlink`.
- ~~`for_each_message` reads the NLMSG_ERROR code unbounded~~ ✓ fixed
  2026-07-01. Error code read is sliced to `msg_len`; a short error message
  fails as `TruncatedMessage` instead of reading the next message's bytes.
- ~~`SPEED_UNKNOWN` leaks through `EthtoolLinkMode::speed`~~ ✓ fixed
  2026-07-01. `speed` is now `Option<u32>`; `SPEED_UNKNOWN` (0xFFFFFFFF)
  and a missing SPEED attribute both normalize to `None`.
- ~~`NewLink::<Generic>::build` emits a kind-less RTM_NEWLINK~~ ✓ fixed
  2026-07-01. `build` removed from the `Generic` typestate; a kind
  transition (`.bridge()`) is required before building.
- ~~Collapse legacy `ParseError` variants~~ ✓ fixed 2026-07-01.
  `MissingIfName`/`MissingIndex`/`MissingMtu`/`MissingOperState`/
  `MissingFamilyId` are gone; all callers use `MissingAttribute(&'static str)`
  named after the missing attribute (or `"ifindex"` for the ifinfomsg field).

### Feature gaps (for a published crate)

1. Event monitoring (multicast groups: RTNLGRP_LINK etc.) — most-requested
   netlink capability; `groups` is hardcoded 0. Decide if the socket design
   accommodates it, even if it doesn't ship in 0.1.
2. ~~Extended ACK (`NETLINK_EXT_ACK` + `NLMSGERR_ATTR_MSG`)~~ ✓ done
   2026-08-17. `ParseError::NetlinkError { code, message }`; both sockets
   set the option; capped/uncapped NLMSG_ERROR and NLMSG_DONE handled.
3. Expose `AsRawFd` (+ optional nonblocking) so async users can wrap in
   `AsyncFd` themselves.
4. `RTA_MULTIPATH` (ECMP) not parsed — multipath routes lose gateway/oif.
   Defer but document.
5. Type the link-mode bit indices. `supported_speed_bits: &[u32]` and
   `supported_speeds: &[u32]` (Mb/s) sit side by side and are easily
   confused. Cheap fix: a `ModeBit(u32)` newtype. Polished fix: a
   `#[non_exhaustive]` `LinkMode` enum mirroring
   `ethtool_link_mode_bit_indices` with `speed_mbps()`/`lanes()`/
   `medium()` methods (subsumes `speed_for_mode_bit`). Speeds themselves
   stay plain `u32` Mb/s — kernel-native unit, open set.

### Publishing checklist

- ~~Cargo.toml: rename (`netlink` is taken on crates.io → `netlink_arena`),
  license (MIT OR Apache-2.0)~~ ✓ done 2026-07-03 (LICENSE-MIT /
  LICENSE-APACHE files added; areted updated). Still to add: description,
  repository, keywords, categories, rust-version.
- README (mine `NETLINK_CRATE_DESIGN.md` / `allocations.md`; state
  little-endian-Linux-only up front).
- CI: test + clippy + fmt on x86_64 and aarch64 (fixture tests need no
  netlink access). **Must build the feature matrix** — at minimum
  `--no-default-features` and `--features serde`. The serde feature was
  broken for its entire life (`Mac` had no `Serialize` impl; fixed
  2026-07-01 with a display-string impl + `tests/serde.rs`) and nobody
  noticed because nothing enabled it.
- Small `cargo-fuzz` target over `parse_link_dump`/`walk_attributes`.
- History split: `git filter-repo --subdirectory-filter netlink` (or
  `git subtree split -P netlink`).
