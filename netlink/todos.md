# Netlink Crate TODOs

## Write support — replace rtnetlink in areted

### Link operations (RTM_NEWLINK / RTM_DELLINK / RTM_SETLINK)
- ~~Create bridge with VLAN filtering~~ ✓ (`NewLink::new("br0").bridge().vlan_filtering(true)`)
- ~~Delete link by index~~ ✓ (`SwitchManager::delete_link`)
- ~~Set link admin up/down~~ ✓ (`SetLink::new(idx).up()` / `.down()`)
- ~~Set link MTU~~ ✓ (`SetLink::new(idx).mtu(9216)`)
- ~~Set port controller/master~~ ✓ (`SetLink::new(port).controller(bridge)`)

### Bridge VLAN write (RTM_SETLINK with AF_SPEC_BRIDGE)
- Add/remove VLAN on a bridge port
- Set PVID (native VLAN) on a bridge port

### Ethtool SET operations
- ~~FEC SET~~ ✓
- Link mode SET — speed, autoneg (ETHTOOL_MSG_LINKMODES_SET)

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

- **Compact ethtool bitsets.** `bitset.rs` only parses the verbose form. We
  never request compact, so the kernel sends verbose — but if it ever returned
  compact, results would be silently empty. Detect `ETHTOOL_A_BITSET_VALUE` and
  return a distinct error rather than empty data.
- **`IFLA_STATS` (32-bit) fallback.** Only `IFLA_STATS64` is parsed; add a
  fallback for the rare kernel/interface that emits only 32-bit stats.
- **`attr_str` interior NUL.** Strips only a trailing NUL; could truncate at
  the first NUL (CStr-style) for defensiveness against malformed attrs.
