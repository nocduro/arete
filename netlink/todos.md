# Netlink Crate TODOs

## More message types
- ~~Address dump (RTM_GETADDR) — IP addresses per interface~~ ✓
- ~~Route dump (RTM_GETROUTE) — routing table~~ ✓
- ~~Neighbor dump (RTM_GETNEIGH) — ARP/NDP table~~ ✓
- ~~Ethtool FEC (ETHTOOL_MSG_FEC_GET) — forward error correction settings~~ ✓
- ~~Ethtool FEC SET (ETHTOOL_MSG_FEC_SET) — set FEC mode or auto~~ ✓

## Write support — replace rtnetlink in areted
These are needed to drop the rtnetlink/ethtool crate dependencies from areted.

### Link operations (RTM_NEWLINK / RTM_DELLINK / RTM_SETLINK)
- Create bridge with VLAN filtering (replaces `LinkBridge::new().vlan_filtering().build()`)
- Delete link by index (replaces `handle.link().del(index)`)
- Set link admin up/down
- Set link MTU
- Set port controller/master (replaces `LinkBridgePort::new().controller().build()`)

### Bridge VLAN write (RTM_SETLINK with AF_SPEC_BRIDGE)
- Add/remove VLAN on a bridge port
- Set PVID (native VLAN) on a bridge port

### Ethtool SET operations
- ~~FEC SET~~ ✓
- Link mode SET — speed, autoneg (ETHTOOL_MSG_LINKMODES_SET)

## Async transport
- Tokio-based async socket using the optional `tokio` feature
- Non-blocking send/recv with the same arena-based parsing
- Multicast group subscription for address change notifications
  (replaces `rtnetlink::new_multicast_connection(&[Ipv4Ifaddr, Ipv6Ifaddr])` in tls.rs)
