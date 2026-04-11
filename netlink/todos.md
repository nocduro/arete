# Netlink Crate TODOs

## More message types
- Address dump (RTM_GETADDR) — IP addresses per interface
- Route dump (RTM_GETROUTE) — routing table
- Neighbor dump (RTM_GETNEIGH) — ARP/NDP table
- Ethtool FEC (ETHTOOL_MSG_FEC_GET) — forward error correction settings

## Write support
- Creating/deleting links (RTM_NEWLINK, RTM_DELLINK)
- Setting link attributes (admin up/down, MTU, etc.)
- Bridge port management (adding/removing ports)
- VLAN configuration

## Async transport
- Tokio-based async socket using the optional `tokio` feature
- Non-blocking send/recv with the same arena-based parsing
