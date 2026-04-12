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
