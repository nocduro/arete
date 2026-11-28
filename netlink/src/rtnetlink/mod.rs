//! rtnetlink: interfaces, addresses, routes, neighbours and bridge VLANs.
//! This is the part of netlink that `ip` and `bridge` use.

pub mod address;
pub mod bridge_vlan;
pub mod link;
pub mod neighbour;
pub mod route;
