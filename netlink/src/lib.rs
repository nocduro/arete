//! High-performance netlink crate for network switch management.
//!
//! Replaces rtnetlink + ethtool crates with arena-allocated, visitor-based
//! parsing that minimizes heap allocations on the hot path.

pub mod error;
pub mod protocol;
pub mod sys;
pub mod transport;
pub mod types;
pub mod visitor;

pub use bumpalo::Bump;
pub use bumpalo::collections::Vec as BVec;

use crate::error::TransportError;
use crate::protocol::ethtool::fec::{
    EthtoolFec, FecConfig, build_fec_dump_request, build_fec_get_by_name_request,
    build_fec_get_request, build_fec_set_request, parse_fec_dump, parse_fec_get,
    parse_fec_set_response,
};
use crate::protocol::ethtool::link_mode::{
    EthtoolLinkMode, EthtoolLinkModeDump, build_linkmodes_dump_request,
    build_linkmodes_get_by_name_request, build_linkmodes_get_request, parse_linkmodes_dump,
    parse_linkmodes_get,
};
use crate::protocol::genetlink::{build_resolve_family_request, parse_family_id};
use crate::protocol::rtnetlink::address::{
    AddrInfo, build_addr_dump_by_index_request, build_addr_dump_request, parse_addr_dump,
};
use crate::protocol::rtnetlink::bridge_vlan::{
    BridgeVlanDump, BridgeVlanDumpEntry, build_bridge_vlan_dump_request,
    build_bridge_vlan_get_by_name_request, build_bridge_vlan_get_request, build_vlan_add_request,
    build_vlan_del_request, parse_bridge_vlan_dump, parse_bridge_vlan_get,
};
use crate::protocol::rtnetlink::link::{
    IFF_UP, LinkDump, LinkInfo, SetLink, build_link_delete_request, build_link_dump_request,
    build_link_get_by_name_request, build_link_get_request, parse_link_ack, parse_link_dump,
    parse_link_get,
};
use crate::protocol::rtnetlink::neighbour::{
    NeighInfo, build_neigh_dump_by_index_request, build_neigh_dump_request, parse_neigh_dump,
};
use crate::protocol::rtnetlink::route::{RouteInfo, build_route_dump_request, parse_route_dump};
use crate::transport::sync_socket::NetlinkSocket;
use crate::types::*;

// --- Merged output ---

/// Combined interface data from rtnetlink + ethtool.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct FullInterface<'a> {
    // From rtnetlink
    pub name: &'a str,
    pub index: u32,
    pub flags: u32,
    pub mtu: u32,
    pub mac: Mac,
    pub oper_state: OperState,
    pub carrier: Option<u8>,
    pub master_index: Option<u32>,
    pub master_kind: Option<&'a str>,
    pub master_name: Option<&'a str>,
    pub link_kind: Option<&'a str>,
    pub link_data: Option<LinkData>,

    // From ethtool
    pub speed: Option<u32>,
    pub duplex: Option<Duplex>,
    pub autoneg: Option<bool>,
    pub lanes: Option<u32>,

    // From bridge VLAN dump
    pub vlans: &'a [BridgeVlanEntry],
}

impl<'a> FullInterface<'a> {
    pub fn is_admin_up(&self) -> bool {
        self.flags & IFF_UP != 0
    }
}

/// Merge rtnetlink link dump with ethtool link mode and bridge VLAN data.
/// All lookups are O(1) by interface index.
pub fn merge_link_ethtool<'a>(
    arena: &'a Bump,
    links: &LinkDump<'a>,
    ethtool: &EthtoolLinkModeDump<'a>,
    bridge_vlans: &BridgeVlanDump<'a>,
) -> BVec<'a, FullInterface<'a>> {
    let mut result = BVec::with_capacity_in(links.interfaces.len(), arena);

    for link in links.interfaces.iter() {
        let eth = ethtool.by_index(link.index);

        let vlans = bridge_vlans
            .by_index(link.index)
            .map(|entry| {
                let slice = entry.vlans.as_slice();
                arena.alloc_slice_copy(slice) as &[BridgeVlanEntry]
            })
            .unwrap_or(&[]);

        let master = link.master_index.and_then(|i| links.by_index(i));
        let master_kind = master.and_then(|m| m.link_kind);
        let master_name = master.map(|m| m.name);

        result.push(FullInterface {
            name: link.name,
            index: link.index,
            flags: link.flags,
            mtu: link.mtu,
            mac: link.mac,
            oper_state: link.oper_state,
            carrier: link.carrier,
            master_index: link.master_index,
            master_kind,
            master_name,
            link_kind: link.link_kind,
            link_data: link.link_data,
            speed: eth.map(|e| e.speed),
            duplex: eth.map(|e| e.duplex),
            autoneg: eth.map(|e| e.autoneg),
            lanes: eth.and_then(|e| e.lanes),
            vlans,
        });
    }

    result
}

// --- High-level convenience API ---

/// Manages two netlink sockets (route + generic) and the ethtool family ID.
pub struct SwitchManager {
    route_socket: NetlinkSocket,
    genl_socket: NetlinkSocket,
    ethtool_family_id: u16,
}

impl SwitchManager {
    /// Create a SwitchManager, resolving the ethtool family ID at startup.
    pub fn new() -> Result<Self, TransportError> {
        let route_socket = NetlinkSocket::new(crate::sys::NETLINK_ROUTE)?;
        let mut genl_socket = NetlinkSocket::new(crate::sys::NETLINK_GENERIC)?;

        // Resolve ethtool family ID
        let seq = genl_socket.next_seq();
        genl_socket.send_buf.clear();
        build_resolve_family_request(&mut genl_socket.send_buf, seq, "ethtool");
        let response = genl_socket.execute()?;
        let ethtool_family_id = parse_family_id(response)?;

        Ok(Self {
            route_socket,
            genl_socket,
            ethtool_family_id,
        })
    }

    /// Dump all link information from rtnetlink.
    pub fn dump_links<'a>(&mut self, arena: &'a Bump) -> Result<LinkDump<'a>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_link_dump_request(&mut self.route_socket.send_buf, seq);
        let response = self.route_socket.execute()?;
        Ok(parse_link_dump(arena, response)?)
    }

    /// Get a single interface by index. Returns `None` if the interface doesn't exist.
    pub fn get_link<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<Option<LinkInfo<'a>>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_link_get_request(&mut self.route_socket.send_buf, seq, index);
        let response = self.route_socket.execute()?;
        Ok(parse_link_get(arena, response)?)
    }

    /// Get a single interface by name. Returns `None` if the interface doesn't exist.
    pub fn get_link_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        name: &str,
    ) -> Result<Option<LinkInfo<'a>>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_link_get_by_name_request(&mut self.route_socket.send_buf, seq, name);
        let response = self.route_socket.execute()?;
        Ok(parse_link_get(arena, response)?)
    }

    /// Execute an RTM_NEWLINK or RTM_SETLINK request and parse the ACK.
    /// Used internally by the builder-based methods.
    fn route_exec_ack(&mut self) -> Result<(), TransportError> {
        let response = self.route_socket.execute()?;
        Ok(parse_link_ack(response)?)
    }

    /// Create a new link. Build the request with `NewLink`, then pass it here.
    ///
    /// ```ignore
    /// use netlink::protocol::rtnetlink::link::NewLink;
    /// let mut buf = manager.route_buf();
    /// NewLink::new("br0").bridge().vlan_filtering(true).build(&mut buf, manager.route_seq());
    /// manager.route_exec_ack()?;
    /// ```
    ///
    /// Or use the convenience methods like `create_bridge`.
    pub fn create_bridge(
        &mut self,
        name: &str,
        vlan_filtering: bool,
    ) -> Result<(), TransportError> {
        use crate::protocol::rtnetlink::link::NewLink;
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        NewLink::new(name)
            .bridge()
            .vlan_filtering(vlan_filtering)
            .build(&mut self.route_socket.send_buf, seq);
        self.route_exec_ack()
    }

    /// Modify an existing link. Uses the `SetLink` builder.
    ///
    /// ```ignore
    /// manager.set_link(SetLink::new(5).up().mtu(9216))?;
    /// manager.set_link(SetLink::new(port_idx).controller(bridge_idx))?;
    /// ```
    pub fn set_link(&mut self, link: SetLink) -> Result<(), TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        link.build(&mut self.route_socket.send_buf, seq);
        self.route_exec_ack()
    }

    /// Delete a link by interface index.
    pub fn delete_link(&mut self, index: u32) -> Result<(), TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_link_delete_request(&mut self.route_socket.send_buf, seq, index);
        self.route_exec_ack()
    }

    /// Dump ethtool link mode info for all interfaces.
    pub fn dump_ethtool_linkmodes<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<EthtoolLinkModeDump<'a>, TransportError> {
        let seq = self.genl_socket.next_seq();
        self.genl_socket.send_buf.clear();
        build_linkmodes_dump_request(&mut self.genl_socket.send_buf, seq, self.ethtool_family_id);
        let response = self.genl_socket.execute()?;
        Ok(parse_linkmodes_dump(arena, response)?)
    }

    /// Get ethtool link mode info for a single interface by index.
    /// Returns `None` if the interface doesn't exist or doesn't support ethtool.
    pub fn get_ethtool_linkmodes<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<Option<EthtoolLinkMode<'a>>, TransportError> {
        let seq = self.genl_socket.next_seq();
        self.genl_socket.send_buf.clear();
        build_linkmodes_get_request(
            &mut self.genl_socket.send_buf,
            seq,
            self.ethtool_family_id,
            index,
        );
        let response = self.genl_socket.execute()?;
        Ok(parse_linkmodes_get(arena, response)?)
    }

    /// Get ethtool link mode info for a single interface by name.
    /// Returns `None` if the interface doesn't exist or doesn't support ethtool.
    pub fn get_ethtool_linkmodes_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        name: &str,
    ) -> Result<Option<EthtoolLinkMode<'a>>, TransportError> {
        let seq = self.genl_socket.next_seq();
        self.genl_socket.send_buf.clear();
        build_linkmodes_get_by_name_request(
            &mut self.genl_socket.send_buf,
            seq,
            self.ethtool_family_id,
            name,
        );
        let response = self.genl_socket.execute()?;
        Ok(parse_linkmodes_get(arena, response)?)
    }

    /// Dump bridge VLAN info for all interfaces.
    pub fn dump_bridge_vlans<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BridgeVlanDump<'a>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_bridge_vlan_dump_request(&mut self.route_socket.send_buf, seq);
        let response = self.route_socket.execute()?;
        Ok(parse_bridge_vlan_dump(arena, response)?)
    }

    /// Get bridge VLAN info for a single interface by index.
    /// Returns `None` if the interface doesn't exist or has no VLAN entries.
    pub fn get_bridge_vlans<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<Option<BridgeVlanDumpEntry<'a>>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_bridge_vlan_get_request(&mut self.route_socket.send_buf, seq, index);
        let response = self.route_socket.execute()?;
        Ok(parse_bridge_vlan_get(arena, response)?)
    }

    /// Get bridge VLAN info for a single interface by name.
    /// Returns `None` if the interface doesn't exist or has no VLAN entries.
    pub fn get_bridge_vlans_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        name: &str,
    ) -> Result<Option<BridgeVlanDumpEntry<'a>>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_bridge_vlan_get_by_name_request(&mut self.route_socket.send_buf, seq, name);
        let response = self.route_socket.execute()?;
        Ok(parse_bridge_vlan_get(arena, response)?)
    }

    /// Add one or more VLANs to a bridge port in a single kernel message.
    ///
    /// Each entry's `flags` is a combination of `BridgeVlanEntry::PVID` and/or
    /// `BridgeVlanEntry::UNTAGGED`, or 0 for a plain tagged VLAN.
    pub fn add_bridge_vlans(
        &mut self,
        index: u32,
        vlans: &[BridgeVlanEntry],
    ) -> Result<(), TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_vlan_add_request(&mut self.route_socket.send_buf, seq, index, vlans);
        self.route_exec_ack()
    }

    /// Remove one or more VLANs from a bridge port in a single kernel message.
    pub fn del_bridge_vlans(&mut self, index: u32, vids: &[u16]) -> Result<(), TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_vlan_del_request(&mut self.route_socket.send_buf, seq, index, vids);
        self.route_exec_ack()
    }

    /// Dump FEC settings for all interfaces.
    pub fn dump_fec<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, EthtoolFec<'a>>, TransportError> {
        let seq = self.genl_socket.next_seq();
        self.genl_socket.send_buf.clear();
        build_fec_dump_request(&mut self.genl_socket.send_buf, seq, self.ethtool_family_id);
        let response = self.genl_socket.execute()?;
        Ok(parse_fec_dump(arena, response)?)
    }

    /// Get FEC settings for a single interface by index.
    /// Returns `None` if the interface doesn't exist or doesn't support FEC.
    pub fn get_fec<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<Option<EthtoolFec<'a>>, TransportError> {
        let seq = self.genl_socket.next_seq();
        self.genl_socket.send_buf.clear();
        build_fec_get_request(
            &mut self.genl_socket.send_buf,
            seq,
            self.ethtool_family_id,
            index,
        );
        let response = self.genl_socket.execute()?;
        Ok(parse_fec_get(arena, response)?)
    }

    /// Get FEC settings for a single interface by name.
    /// Returns `None` if the interface doesn't exist or doesn't support FEC.
    pub fn get_fec_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        name: &str,
    ) -> Result<Option<EthtoolFec<'a>>, TransportError> {
        let seq = self.genl_socket.next_seq();
        self.genl_socket.send_buf.clear();
        build_fec_get_by_name_request(
            &mut self.genl_socket.send_buf,
            seq,
            self.ethtool_family_id,
            name,
        );
        let response = self.genl_socket.execute()?;
        Ok(parse_fec_get(arena, response)?)
    }

    /// Set FEC configuration on an interface by name.
    ///
    /// Use `FecConfig::Manual(FecMode::Rs)` to force a mode, or
    /// `FecConfig::Auto` to let the driver pick based on the SFP module.
    pub fn set_fec(&mut self, name: &str, config: FecConfig) -> Result<(), TransportError> {
        let seq = self.genl_socket.next_seq();
        self.genl_socket.send_buf.clear();
        build_fec_set_request(
            &mut self.genl_socket.send_buf,
            seq,
            self.ethtool_family_id,
            name,
            config,
        );
        let response = self.genl_socket.execute()?;
        Ok(parse_fec_set_response(response)?)
    }

    /// Dump all IP addresses from all interfaces.
    pub fn dump_addrs<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, AddrInfo<'a>>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_addr_dump_request(&mut self.route_socket.send_buf, seq);
        let response = self.route_socket.execute()?;
        Ok(parse_addr_dump(arena, response)?)
    }

    /// Dump IP addresses for a single interface by index.
    /// Returns an empty list if the interface has no addresses.
    pub fn get_addrs<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<BVec<'a, AddrInfo<'a>>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_addr_dump_by_index_request(&mut self.route_socket.send_buf, seq, index);
        let response = self.route_socket.execute()?;
        Ok(parse_addr_dump(arena, response)?)
    }

    /// Dump all neighbour (ARP/NDP) entries from all interfaces.
    pub fn dump_neighbours<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, NeighInfo>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_neigh_dump_request(&mut self.route_socket.send_buf, seq);
        let response = self.route_socket.execute()?;
        Ok(parse_neigh_dump(arena, response)?)
    }

    /// Dump neighbour entries for a single interface by index.
    /// Returns an empty list if the interface has no neighbours.
    pub fn get_neighbours<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<BVec<'a, NeighInfo>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_neigh_dump_by_index_request(&mut self.route_socket.send_buf, seq, index);
        let response = self.route_socket.execute()?;
        Ok(parse_neigh_dump(arena, response)?)
    }

    /// Dump all routes from all routing tables.
    pub fn dump_routes<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, RouteInfo>, TransportError> {
        let seq = self.route_socket.next_seq();
        self.route_socket.send_buf.clear();
        build_route_dump_request(&mut self.route_socket.send_buf, seq);
        let response = self.route_socket.execute()?;
        Ok(parse_route_dump(arena, response)?)
    }

    /// Full interface dump: rtnetlink + ethtool + bridge VLANs merged.
    pub fn dump_interfaces<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, FullInterface<'a>>, TransportError> {
        let links = self.dump_links(arena)?;
        let ethtool = self.dump_ethtool_linkmodes(arena)?;
        let bridge_vlans = self.dump_bridge_vlans(arena)?;
        Ok(merge_link_ethtool(arena, &links, &ethtool, &bridge_vlans))
    }

    /// Get a single FullInterface by name
    pub fn get_full_interface_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        name: &str,
    ) -> Result<Option<FullInterface<'a>>, TransportError> {
        let link = match self.get_link_by_name(arena, name)? {
            Some(l) => l,
            None => return Ok(None),
        };
        let eth = self.get_ethtool_linkmodes_by_name(arena, name)?;

        let master = link
            .master_index
            .and_then(|master_idx| self.get_link(arena, master_idx).ok())
            .flatten();

        let master_kind = master.as_ref().and_then(|m| m.link_kind);
        let master_name = master.map(|m| m.name);

        // Only query bridge VLANs for actual bridge ports. The single-get
        // AF_BRIDGE path returns 8021q VLANs on the interface itself (e.g.
        // the default VLAN 1), not bridge VLAN membership. The dump path
        // only iterates bridge ports so it never returns these. Querying
        // only bridge members keeps the two paths consistent.
        let bridge_vlan = if master_kind == Some("bridge") {
            self.get_bridge_vlans_by_name(arena, name)?
        } else {
            None
        };

        let vlans = bridge_vlan
            .map(|entry| {
                let slice = entry.vlans.as_slice();
                arena.alloc_slice_copy(slice) as &[BridgeVlanEntry]
            })
            .unwrap_or(&[]);

        Ok(Some(FullInterface {
            name: link.name,
            index: link.index,
            flags: link.flags,
            mtu: link.mtu,
            mac: link.mac,
            oper_state: link.oper_state,
            carrier: link.carrier,
            master_index: link.master_index,
            master_kind,
            master_name,
            link_kind: link.link_kind,
            link_data: link.link_data,
            speed: eth.as_ref().map(|e| e.speed),
            duplex: eth.as_ref().map(|e| e.duplex),
            autoneg: eth.as_ref().map(|e| e.autoneg),
            lanes: eth.as_ref().and_then(|e| e.lanes),
            vlans,
        }))
    }
}
