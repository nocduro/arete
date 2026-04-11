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
use crate::protocol::ethtool::link_mode::{
    EthtoolLinkMode, build_linkmodes_dump_request, build_linkmodes_get_by_name_request,
    build_linkmodes_get_request, parse_linkmodes_dump, parse_linkmodes_get,
};
use crate::protocol::genetlink::{build_resolve_family_request, parse_family_id};
use crate::protocol::rtnetlink::bridge_vlan::{
    BridgeVlanDump, BridgeVlanDumpEntry, build_bridge_vlan_dump_request,
    build_bridge_vlan_get_by_name_request, build_bridge_vlan_get_request, parse_bridge_vlan_dump,
    parse_bridge_vlan_get,
};
use crate::protocol::rtnetlink::link::{
    LinkDump, LinkInfo, build_link_dump_request, build_link_get_by_name_request,
    build_link_get_request, parse_link_dump, parse_link_get,
};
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
    pub mac: [u8; 6],
    pub oper_state: OperState,
    pub carrier: Option<u8>,
    pub master_index: Option<u32>,
    pub link_kind: Option<&'a str>,
    pub link_data: Option<LinkData>,

    // From ethtool
    pub speed: Option<u32>,
    pub duplex: Option<Duplex>,
    pub autoneg: Option<bool>,
    pub lanes: Option<u32>,
}

/// Merge rtnetlink link dump with ethtool link mode data.
/// Matching is done by interface name (ethtool responses include dev_name).
pub fn merge_link_ethtool<'a>(
    arena: &'a Bump,
    links: &LinkDump<'a>,
    ethtool: &[EthtoolLinkMode<'a>],
) -> BVec<'a, FullInterface<'a>> {
    let mut result = BVec::with_capacity_in(links.interfaces.len(), arena);

    for link in links.interfaces.iter() {
        // Find matching ethtool data by name
        let eth = ethtool.iter().find(|e| e.dev_name == Some(link.name));

        result.push(FullInterface {
            name: link.name,
            index: link.index,
            flags: link.flags,
            mtu: link.mtu,
            mac: link.mac,
            oper_state: link.oper_state,
            carrier: link.carrier,
            master_index: link.master_index,
            link_kind: link.link_kind,
            link_data: link.link_data,
            speed: eth.and_then(|e| e.speed),
            duplex: eth.and_then(|e| e.duplex),
            autoneg: eth.and_then(|e| e.autoneg),
            lanes: eth.and_then(|e| e.lanes),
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

    /// Dump ethtool link mode info for all interfaces.
    pub fn dump_ethtool_linkmodes<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, EthtoolLinkMode<'a>>, TransportError> {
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

    /// Full interface dump: rtnetlink + ethtool merged.
    pub fn dump_interfaces<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, FullInterface<'a>>, TransportError> {
        let links = self.dump_links(arena)?;
        let ethtool = self.dump_ethtool_linkmodes(arena)?;
        Ok(merge_link_ethtool(arena, &links, &ethtool))
    }
}
