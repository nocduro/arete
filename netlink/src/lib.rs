//! High-performance netlink crate for network switch management.
//!
//! Replaces rtnetlink + ethtool crates with arena-allocated, visitor-based
//! parsing that minimizes heap allocations on the hot path.
//!
//! # Platform support
//!
//! This crate is **little-endian Linux only**. It speaks the kernel netlink
//! ABI directly and assumes native (little-endian) byte order for host-endian
//! fields, and the raw syscall layer in [`sys`] is built around the Linux
//! `AF_NETLINK` socket interface. Building for any other target is a hard
//! compile error rather than a silent runtime misbehavior.

#[cfg(not(all(target_os = "linux", target_endian = "little")))]
compile_error!("the netlink_arena crate supports little-endian Linux targets only");

pub mod error;
pub mod protocol;
pub mod sys;
pub mod transport;
pub mod types;
pub mod visitor;

pub use bumpalo::Bump;
pub use bumpalo::collections::Vec as BVec;

use crate::error::TransportError;
use crate::protocol::devlink::dev::{build_dev_dump_request, parse_dev_dump};
use crate::protocol::devlink::port::{
    DevlinkPort, build_port_dump_request, build_port_get_request, build_port_split_request,
    build_port_unsplit_request, parse_port_ack, parse_port_dump, parse_port_get,
};
use crate::protocol::devlink::{DEVLINK_GENL_NAME, DevlinkHandle};
use crate::protocol::ethtool::fec::{
    EthtoolFec, FecConfig, build_fec_dump_request, build_fec_get_by_name_request,
    build_fec_get_request, build_fec_set_request, parse_fec_dump, parse_fec_get,
    parse_fec_set_response,
};
use crate::protocol::ethtool::link_mode::{
    EthtoolLinkMode, EthtoolLinkModeDump, LinkModesConfig, build_linkmodes_dump_request,
    build_linkmodes_get_by_name_request, build_linkmodes_get_request, build_linkmodes_set_request,
    parse_linkmodes_dump, parse_linkmodes_get, parse_linkmodes_set_response,
};
use crate::protocol::genetlink::{GenlRequest, build_resolve_family_request, parse_family_id};
use crate::protocol::rtnetlink::address::{
    AddrInfo, build_addr_dump_by_index_request, build_addr_dump_request, parse_addr_dump,
};
use crate::protocol::rtnetlink::bridge_vlan::{
    BridgeVlanDump, build_bridge_vlan_dump_request, build_vlan_add_request, build_vlan_del_request,
    parse_bridge_vlan_dump,
};
use crate::protocol::rtnetlink::link::{
    IFF_UP, LinkDump, LinkInfo, SetBridge, SetLink, build_link_delete_request,
    build_link_dump_request, build_link_get_by_name_request, build_link_get_request,
    parse_link_ack, parse_link_dump, parse_link_get,
};
use crate::protocol::rtnetlink::neighbour::{
    NeighInfo, build_neigh_dump_by_index_request, build_neigh_dump_request, parse_neigh_dump,
};
use crate::protocol::rtnetlink::route::{RouteInfo, build_route_dump_request, parse_route_dump};
use crate::transport::sync_socket::NetlinkSocket;
use crate::types::*;

/// Combined interface data from rtnetlink + ethtool.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct FullInterface<'a> {
    // From rtnetlink
    pub name: &'a str,
    pub index: u32,
    pub flags: u32,
    pub mtu: u32,
    /// Hardware address. `None` for interfaces without one (e.g. WireGuard, tun).
    pub mac: Option<Mac>,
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
    /// Speeds (Mb/s) the device supports; sorted, deduplicated.
    pub supported_speeds: &'a [u32],
    /// Speeds (Mb/s) currently advertised for autonegotiation. Valid even
    /// while the link is down; empty on mlxsw when autoneg is off.
    pub advertised_speeds: &'a [u32],
    /// Kernel link-mode bit index of each supported speed mode (e.g.
    /// 31 = `25000baseCR`; one speed can span several modes). This is the
    /// `advertise` list for [`LinkModesConfig::Auto`].
    pub supported_speed_bits: &'a [u32],

    // From bridge VLAN dump
    pub vlans: &'a [BridgeVlanEntry],
}

impl<'a> FullInterface<'a> {
    pub fn is_admin_up(&self) -> bool {
        self.flags & IFF_UP != 0
    }
}

/// Merge rtnetlink link dump with ethtool link mode and bridge VLAN data.
/// Lookups are O(log n) binary searches by interface index.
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
            speed: eth.and_then(|e| e.speed),
            duplex: eth.map(|e| e.duplex),
            autoneg: eth.map(|e| e.autoneg),
            lanes: eth.and_then(|e| e.lanes),
            supported_speeds: eth
                .map(|e| arena.alloc_slice_copy(&e.supported_speeds) as &[u32])
                .unwrap_or(&[]),
            advertised_speeds: eth
                .map(|e| arena.alloc_slice_copy(&e.advertised_speeds) as &[u32])
                .unwrap_or(&[]),
            supported_speed_bits: eth
                .map(|e| arena.alloc_slice_copy(&e.supported_speed_bits) as &[u32])
                .unwrap_or(&[]),
            vlans,
        });
    }

    result
}

// --- Typed sockets ---

/// A netlink socket bound to `NETLINK_ROUTE`, exposing rtnetlink operations
/// (links, bridge VLANs, addresses, neighbours, routes).
pub struct NetlinkRouteSocket(NetlinkSocket);

impl NetlinkRouteSocket {
    /// Open a `NETLINK_ROUTE` socket.
    pub fn new() -> Result<Self, TransportError> {
        Ok(Self(NetlinkSocket::new(crate::sys::NETLINK_ROUTE)?))
    }

    /// Raise the max receive buffer for very large dumps (e.g. a full route
    /// table). See [`NetlinkSocket::set_max_recv_buf`].
    pub fn set_max_recv_buf(&mut self, bytes: usize) {
        self.0.set_max_recv_buf(bytes);
    }

    /// Execute a pre-built RTM_NEWLINK/RTM_SETLINK/RTM_DELLINK request and parse
    /// the ACK. The request must already be in the send buffer.
    fn exec_ack(&mut self) -> Result<(), TransportError> {
        let response = self.0.execute()?;
        Ok(parse_link_ack(response)?)
    }

    /// Dump all link information from rtnetlink.
    pub fn dump_links<'a>(&mut self, arena: &'a Bump) -> Result<LinkDump<'a>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_link_dump_request(&mut self.0.send_buf, seq);
        let response = self.0.execute()?;
        Ok(parse_link_dump(arena, response)?)
    }

    /// Get a single interface by index. Returns `None` if it doesn't exist.
    pub fn get_link<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<Option<LinkInfo<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_link_get_request(&mut self.0.send_buf, seq, index);
        let response = self.0.execute()?;
        Ok(parse_link_get(arena, response)?)
    }

    /// Get a single interface by name. Returns `None` if it doesn't exist.
    pub fn get_link_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        name: &str,
    ) -> Result<Option<LinkInfo<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_link_get_by_name_request(&mut self.0.send_buf, seq, name);
        let response = self.0.execute()?;
        Ok(parse_link_get(arena, response)?)
    }

    /// Create a new bridge link, administratively up. A bridge has no
    /// lower device, so up-at-create cannot fail the way it can for a
    /// vlan — and a bridge that is admin-down forwards nothing, so a
    /// down bridge is never the state a caller wants from "create".
    pub fn create_bridge(
        &mut self,
        name: &str,
        vlan_filtering: bool,
    ) -> Result<(), TransportError> {
        use crate::protocol::rtnetlink::link::NewLink;
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        NewLink::new(name)
            .bridge()
            .vlan_filtering(vlan_filtering)
            .up()
            .build(&mut self.0.send_buf, seq);
        self.exec_ack()
    }

    /// Create a VLAN subinterface over `parent_index`. Created admin-down
    /// on purpose: asking for IFF_UP in the create fails with ENETDOWN
    /// while the parent is down. The caller ups it afterwards (the kernel
    /// also ups every vlan when its lower device transitions to up).
    pub fn create_vlan(
        &mut self,
        name: &str,
        parent_index: u32,
        vid: u16,
    ) -> Result<(), TransportError> {
        use crate::protocol::rtnetlink::link::NewLink;
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        NewLink::new(name)
            .vlan(parent_index, vid)
            .build(&mut self.0.send_buf, seq);
        self.exec_ack()
    }

    /// Create a dummy link: a software netdev that takes the same
    /// attribute and enslavement operations a physical port does. Its
    /// use here is as a switch-port stand-in for tests running inside a
    /// network namespace, where no real ports exist.
    pub fn create_dummy(&mut self, name: &str) -> Result<(), TransportError> {
        use crate::protocol::rtnetlink::link::NewLink;
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        NewLink::new(name).dummy().build(&mut self.0.send_buf, seq);
        self.exec_ack()
    }

    /// Modify an existing link. Uses the `SetLink` builder.
    pub fn set_link(&mut self, link: SetLink) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        link.build(&mut self.0.send_buf, seq);
        self.exec_ack()
    }

    /// Modify an existing bridge in place. Uses the `SetBridge` builder.
    pub fn set_bridge(&mut self, bridge: SetBridge) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        bridge.build(&mut self.0.send_buf, seq);
        self.exec_ack()
    }

    /// Delete a link by interface index.
    pub fn delete_link(&mut self, index: u32) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_link_delete_request(&mut self.0.send_buf, seq, index);
        self.exec_ack()
    }

    /// Dump bridge VLAN info for all interfaces.
    pub fn dump_bridge_vlans<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BridgeVlanDump<'a>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_bridge_vlan_dump_request(&mut self.0.send_buf, seq);
        let response = self.0.execute()?;
        Ok(parse_bridge_vlan_dump(arena, response)?)
    }

    /// Add one or more VLANs to a bridge port in a single kernel message.
    ///
    /// Each entry's `flags` is a combination of `BridgeVlanEntry::PVID` and/or
    /// `BridgeVlanEntry::UNTAGGED`, or 0 for a plain tagged VLAN. Applies to
    /// the given interface only; OR in `BridgeVlanEntry::MASTER` to also
    /// apply to the bridge device itself.
    pub fn add_bridge_vlans(
        &mut self,
        index: u32,
        vlans: &[BridgeVlanEntry],
    ) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_vlan_add_request(&mut self.0.send_buf, seq, index, vlans, false);
        self.exec_ack()
    }

    /// Add one or more VLANs to the addressed device's own entries —
    /// `index` is the *bridge*, which joins each VLAN itself
    /// (`bridge vlan add dev <br> vid <v> self`). Required for an SVI:
    /// tagged frames only reach a vlan link over the bridge when the
    /// bridge device is a member of that VLAN.
    pub fn add_bridge_vlans_self(
        &mut self,
        index: u32,
        vlans: &[BridgeVlanEntry],
    ) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_vlan_add_request(&mut self.0.send_buf, seq, index, vlans, true);
        self.exec_ack()
    }

    /// Remove one or more VLANs from a bridge port in a single kernel message.
    pub fn del_bridge_vlans(&mut self, index: u32, vids: &[u16]) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_vlan_del_request(&mut self.0.send_buf, seq, index, vids, false);
        self.exec_ack()
    }

    /// Remove one or more VLANs from the addressed device's own entries
    /// (the bridge-device counterpart of [`Self::del_bridge_vlans`]).
    pub fn del_bridge_vlans_self(
        &mut self,
        index: u32,
        vids: &[u16],
    ) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_vlan_del_request(&mut self.0.send_buf, seq, index, vids, true);
        self.exec_ack()
    }

    /// Dump all IP addresses from all interfaces.
    pub fn dump_addrs<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, AddrInfo<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_addr_dump_request(&mut self.0.send_buf, seq);
        let response = self.0.execute()?;
        Ok(parse_addr_dump(arena, response)?)
    }

    /// Dump IP addresses for a single interface by index.
    /// Returns an empty list if the interface has no addresses, and
    /// an error (ENODEV) if the interface doesn't exist.
    pub fn get_addrs<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<BVec<'a, AddrInfo<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_addr_dump_by_index_request(&mut self.0.send_buf, seq, index);
        let response = self.0.execute()?;
        Ok(parse_addr_dump(arena, response)?)
    }

    /// Dump all neighbour (ARP/NDP) entries from all interfaces.
    pub fn dump_neighbours<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, NeighInfo>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_neigh_dump_request(&mut self.0.send_buf, seq);
        let response = self.0.execute()?;
        Ok(parse_neigh_dump(arena, response)?)
    }

    /// Dump neighbour entries for a single interface by index.
    /// Returns an empty list if the interface has no neighbours, and
    /// an error (ENODEV) if the interface doesn't exist.
    pub fn get_neighbours<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<BVec<'a, NeighInfo>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_neigh_dump_by_index_request(&mut self.0.send_buf, seq, index);
        let response = self.0.execute()?;
        Ok(parse_neigh_dump(arena, response)?)
    }

    /// Dump all routes from all routing tables.
    pub fn dump_routes<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, RouteInfo>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_route_dump_request(&mut self.0.send_buf, seq);
        let response = self.0.execute()?;
        Ok(parse_route_dump(arena, response)?)
    }
}

/// A netlink socket bound to `NETLINK_GENERIC`, exposing generic-netlink
/// operations (family resolution and ethtool).
///
/// The ethtool methods take the resolved family id as a parameter rather than
/// caching it, so the socket itself stays a thin protocol wrapper; callers
/// (such as [`SwitchManager`]) resolve the id once and pass it in.
pub struct NetlinkGenericSocket(NetlinkSocket);

impl NetlinkGenericSocket {
    /// Open a `NETLINK_GENERIC` socket.
    pub fn new() -> Result<Self, TransportError> {
        Ok(Self(NetlinkSocket::new(crate::sys::NETLINK_GENERIC)?))
    }

    /// Resolve a generic-netlink family name to its numeric id.
    pub fn resolve_family(&mut self, name: &str) -> Result<u16, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_resolve_family_request(&mut self.0.send_buf, seq, name);
        let response = self.0.execute()?;
        Ok(parse_family_id(response)?)
    }

    /// Dump ethtool link mode info for all interfaces.
    pub fn dump_ethtool_linkmodes<'a>(
        &mut self,
        arena: &'a Bump,
        family_id: u16,
    ) -> Result<EthtoolLinkModeDump<'a>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_linkmodes_dump_request(&mut self.0.send_buf, GenlRequest { family_id, seq });
        let response = self.0.execute()?;
        Ok(parse_linkmodes_dump(arena, response)?)
    }

    /// Get ethtool link mode info for a single interface by index.
    /// Returns `None` if the interface doesn't exist or doesn't support ethtool.
    pub fn get_ethtool_linkmodes<'a>(
        &mut self,
        arena: &'a Bump,
        family_id: u16,
        index: u32,
    ) -> Result<Option<EthtoolLinkMode<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_linkmodes_get_request(&mut self.0.send_buf, GenlRequest { family_id, seq }, index);
        let response = self.0.execute()?;
        Ok(parse_linkmodes_get(arena, response)?)
    }

    /// Get ethtool link mode info for a single interface by name.
    /// Returns `None` if the interface doesn't exist or doesn't support ethtool.
    pub fn get_ethtool_linkmodes_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        family_id: u16,
        name: &str,
    ) -> Result<Option<EthtoolLinkMode<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_linkmodes_get_by_name_request(
            &mut self.0.send_buf,
            GenlRequest { family_id, seq },
            name,
        );
        let response = self.0.execute()?;
        Ok(parse_linkmodes_get(arena, response)?)
    }

    /// Dump FEC settings for all interfaces.
    pub fn dump_fec<'a>(
        &mut self,
        arena: &'a Bump,
        family_id: u16,
    ) -> Result<BVec<'a, EthtoolFec<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_fec_dump_request(&mut self.0.send_buf, GenlRequest { family_id, seq });
        let response = self.0.execute()?;
        Ok(parse_fec_dump(arena, response)?)
    }

    /// Get FEC settings for a single interface by index.
    /// Returns `None` if the interface doesn't exist or doesn't support FEC.
    pub fn get_fec<'a>(
        &mut self,
        arena: &'a Bump,
        family_id: u16,
        index: u32,
    ) -> Result<Option<EthtoolFec<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_fec_get_request(&mut self.0.send_buf, GenlRequest { family_id, seq }, index);
        let response = self.0.execute()?;
        Ok(parse_fec_get(arena, response)?)
    }

    /// Get FEC settings for a single interface by name.
    /// Returns `None` if the interface doesn't exist or doesn't support FEC.
    pub fn get_fec_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        family_id: u16,
        name: &str,
    ) -> Result<Option<EthtoolFec<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_fec_get_by_name_request(&mut self.0.send_buf, GenlRequest { family_id, seq }, name);
        let response = self.0.execute()?;
        Ok(parse_fec_get(arena, response)?)
    }

    /// Set link modes (speed/autoneg) on an interface by index.
    ///
    /// Use `LinkModesConfig::Forced { speed_mbps }` to pin a speed with
    /// autoneg off, or `LinkModesConfig::Auto { advertise }` to enable
    /// autoneg over the given link-mode bits (typically the full
    /// `supported_speed_bits` from a linkmodes GET).
    ///
    /// The kernel no-ops identical-to-current requests; on an actual
    /// change drivers like mlxsw bounce the port to apply it.
    pub fn set_linkmodes(
        &mut self,
        family_id: u16,
        index: u32,
        config: &LinkModesConfig<'_>,
    ) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_linkmodes_set_request(
            &mut self.0.send_buf,
            GenlRequest { family_id, seq },
            index,
            config,
        );
        let response = self.0.execute()?;
        Ok(parse_linkmodes_set_response(response)?)
    }

    /// Set FEC configuration on an interface by name.
    ///
    /// Use `FecConfig::Manual(FecMode::Rs)` to force a mode, or
    /// `FecConfig::Auto` to let the driver pick based on the SFP module.
    pub fn set_fec(
        &mut self,
        family_id: u16,
        name: &str,
        config: FecConfig,
    ) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_fec_set_request(
            &mut self.0.send_buf,
            GenlRequest { family_id, seq },
            name,
            config,
        )?;
        let response = self.0.execute()?;
        Ok(parse_fec_set_response(response)?)
    }

    /// Dump the handles of all devlink devices.
    pub fn dump_devlink_devices<'a>(
        &mut self,
        arena: &'a Bump,
        family_id: u16,
    ) -> Result<BVec<'a, DevlinkHandle<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_dev_dump_request(&mut self.0.send_buf, GenlRequest { family_id, seq });
        let response = self.0.execute()?;
        Ok(parse_dev_dump(arena, response)?)
    }

    /// Dump all devlink ports of all devices.
    pub fn dump_devlink_ports<'a>(
        &mut self,
        arena: &'a Bump,
        family_id: u16,
    ) -> Result<BVec<'a, DevlinkPort<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_port_dump_request(&mut self.0.send_buf, GenlRequest { family_id, seq });
        let response = self.0.execute()?;
        Ok(parse_port_dump(arena, response)?)
    }

    /// Get one devlink port. Returns `None` if the device or port index
    /// doesn't exist.
    pub fn get_devlink_port<'a>(
        &mut self,
        arena: &'a Bump,
        family_id: u16,
        handle: &DevlinkHandle<'_>,
        port_index: u32,
    ) -> Result<Option<DevlinkPort<'a>>, TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_port_get_request(
            &mut self.0.send_buf,
            GenlRequest { family_id, seq },
            handle,
            port_index,
        );
        let response = self.0.execute()?;
        Ok(parse_port_get(arena, response)?)
    }

    /// Split a devlink port into `count` subports. The kernel rejects a
    /// count that is not a power of two in `2..=lanes`, and any port that
    /// is not splittable, with EINVAL.
    pub fn split_devlink_port(
        &mut self,
        family_id: u16,
        handle: &DevlinkHandle<'_>,
        port_index: u32,
        count: u32,
    ) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_port_split_request(
            &mut self.0.send_buf,
            GenlRequest { family_id, seq },
            handle,
            port_index,
            count,
        );
        let response = self.0.execute()?;
        Ok(parse_port_ack(response)?)
    }

    /// Unsplit the split port that `port_index` (any of its subports)
    /// belongs to.
    pub fn unsplit_devlink_port(
        &mut self,
        family_id: u16,
        handle: &DevlinkHandle<'_>,
        port_index: u32,
    ) -> Result<(), TransportError> {
        let seq = self.0.next_seq();
        self.0.send_buf.clear();
        build_port_unsplit_request(
            &mut self.0.send_buf,
            GenlRequest { family_id, seq },
            handle,
            port_index,
        );
        let response = self.0.execute()?;
        Ok(parse_port_ack(response)?)
    }
}

/// Manages a route socket + generic socket and the ethtool and devlink
/// family IDs.
///
/// The per-protocol work lives on [`NetlinkRouteSocket`] and
/// [`NetlinkGenericSocket`]; the methods here are thin forwarders that pick the
/// right socket (and inject the resolved family id), plus the composite
/// dumps that span both.
pub struct SwitchManager {
    route: NetlinkRouteSocket,
    genl: NetlinkGenericSocket,
    ethtool_family_id: u16,
    devlink_family_id: u16,
}

impl SwitchManager {
    /// Create a SwitchManager, resolving the ethtool and devlink family
    /// IDs at startup.
    pub fn new() -> Result<Self, TransportError> {
        let route = NetlinkRouteSocket::new()?;
        let mut genl = NetlinkGenericSocket::new()?;
        let ethtool_family_id = genl.resolve_family("ethtool")?;
        let devlink_family_id = genl.resolve_family(DEVLINK_GENL_NAME)?;
        Ok(Self {
            route,
            genl,
            ethtool_family_id,
            devlink_family_id,
        })
    }

    /// Dump all link information from rtnetlink.
    pub fn dump_links<'a>(&mut self, arena: &'a Bump) -> Result<LinkDump<'a>, TransportError> {
        self.route.dump_links(arena)
    }

    /// Get a single interface by index. Returns `None` if it doesn't exist.
    pub fn get_link<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<Option<LinkInfo<'a>>, TransportError> {
        self.route.get_link(arena, index)
    }

    /// Get a single interface by name. Returns `None` if it doesn't exist.
    pub fn get_link_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        name: &str,
    ) -> Result<Option<LinkInfo<'a>>, TransportError> {
        self.route.get_link_by_name(arena, name)
    }

    /// Create a new bridge link.
    pub fn create_bridge(
        &mut self,
        name: &str,
        vlan_filtering: bool,
    ) -> Result<(), TransportError> {
        self.route.create_bridge(name, vlan_filtering)
    }

    /// Create a VLAN subinterface over `parent_index`, admin-down.
    /// See [`NetlinkRouteSocket::create_vlan`].
    pub fn create_vlan(
        &mut self,
        name: &str,
        parent_index: u32,
        vid: u16,
    ) -> Result<(), TransportError> {
        self.route.create_vlan(name, parent_index, vid)
    }

    /// Create a dummy link — a switch-port stand-in for netns tests.
    /// See [`NetlinkRouteSocket::create_dummy`].
    pub fn create_dummy(&mut self, name: &str) -> Result<(), TransportError> {
        self.route.create_dummy(name)
    }

    /// Modify an existing link. Uses the `SetLink` builder.
    pub fn set_link(&mut self, link: SetLink) -> Result<(), TransportError> {
        self.route.set_link(link)
    }

    /// Modify an existing bridge in place. Uses the `SetBridge` builder.
    pub fn set_bridge(&mut self, bridge: SetBridge) -> Result<(), TransportError> {
        self.route.set_bridge(bridge)
    }

    /// Delete a link by interface index.
    pub fn delete_link(&mut self, index: u32) -> Result<(), TransportError> {
        self.route.delete_link(index)
    }

    /// Dump bridge VLAN info for all interfaces.
    pub fn dump_bridge_vlans<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BridgeVlanDump<'a>, TransportError> {
        self.route.dump_bridge_vlans(arena)
    }

    /// Add one or more VLANs to a bridge port in a single kernel message.
    pub fn add_bridge_vlans(
        &mut self,
        index: u32,
        vlans: &[BridgeVlanEntry],
    ) -> Result<(), TransportError> {
        self.route.add_bridge_vlans(index, vlans)
    }

    /// Add one or more VLANs to the bridge device's own entries — `index`
    /// is the bridge itself. See [`NetlinkRouteSocket::add_bridge_vlans_self`].
    pub fn add_bridge_vlans_self(
        &mut self,
        index: u32,
        vlans: &[BridgeVlanEntry],
    ) -> Result<(), TransportError> {
        self.route.add_bridge_vlans_self(index, vlans)
    }

    /// Remove one or more VLANs from a bridge port in a single kernel message.
    pub fn del_bridge_vlans(&mut self, index: u32, vids: &[u16]) -> Result<(), TransportError> {
        self.route.del_bridge_vlans(index, vids)
    }

    /// Remove one or more VLANs from the bridge device's own entries.
    pub fn del_bridge_vlans_self(
        &mut self,
        index: u32,
        vids: &[u16],
    ) -> Result<(), TransportError> {
        self.route.del_bridge_vlans_self(index, vids)
    }

    /// Dump all IP addresses from all interfaces.
    pub fn dump_addrs<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, AddrInfo<'a>>, TransportError> {
        self.route.dump_addrs(arena)
    }

    /// Dump IP addresses for a single interface by index.
    pub fn get_addrs<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<BVec<'a, AddrInfo<'a>>, TransportError> {
        self.route.get_addrs(arena, index)
    }

    /// Dump all neighbour (ARP/NDP) entries from all interfaces.
    pub fn dump_neighbours<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, NeighInfo>, TransportError> {
        self.route.dump_neighbours(arena)
    }

    /// Dump neighbour entries for a single interface by index.
    pub fn get_neighbours<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<BVec<'a, NeighInfo>, TransportError> {
        self.route.get_neighbours(arena, index)
    }

    /// Dump all routes from all routing tables.
    pub fn dump_routes<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, RouteInfo>, TransportError> {
        self.route.dump_routes(arena)
    }

    /// Dump ethtool link mode info for all interfaces.
    pub fn dump_ethtool_linkmodes<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<EthtoolLinkModeDump<'a>, TransportError> {
        self.genl
            .dump_ethtool_linkmodes(arena, self.ethtool_family_id)
    }

    /// Get ethtool link mode info for a single interface by index.
    pub fn get_ethtool_linkmodes<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<Option<EthtoolLinkMode<'a>>, TransportError> {
        self.genl
            .get_ethtool_linkmodes(arena, self.ethtool_family_id, index)
    }

    /// Get ethtool link mode info for a single interface by name.
    pub fn get_ethtool_linkmodes_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        name: &str,
    ) -> Result<Option<EthtoolLinkMode<'a>>, TransportError> {
        self.genl
            .get_ethtool_linkmodes_by_name(arena, self.ethtool_family_id, name)
    }

    /// Dump FEC settings for all interfaces.
    pub fn dump_fec<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, EthtoolFec<'a>>, TransportError> {
        self.genl.dump_fec(arena, self.ethtool_family_id)
    }

    /// Get FEC settings for a single interface by index.
    pub fn get_fec<'a>(
        &mut self,
        arena: &'a Bump,
        index: u32,
    ) -> Result<Option<EthtoolFec<'a>>, TransportError> {
        self.genl.get_fec(arena, self.ethtool_family_id, index)
    }

    /// Get FEC settings for a single interface by name.
    pub fn get_fec_by_name<'a>(
        &mut self,
        arena: &'a Bump,
        name: &str,
    ) -> Result<Option<EthtoolFec<'a>>, TransportError> {
        self.genl
            .get_fec_by_name(arena, self.ethtool_family_id, name)
    }

    /// Set link modes (speed/autoneg) on an interface by index.
    pub fn set_linkmodes(
        &mut self,
        index: u32,
        config: &LinkModesConfig<'_>,
    ) -> Result<(), TransportError> {
        self.genl
            .set_linkmodes(self.ethtool_family_id, index, config)
    }

    /// Set FEC configuration on an interface by name.
    pub fn set_fec(&mut self, name: &str, config: FecConfig) -> Result<(), TransportError> {
        self.genl.set_fec(self.ethtool_family_id, name, config)
    }

    /// Dump the handles of all devlink devices.
    pub fn dump_devlink_devices<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, DevlinkHandle<'a>>, TransportError> {
        self.genl
            .dump_devlink_devices(arena, self.devlink_family_id)
    }

    /// Dump all devlink ports of all devices.
    pub fn dump_devlink_ports<'a>(
        &mut self,
        arena: &'a Bump,
    ) -> Result<BVec<'a, DevlinkPort<'a>>, TransportError> {
        self.genl.dump_devlink_ports(arena, self.devlink_family_id)
    }

    /// Get one devlink port. Returns `None` if the device or port index
    /// doesn't exist.
    pub fn get_devlink_port<'a>(
        &mut self,
        arena: &'a Bump,
        handle: &DevlinkHandle<'_>,
        port_index: u32,
    ) -> Result<Option<DevlinkPort<'a>>, TransportError> {
        self.genl
            .get_devlink_port(arena, self.devlink_family_id, handle, port_index)
    }

    /// Split a devlink port into `count` subports.
    /// See [`NetlinkGenericSocket::split_devlink_port`].
    pub fn split_devlink_port(
        &mut self,
        handle: &DevlinkHandle<'_>,
        port_index: u32,
        count: u32,
    ) -> Result<(), TransportError> {
        self.genl
            .split_devlink_port(self.devlink_family_id, handle, port_index, count)
    }

    /// Unsplit the split port that `port_index` belongs to.
    /// See [`NetlinkGenericSocket::unsplit_devlink_port`].
    pub fn unsplit_devlink_port(
        &mut self,
        handle: &DevlinkHandle<'_>,
        port_index: u32,
    ) -> Result<(), TransportError> {
        self.genl
            .unsplit_devlink_port(self.devlink_family_id, handle, port_index)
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

        let master = match link.master_index {
            Some(master_idx) => self.get_link(arena, master_idx)?,
            None => None,
        };

        let master_kind = master.as_ref().and_then(|m| m.link_kind);
        let master_name = master.map(|m| m.name);

        // Bridge VLAN membership is only returned by the dump path — the
        // single-get RTM_GETLINK comes back as AF_UNSPEC with no bridge
        // VLAN attributes, even when AF_BRIDGE is requested. So for
        // bridge ports *and* the bridge device itself we dump and look
        // up by index.
        let vlans = if master_kind == Some("bridge") || link.link_kind == Some("bridge") {
            let dump = self.dump_bridge_vlans(arena)?;
            dump.by_index(link.index)
                .map(|entry| {
                    let slice = entry.vlans.as_slice();
                    arena.alloc_slice_copy(slice) as &[BridgeVlanEntry]
                })
                .unwrap_or(&[])
        } else {
            &[]
        };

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
            speed: eth.as_ref().and_then(|e| e.speed),
            duplex: eth.as_ref().map(|e| e.duplex),
            autoneg: eth.as_ref().map(|e| e.autoneg),
            lanes: eth.as_ref().and_then(|e| e.lanes),
            supported_speeds: eth
                .as_ref()
                .map(|e| arena.alloc_slice_copy(&e.supported_speeds) as &[u32])
                .unwrap_or(&[]),
            advertised_speeds: eth
                .as_ref()
                .map(|e| arena.alloc_slice_copy(&e.advertised_speeds) as &[u32])
                .unwrap_or(&[]),
            supported_speed_bits: eth
                .as_ref()
                .map(|e| arena.alloc_slice_copy(&e.supported_speed_bits) as &[u32])
                .unwrap_or(&[]),
            vlans,
        }))
    }
}
