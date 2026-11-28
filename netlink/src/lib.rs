//! High-performance netlink crate for network switch management.
//!
//! Replaces rtnetlink + ethtool crates with arena-allocated, visitor-based
//! parsing that minimizes heap allocations on the hot path.
//!
//! Every request is a value implementing [`Request`]; [`Netlink`] sends it
//! and parses the reply into an arena:
//!
//! ```no_run
//! use netlink_arena::{Bump, Netlink};
//! use netlink_arena::protocol::rtnetlink::link::{DumpLinks, SetLink};
//!
//! # fn main() -> Result<(), netlink_arena::error::Error> {
//! let mut nl = Netlink::new()?;
//! let arena = Bump::new();
//! let links = nl.get(&arena, &DumpLinks)?;
//! for link in links.interfaces.iter() {
//!     nl.apply(&SetLink::new(link.index).up())?;
//! }
//! # Ok(())
//! # }
//! ```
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

pub use crate::protocol::netlink::Request;
pub use bumpalo::Bump;
pub use bumpalo::collections::Vec as BVec;

use crate::error::Error;
use crate::protocol::ethtool::link_mode::DumpLinkModes;
use crate::protocol::ethtool::link_mode::{EthtoolLinkModeDump, GetLinkModes};
use crate::protocol::genetlink::{GENL_CTRL_NAME, GENL_ID_CTRL, ResolveFamily, parse_family_id};
use crate::protocol::rtnetlink::bridge_vlan::{BridgeVlanDump, DumpBridgeVlans};
use crate::protocol::rtnetlink::link::{DumpLinks, GetLink, IFF_UP, LinkDump};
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

/// An rtnetlink socket and a generic-netlink socket, plus the generic
/// family ids resolved so far.
pub struct Netlink {
    route: NetlinkSocket,
    genl: NetlinkSocket,
    families: Vec<(&'static str, u16)>,
}

impl Netlink {
    /// Open both sockets. Generic families resolve on first use.
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            route: NetlinkSocket::new(crate::sys::NETLINK_ROUTE)?,
            genl: NetlinkSocket::new(crate::sys::NETLINK_GENERIC)?,
            families: vec![(GENL_CTRL_NAME, GENL_ID_CTRL)],
        })
    }

    /// Raise both sockets' max receive buffer for very large dumps (e.g. a
    /// full route table). See [`NetlinkSocket::set_max_recv_buf`].
    pub fn set_max_recv_buf(&mut self, bytes: usize) {
        self.route.set_max_recv_buf(bytes);
        self.genl.set_max_recv_buf(bytes);
    }

    /// Send `req` and parse its reply into `arena`.
    pub fn get<'a, R: Request>(&mut self, arena: &'a Bump, req: &R) -> Result<R::Reply<'a>, Error> {
        let reply = self.reply(req)?;
        R::parse(arena, reply)
    }

    /// Send `req` and wait for its ACK.
    pub fn apply<R>(&mut self, req: &R) -> Result<(), Error>
    where
        R: for<'a> Request<Reply<'a> = ()>,
    {
        let reply = self.reply(req)?;
        R::parse(&Bump::new(), reply)
    }

    /// Send `req` and return the raw reply bytes.
    pub fn reply<R: Request>(&mut self, req: &R) -> Result<&[u8], Error> {
        match R::FAMILY {
            None => self.route.request(req, 0),
            Some(name) => {
                let id = self.family_id(name)?;
                self.genl.request(req, id)
            }
        }
    }

    /// The id of generic-netlink family `name`, resolved once and cached.
    pub fn family_id(&mut self, name: &'static str) -> Result<u16, Error> {
        if let Some(&(_, id)) = self.families.iter().find(|(n, _)| *n == name) {
            return Ok(id);
        }
        let reply = self.genl.request(&ResolveFamily { name }, GENL_ID_CTRL)?;
        let id = parse_family_id(reply)?;
        self.families.push((name, id));
        Ok(id)
    }
}

/// Full interface dump: rtnetlink + ethtool + bridge VLANs merged.
pub fn dump_interfaces<'a>(
    nl: &mut Netlink,
    arena: &'a Bump,
) -> Result<BVec<'a, FullInterface<'a>>, Error> {
    let links = nl.get(arena, &DumpLinks)?;
    let ethtool = nl.get(arena, &DumpLinkModes)?;
    let bridge_vlans = nl.get(arena, &DumpBridgeVlans)?;
    Ok(merge_link_ethtool(arena, &links, &ethtool, &bridge_vlans))
}

/// Get a single FullInterface by name.
pub fn get_full_interface_by_name<'a>(
    nl: &mut Netlink,
    arena: &'a Bump,
    name: &str,
) -> Result<Option<FullInterface<'a>>, Error> {
    let link = match nl.get(
        arena,
        &GetLink {
            target: Target::Name(name),
        },
    )? {
        Some(l) => l,
        None => return Ok(None),
    };
    let eth = nl.get(
        arena,
        &GetLinkModes {
            target: Target::Name(name),
        },
    )?;

    let master = match link.master_index {
        Some(master_idx) => nl.get(
            arena,
            &GetLink {
                target: Target::Index(master_idx),
            },
        )?,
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
        let dump = nl.get(arena, &DumpBridgeVlans)?;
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
