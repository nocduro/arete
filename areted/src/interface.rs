//! One view of each interface, merged from the link, ethtool link-mode
//! and bridge VLAN dumps by interface index.

use netlink_arena::error::Error;
use netlink_arena::ethtool::link_mode::{DumpLinkModes, EthtoolLinkModeDump, GetLinkModes};
use netlink_arena::rtnetlink::bridge_vlan::{BridgeVlanDump, DumpBridgeVlans};
use netlink_arena::rtnetlink::link::{DumpLinks, GetLink, IFF_UP, LinkDump};
use netlink_arena::types::{
    AddrGenMode, BridgeVlanEntry, Duplex, LinkData, Mac, OperState, Target,
};
use netlink_arena::{BVec, Bump, Netlink};

/// One interface: its link, ethtool link modes and bridge VLANs.
#[derive(Debug)]
pub struct FullInterface<'a> {
    // From rtnetlink
    pub name: &'a str,
    pub index: u32,
    pub flags: u32,
    pub mtu: u32,
    /// Hardware address. `None` for interfaces without one (e.g. WireGuard, tun).
    pub mac: Option<Mac>,
    pub addr_gen_mode: Option<AddrGenMode>,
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
    /// `advertise` list for `LinkModesConfig::Auto`.
    pub supported_speed_bits: &'a [u32],

    // From bridge VLAN dump
    pub vlans: &'a [BridgeVlanEntry],
}

impl<'a> FullInterface<'a> {
    pub fn is_admin_up(&self) -> bool {
        self.flags & IFF_UP != 0
    }
}

/// Merge the three dumps into one entry per link. Lookups are binary
/// searches by interface index.
fn merge<'a>(
    arena: &'a Bump,
    links: &LinkDump<'a>,
    ethtool: &EthtoolLinkModeDump<'a>,
    bridge_vlans: &BridgeVlanDump<'a>,
) -> &'a [FullInterface<'a>] {
    let mut result = BVec::with_capacity_in(links.len(), arena);

    for link in links.iter() {
        let eth = ethtool.by_index(link.index);

        let vlans = bridge_vlans
            .by_index(link.index)
            .map_or(&[][..], |entry| entry.vlans);

        let master = links.master_of(link);
        let master_kind = master.and_then(|m| m.link_kind);
        let master_name = master.map(|m| m.name);

        result.push(FullInterface {
            name: link.name,
            index: link.index,
            flags: link.flags,
            mtu: link.mtu,
            mac: link.mac,
            addr_gen_mode: link.addr_gen_mode,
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
            supported_speeds: eth.map_or(&[][..], |e| e.supported_speeds),
            advertised_speeds: eth.map_or(&[][..], |e| e.advertised_speeds),
            supported_speed_bits: eth.map_or(&[][..], |e| e.supported_speed_bits),
            vlans,
        });
    }

    result.into_bump_slice()
}

/// Full interface dump: rtnetlink + ethtool + bridge VLANs merged.
pub fn dump_interfaces<'a>(
    netlink: &mut Netlink,
    arena: &'a Bump,
) -> Result<&'a [FullInterface<'a>], Error> {
    let links = netlink.get(arena, &DumpLinks)?;
    let ethtool = netlink.get(arena, &DumpLinkModes)?;
    let bridge_vlans = netlink.get(arena, &DumpBridgeVlans)?;
    Ok(merge(arena, &links, &ethtool, &bridge_vlans))
}

/// Get a single FullInterface by name.
pub fn get_full_interface_by_name<'a>(
    netlink: &mut Netlink,
    arena: &'a Bump,
    name: &str,
) -> Result<Option<FullInterface<'a>>, Error> {
    let link = match netlink.get(arena, &GetLink::by_name(name))? {
        Some(l) => l,
        None => return Ok(None),
    };
    let eth = netlink.get(
        arena,
        &GetLinkModes {
            target: Target::Name(name),
        },
    )?;

    let master = match link.master_index {
        Some(master_idx) => netlink.get(arena, &GetLink::by_index(master_idx))?,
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
        let dump = netlink.get(arena, &DumpBridgeVlans)?;
        dump.by_index(link.index)
            .map_or(&[][..], |entry| entry.vlans)
    } else {
        &[]
    };

    Ok(Some(FullInterface {
        name: link.name,
        index: link.index,
        flags: link.flags,
        mtu: link.mtu,
        mac: link.mac,
        addr_gen_mode: link.addr_gen_mode,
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
        supported_speeds: eth.as_ref().map_or(&[][..], |e| e.supported_speeds),
        advertised_speeds: eth.as_ref().map_or(&[][..], |e| e.advertised_speeds),
        supported_speed_bits: eth.as_ref().map_or(&[][..], |e| e.supported_speed_bits),
        vlans,
    }))
}
