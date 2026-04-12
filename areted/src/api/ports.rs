//! Netlink interface using our custom netlink crate.
//!
//! Replaces rtnetlink + ethtool crates with arena-allocated, zero-copy parsing.
//! The `SwitchManager` holds persistent sockets and reuses buffers across calls.

use std::io;

use netlink::types::BridgeVlanEntry;
use netlink::{Bump, SwitchManager};

use crate::config::dataplane::{ControllerId, KernelPortState, PortMode, PortSpeed};

/// Read all kernel port state using our netlink crate.
///
/// One arena allocation per call. All parsed data (strings, vecs, lookup tables)
/// lives in the arena and is freed in one shot when this function returns.
pub fn read_kernel(manager: &mut SwitchManager) -> io::Result<Vec<KernelPortState>> {
    let arena = Bump::new();

    let interfaces = manager.dump_interfaces(&arena).unwrap();

    let results: Vec<KernelPortState> = interfaces
        .iter()
        .filter_map(|iface| {
            let admin_up = iface.is_admin_up();
            let speed = match iface.autoneg {
                Some(true) => Some(PortSpeed::Auto),
                _ => iface.speed.and_then(PortSpeed::from_kernel),
            };

            let controller = match iface.link_kind {
                Some("bridge") => iface.master_index.map(|i| ControllerId::Bridge(i)),
                Some("bond") => iface.master_index.map(|i| ControllerId::Bond(i)),
                _ => None,
            };

            let mode = build_port_mode(iface.vlans);

            Some(KernelPortState {
                name: iface.name.to_string(),
                admin_up,
                mtu: iface.mtu,
                speed,
                fec: None, // TODO: add ethtool FEC parsing to netlink crate
                mode,
                controller,
                breakout: None, // TODO: implement breakout later
            })
        })
        .collect();

    Ok(results)
}

/// Derive PortMode from bridge VLAN entries for an interface.
fn build_port_mode(vlans: &[BridgeVlanEntry]) -> Option<PortMode> {
    if vlans.is_empty() {
        return None;
    }

    let pvid = vlans.iter().find(|v| v.is_pvid()).map(|v| v.vid);

    let tagged: Vec<u16> = vlans
        .iter()
        .filter(|v| !v.is_untagged())
        .map(|v| v.vid)
        .collect();

    if tagged.is_empty() {
        Some(PortMode::Access { vlan: pvid? })
    } else {
        Some(PortMode::Trunk {
            allowed_vlans: tagged,
            native_vlan: pvid,
        })
    }
}
