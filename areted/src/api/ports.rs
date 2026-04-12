//! Netlink interface using our custom netlink crate.
//!
//! Replaces rtnetlink + ethtool crates with arena-allocated, zero-copy parsing.
//! The `SwitchManager` holds persistent sockets and reuses buffers across calls.

use itertools::{EitherOrBoth, Itertools};
use netlink::error::TransportError;
use netlink::protocol::rtnetlink::link::SetLink;
use netlink::types::BridgeVlanEntry;
use netlink::{Bump, SwitchManager};
use snafu::prelude::*;

use crate::config::dataplane::{ControllerId, KernelPortState, PortConfig, PortSpeed};

#[derive(Debug, Snafu)]
pub enum PortsError {
    #[snafu(display("Failed to read ports from kernel"))]
    Read { source: TransportError },

    #[snafu(display("Interface `{name}` not found"))]
    InterfaceNotFound { name: String },

    #[snafu(display("Failed to update port `{name}`"))]
    SetLink {
        name: String,
        source: TransportError,
    },

    #[snafu(display("Failed to delete vlans for port `{name}`"))]
    DeleteVlans {
        name: String,
        vlans: Vec<u16>,
        source: TransportError,
    },

    #[snafu(display("Failed to upsert vlans for port `{name}`"))]
    AddVlans {
        name: String,
        vlans: Vec<BridgeVlanEntry>,
        source: TransportError,
    },
}

/// Read all kernel port state using our netlink crate.
pub fn read_kernel(manager: &mut SwitchManager) -> Result<Vec<KernelPortState>, PortsError> {
    let arena = Bump::new();

    let interfaces = manager.dump_interfaces(&arena).context(ReadSnafu)?;

    let results: Vec<KernelPortState> = interfaces
        .iter()
        .filter_map(|iface| {
            let admin_up = iface.is_admin_up();
            let speed = match iface.autoneg {
                Some(true) => Some(PortSpeed::Auto),
                _ => iface.speed.and_then(PortSpeed::from_kernel),
            };

            let controller = match (iface.master_kind, iface.master_index) {
                (Some("bridge"), Some(i)) => Some(ControllerId::Bridge(i)),
                (Some("bond"), Some(i)) => Some(ControllerId::Bond(i)),
                _ => None,
            };

            let (allowed_vlans, native_vlan) = build_vlans(iface.vlans);

            Some(KernelPortState {
                index: iface.index,
                name: iface.name.to_string(),
                admin_up,
                mtu: iface.mtu,
                speed,
                fec: None, // TODO: add ethtool FEC parsing to netlink crate
                allowed_vlans,
                native_vlan,
                controller,
                breakout: None, // TODO: implement breakout later
            })
        })
        .collect();

    Ok(results)
}

pub fn reconcile(
    manager: &mut SwitchManager,
    bridge_id: u32,
    desired_ports: &mut [PortConfig],
    actual_ports: &mut [KernelPortState],
) -> Result<(), Vec<PortsError>> {
    let mut errors = Vec::new();

    // Sort both sides by name so we can walk them together.
    desired_ports.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    actual_ports.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    let walk = desired_ports
        .into_iter()
        .merge_join_by(actual_ports, |d, a| d.name.cmp(&a.name));

    for item in walk {
        let (desired, actual): (PortConfig, &KernelPortState) = match item {
            EitherOrBoth::Both(desired, actual) => (desired.clone(), actual),
            EitherOrBoth::Right(actual) => {
                // In kernel but not in config. Only touch switch ports; leave
                // lo/eth0/bridge interfaces alone.
                if !actual.name.starts_with("swp") {
                    continue;
                }
                let desired = PortConfig {
                    name: actual.name.clone(),
                    controller: Some(ControllerId::Bridge(bridge_id)),
                    ..PortConfig::default()
                };
                (desired, actual)
            }
            EitherOrBoth::Left(desired) => {
                // In config but not in kernel — can't create it from here.
                errors.push(PortsError::InterfaceNotFound {
                    name: desired.name.clone(),
                });
                tracing::warn!(
                    "port `{}` from config not found in kernel, skipping",
                    desired.name
                );
                continue;
            }
        };

        let d = diff(&desired, actual);
        if d.is_noop() {
            continue;
        }
        if let Err(e) = reconcile_port(manager, &actual.name, d) {
            tracing::warn!("Failed to reconcile port `{}`: {e}", actual.name);
            errors.push(e);
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn reconcile_port(
    manager: &mut SwitchManager,
    name: &str,
    diff: PortDiff,
) -> Result<(), PortsError> {
    tracing::info!(?diff);
    let PortDiff {
        index,
        link,
        vlans_add,
        vlans_del,
    } = diff;

    if let Some(set_link) = link {
        manager.set_link(set_link).context(SetLinkSnafu {
            name: name.to_string(),
        })?
    }

    if !vlans_del.is_empty() {
        manager
            .del_bridge_vlans(index, &vlans_del)
            .context(DeleteVlansSnafu {
                name: name.to_string(),
                vlans: vlans_del.clone(),
            })?
    }

    if !vlans_add.is_empty() {
        manager
            .add_bridge_vlans(index, &vlans_add)
            .context(AddVlansSnafu {
                name: name.to_string(),
                vlans: vlans_add.clone(),
            })?
    }
    Ok(())
}

#[derive(Debug)]
struct PortDiff {
    index: u32,
    link: Option<SetLink>,
    vlans_add: Vec<BridgeVlanEntry>,
    vlans_del: Vec<u16>,
}

impl PortDiff {
    fn is_noop(&self) -> bool {
        let PortDiff {
            index: _,
            link,
            vlans_add,
            vlans_del,
        } = self;
        link.is_none() && vlans_add.is_empty() && vlans_del.is_empty()
    }
}

// TODO: diff ignored fields
fn diff(desired: &PortConfig, actual: &KernelPortState) -> PortDiff {
    let PortConfig {
        name: _,
        description: _,
        admin_up: d_up,
        mtu: d_mtu,
        speed: _d_speed,
        fec: _d_fec,
        allowed_vlans: d_allowed_vlans,
        native_vlan: d_native_vlan,
        controller: d_controller,
        breakout: _d_breakout,
    } = desired;

    let KernelPortState {
        index,
        name: _,
        admin_up: a_up,
        mtu: a_mtu,
        speed: _a_speed,
        fec: _a_fec,
        allowed_vlans: a_allowed_vlans,
        native_vlan: a_native_vlan,
        controller: a_controller,
        breakout: _a_breakout,
    } = actual;

    // If the controller changed, kernel wipes the port's VLAN entries on the move.
    // Treat actual VLAN state as empty so the diff re-adds everything to the new bridge.
    let controller_moved = d_controller != a_controller;
    let a_allowed_vlans: &[u16] = if controller_moved {
        &[]
    } else {
        a_allowed_vlans
    };
    let a_native_vlan: Option<u16> = if controller_moved {
        None
    } else {
        *a_native_vlan
    };

    // Link commands
    let mut link_dirty = false;
    let mut link = SetLink::new(*index);
    if d_up != a_up {
        link_dirty = true;
        link = if *d_up { link.up() } else { link.down() };
    }
    if d_mtu != a_mtu {
        link_dirty = true;
        link = link.mtu(*d_mtu);
    }
    if d_controller != a_controller {
        link_dirty = true;
        link = match d_controller.map(|i| i.id()) {
            Some(id) => link.controller(id),
            None => link.nomaster(),
        };
    }

    // Bridge commands — sorted merge-walk of desired vs actual VIDs.
    let mut vlans_add = Vec::new();
    let mut vlans_del = Vec::new();

    let flags_for = |vid: u16, native: Option<u16>| -> u16 {
        if Some(vid) == native {
            BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED
        } else {
            0
        }
    };

    let mut d_sorted: Vec<u16> = d_allowed_vlans.clone();
    d_sorted.sort_unstable();
    let mut a_sorted: Vec<u16> = a_allowed_vlans.to_vec();
    a_sorted.sort_unstable();

    for item in d_sorted
        .iter()
        .merge_join_by(a_sorted.iter(), |a, b| a.cmp(b))
    {
        match item {
            EitherOrBoth::Left(&vid) => vlans_add.push(BridgeVlanEntry {
                vid,
                flags: flags_for(vid, *d_native_vlan),
            }),
            EitherOrBoth::Right(&vid) => vlans_del.push(vid),
            EitherOrBoth::Both(&vid, _) => {
                let d_flags = flags_for(vid, *d_native_vlan);
                let a_flags = flags_for(vid, a_native_vlan);
                if d_flags != a_flags {
                    vlans_add.push(BridgeVlanEntry {
                        vid,
                        flags: d_flags,
                    });
                }
            }
        }
    }

    // Ethtool commands

    PortDiff {
        index: *index,
        link: if link_dirty { Some(link) } else { None },
        vlans_add,
        vlans_del,
    }
}

fn build_vlans(vlans: &[BridgeVlanEntry]) -> (Vec<u16>, Option<u16>) {
    let mut allowed_vlans = Vec::new();
    let mut native_vlan = None;

    for vlan in vlans.iter() {
        allowed_vlans.push(vlan.vid);
        if vlan.is_pvid() {
            native_vlan = Some(vlan.vid);
        }
    }

    (allowed_vlans, native_vlan)
}
