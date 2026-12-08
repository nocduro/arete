//! The kernel bridge: one per box, named [`BRIDGE_NAME`].
//! The bridge carries the base MAC from [`Facts`] so it doesn't
//! change when ports are added or removed, such as ports splitting.

use super::ipv6::{self, Ipv6Error};
use crate::config::BRIDGE_NAME;
use crate::config::dataplane::BridgeConfig;
use crate::facts::Facts;
use netlink_arena::{
    Bump, Netlink,
    error::Error as NetlinkError,
    rtnetlink::link::{DeleteLink, DumpLinks, GetLink, LinkInfo, NewLink, SetBridge, SetLink},
    types::{LinkData, Mac},
};
use snafu::prelude::*;
use tracing::info;

#[derive(Debug, Snafu)]
pub enum BridgeError {
    #[snafu(display("Failed to read bridges from kernel"))]
    Read { source: NetlinkError },

    #[snafu(display("Failed to create bridge `{name}`"))]
    Create { source: NetlinkError, name: String },

    #[snafu(display("Failed to delete bridge `{name}`"))]
    Delete { source: NetlinkError, name: String },

    #[snafu(display("Failed to modify bridge `{name}`"))]
    Modify { source: NetlinkError, name: String },

    #[snafu(display("Failed to set IPv6 on bridge `{name}`"))]
    Ipv6 { source: Ipv6Error, name: String },
}

/// The bridge areted wants: its config section plus the facts it needs.
#[derive(Debug, Clone, PartialEq)]
pub struct DesiredBridge {
    pub vlan_filtering: bool,
    /// None lets the kernel pick.
    pub mac: Option<Mac>,
}

impl DesiredBridge {
    /// The bridge for `config` on the box described by `facts`.
    pub fn new(config: &BridgeConfig, facts: &Facts) -> Self {
        Self {
            vlan_filtering: config.vlan_filtering,
            mac: facts.base_mac,
        }
    }
}

/// A bridge as observed in the kernel: its name (only [`BRIDGE_NAME`]
/// is ever ours) plus the attributes the reconcile manages.
#[derive(Debug, Clone, PartialEq)]
pub struct KernelBridge {
    pub index: u32,
    pub name: String,
    pub vlan_filtering: bool,
    /// Administrative state. A down bridge forwards nothing between its
    /// ports and delivers nothing to the vlan links on top of it, so
    /// the reconcile treats down as drift, not as an attribute.
    pub admin_up: bool,
    pub mac: Option<Mac>,
}

pub fn read_kernel(netlink: &mut Netlink) -> Result<Vec<KernelBridge>, BridgeError> {
    let arena = Bump::new();
    let interfaces = netlink.get(&arena, &DumpLinks).context(ReadSnafu)?;
    Ok(interfaces
        .iter()
        .filter_map(|i| KernelBridge::try_from(i).ok())
        .collect())
}

/// Drive the kernel's bridge devices to `desired`; each helper logs
/// what it does. [`BRIDGE_NAME`] is never deleted: attribute drift is
/// fixed in place so a config apply doesn't flap the dataplane.
///
/// Every other bridge is deleted, unconditionally. This box is a
/// switch: it runs exactly one bridge, areted owns bridge lifecycle,
/// and a leftover would silently keep forwarding. Dev machines are
/// protected by `manage_dataplane` defaulting off, not by this layer.
pub fn reconcile(
    netlink: &mut Netlink,
    desired: &DesiredBridge,
    actual: &[KernelBridge],
) -> Result<(), BridgeError> {
    let mut found = false;
    for bridge in actual {
        if bridge.name != BRIDGE_NAME {
            delete(netlink, bridge)?;
            continue;
        }
        // Kernel link names are unique: at most one match.
        found = true;
        if bridge.vlan_filtering != desired.vlan_filtering {
            set_vlan_filtering(netlink, bridge, desired.vlan_filtering)?;
        }
        if let Some(mac) = desired.mac
            && bridge.mac != Some(mac)
        {
            set_mac(netlink, bridge, mac)?;
        }
        if !bridge.admin_up {
            set_up(netlink, bridge.index)?;
        }
    }
    if !found {
        create(netlink, desired)?;
    }
    Ok(())
}

impl<'a> TryFrom<&'a LinkInfo<'a>> for KernelBridge {
    type Error = ();

    fn try_from(li: &LinkInfo<'a>) -> Result<Self, Self::Error> {
        match li.link_data {
            Some(LinkData::Bridge(br)) => Ok(KernelBridge {
                index: li.index,
                name: li.name.to_string(),
                vlan_filtering: br.vlan_filtering,
                admin_up: li.is_admin_up(),
                mac: li.mac,
            }),
            _ => Err(()),
        }
    }
}

fn create(netlink: &mut Netlink, desired: &DesiredBridge) -> Result<(), BridgeError> {
    info!("Creating bridge {BRIDGE_NAME}");
    let mut link = NewLink::new(BRIDGE_NAME);
    if let Some(mac) = desired.mac {
        link = link.mac(mac);
    }
    netlink
        .apply(&link.bridge().vlan_filtering(desired.vlan_filtering))
        .context(CreateSnafu { name: BRIDGE_NAME })?;
    // Fail closed before bringing it up: a fresh bridge starts IPv6-off;
    // the system pass enables IPv6 only if management runs natively on it.
    ipv6::disable(BRIDGE_NAME).context(Ipv6Snafu { name: BRIDGE_NAME })?;
    let arena = Bump::new();
    if let Some(created) = netlink
        .get(&arena, &GetLink::by_name(BRIDGE_NAME))
        .context(ReadSnafu)?
    {
        set_up(netlink, created.index)?;
    }
    Ok(())
}

fn set_mac(netlink: &mut Netlink, bridge: &KernelBridge, mac: Mac) -> Result<(), BridgeError> {
    info!("Setting MAC {mac} on bridge {}", bridge.name);

    netlink
        .apply(&SetLink::new(bridge.index).mac(mac))
        .context(ModifySnafu { name: &bridge.name })
}

fn set_up(netlink: &mut Netlink, index: u32) -> Result<(), BridgeError> {
    info!("Bringing bridge {BRIDGE_NAME} up");

    netlink
        .apply(&SetLink::new(index).up())
        .context(ModifySnafu { name: BRIDGE_NAME })
}

fn set_vlan_filtering(
    netlink: &mut Netlink,
    bridge: &KernelBridge,
    enabled: bool,
) -> Result<(), BridgeError> {
    info!("Setting vlan_filtering={enabled} on bridge {}", bridge.name);

    netlink
        .apply(&SetBridge::new(bridge.index).vlan_filtering(enabled))
        .context(ModifySnafu { name: &bridge.name })
}

fn delete(netlink: &mut Netlink, bridge: &KernelBridge) -> Result<(), BridgeError> {
    info!("Deleting bridge {}", bridge.name);

    netlink
        .apply(&DeleteLink {
            index: bridge.index,
        })
        .context(DeleteSnafu { name: &bridge.name })
}
