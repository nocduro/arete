//! The kernel bridge: one per box, named [`BRIDGE_NAME`].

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

    #[snafu(display("Interface `{name}` not found"))]
    InterfaceNotFound { name: String },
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
            delete(netlink, &bridge.name)?;
            continue;
        }
        // Kernel link names are unique: at most one match.
        found = true;
        if bridge.vlan_filtering != desired.vlan_filtering {
            set_vlan_filtering(netlink, BRIDGE_NAME, desired.vlan_filtering)?;
        }
        if let Some(mac) = desired.mac
            && bridge.mac != Some(mac)
        {
            set_mac(netlink, BRIDGE_NAME, mac)?;
        }
        // Creation already ups it; this is for a bridge somebody
        // downed by hand.
        if !bridge.admin_up {
            set_up(netlink, BRIDGE_NAME)?;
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
        .apply(&link.bridge().vlan_filtering(desired.vlan_filtering).up())
        .context(CreateSnafu { name: BRIDGE_NAME })
}

fn set_mac(netlink: &mut Netlink, name: &str, mac: Mac) -> Result<(), BridgeError> {
    info!("Setting MAC {mac} on bridge {name}");
    let arena = Bump::new();
    let bridge = netlink
        .get(&arena, &GetLink::by_name(name))
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    netlink
        .apply(&SetLink::new(bridge.index).mac(mac))
        .context(ModifySnafu {
            name: name.to_string(),
        })
}

fn set_up(netlink: &mut Netlink, name: &str) -> Result<(), BridgeError> {
    info!("Bringing bridge {name} up");
    let arena = Bump::new();
    let bridge = netlink
        .get(&arena, &GetLink::by_name(name))
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    netlink
        .apply(&SetLink::new(bridge.index).up())
        .context(ModifySnafu {
            name: name.to_string(),
        })
}

fn set_vlan_filtering(netlink: &mut Netlink, name: &str, enabled: bool) -> Result<(), BridgeError> {
    info!("Setting vlan_filtering={enabled} on bridge {name}");
    let arena = Bump::new();
    let bridge = netlink
        .get(&arena, &GetLink::by_name(name))
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    netlink
        .apply(&SetBridge::new(bridge.index).vlan_filtering(enabled))
        .context(ModifySnafu {
            name: name.to_string(),
        })
}

fn delete(netlink: &mut Netlink, name: &str) -> Result<(), BridgeError> {
    info!("Deleting bridge {}", name);
    let arena = Bump::new();
    let bridge = netlink
        .get(&arena, &GetLink::by_name(name))
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    netlink
        .apply(&DeleteLink {
            index: bridge.index,
        })
        .context(DeleteSnafu {
            name: name.to_string(),
        })
}
