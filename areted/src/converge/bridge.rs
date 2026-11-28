use crate::config::BRIDGE_NAME;
use crate::config::dataplane::BridgeConfig;
use netlink_arena::{
    Bump, Netlink,
    error::Error as NetlinkError,
    protocol::rtnetlink::link::{
        DeleteLink, DumpLinks, GetLink, IFF_UP, LinkInfo, NewLink, SetBridge, SetLink,
    },
    types::LinkData,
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
}

pub fn read_kernel(manager: &mut Netlink) -> Result<Vec<KernelBridge>, BridgeError> {
    let arena = Bump::new();
    let interfaces = manager.get(&arena, &DumpLinks).context(ReadSnafu)?;
    Ok(interfaces
        .interfaces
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
    manager: &mut Netlink,
    desired: &BridgeConfig,
    actual: &[KernelBridge],
) -> Result<(), BridgeError> {
    let mut found = false;
    for bridge in actual {
        if bridge.name != BRIDGE_NAME {
            delete(manager, &bridge.name)?;
            continue;
        }
        // Kernel link names are unique: at most one match.
        found = true;
        if bridge.vlan_filtering != desired.vlan_filtering {
            set_vlan_filtering(manager, BRIDGE_NAME, desired.vlan_filtering)?;
        }
        // Creation already ups it; this is for a bridge somebody
        // downed by hand.
        if !bridge.admin_up {
            set_up(manager, BRIDGE_NAME)?;
        }
    }
    if !found {
        create(manager, desired)?;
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
                admin_up: li.flags & IFF_UP != 0,
            }),
            _ => Err(()),
        }
    }
}

fn create(manager: &mut Netlink, config: &BridgeConfig) -> Result<(), BridgeError> {
    info!("Creating bridge {BRIDGE_NAME}");
    manager
        .apply(
            &NewLink::new(BRIDGE_NAME)
                .bridge()
                .vlan_filtering(config.vlan_filtering)
                .up(),
        )
        .context(CreateSnafu { name: BRIDGE_NAME })
}

fn set_up(manager: &mut Netlink, name: &str) -> Result<(), BridgeError> {
    info!("Bringing bridge {name} up");
    let arena = Bump::new();
    let bridge = manager
        .get(&arena, &GetLink::by_name(name))
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    manager
        .apply(&SetLink::new(bridge.index).up())
        .context(ModifySnafu {
            name: name.to_string(),
        })
}

fn set_vlan_filtering(manager: &mut Netlink, name: &str, enabled: bool) -> Result<(), BridgeError> {
    info!("Setting vlan_filtering={enabled} on bridge {name}");
    let arena = Bump::new();
    let bridge = manager
        .get(&arena, &GetLink::by_name(name))
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    manager
        .apply(&SetBridge::new(bridge.index).vlan_filtering(enabled))
        .context(ModifySnafu {
            name: name.to_string(),
        })
}

fn delete(manager: &mut Netlink, name: &str) -> Result<(), BridgeError> {
    info!("Deleting bridge {}", name);
    let arena = Bump::new();
    let bridge = manager
        .get(&arena, &GetLink::by_name(name))
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    manager
        .apply(&DeleteLink {
            index: bridge.index,
        })
        .context(DeleteSnafu {
            name: name.to_string(),
        })
}
