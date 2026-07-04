use crate::config::dataplane::BridgeConfig;
use netlink_arena::{
    Bump, SwitchManager,
    error::TransportError,
    protocol::rtnetlink::link::{LinkInfo, SetLink},
    types::LinkData,
};
use snafu::prelude::*;
use tracing::info;

#[derive(Debug, Snafu)]
pub enum BridgeError {
    #[snafu(display("Failed to read bridges from kernel"))]
    Read { source: TransportError },

    #[snafu(display("Failed to create bridge `{name}`"))]
    Create {
        source: TransportError,
        name: String,
    },

    #[snafu(display("Failed to delete bridge `{name}`"))]
    Delete {
        source: TransportError,
        name: String,
    },

    #[snafu(display("Failed to add port {port} to bridge {bridge}"))]
    AddPort {
        source: TransportError,
        port: String,
        bridge: String,
    },

    #[snafu(display("Interface `{name}` not found"))]
    InterfaceNotFound { name: String },
}

pub fn read_kernel(manager: &mut SwitchManager) -> Result<Vec<BridgeConfig>, BridgeError> {
    let arena = Bump::new();
    let interfaces = manager.dump_links(&arena).context(ReadSnafu)?;
    Ok(interfaces
        .interfaces
        .iter()
        .filter_map(|i| BridgeConfig::try_from(i).ok())
        .collect())
}

pub fn reconcile(
    manager: &mut SwitchManager,
    desired: &BridgeConfig,
    actual: &[BridgeConfig],
) -> Result<(), BridgeError> {
    let mut found = false;
    for bridge in actual {
        if bridge == desired {
            // bridges in the kernel have unique names, only one
            // bridge should match
            found = true;
        } else {
            delete(manager, &bridge.name)?;
        }
    }
    if !found {
        create(manager, desired)?;
    }

    Ok(())
}

impl<'a> TryFrom<&'a LinkInfo<'a>> for BridgeConfig {
    type Error = ();

    fn try_from(li: &LinkInfo<'a>) -> Result<Self, Self::Error> {
        match li.link_data {
            Some(LinkData::Bridge(br)) => Ok(BridgeConfig {
                name: li.name.to_string(),
                vlan_filtering: br.vlan_filtering,
            }),
            _ => Err(()),
        }
    }
}

pub fn create(manager: &mut SwitchManager, config: &BridgeConfig) -> Result<(), BridgeError> {
    info!("Creating bridge {}", config.name);
    manager
        .create_bridge(&config.name, config.vlan_filtering)
        .context(CreateSnafu {
            name: config.name.clone(),
        })
}

pub fn delete(manager: &mut SwitchManager, name: &str) -> Result<(), BridgeError> {
    info!("Deleting bridge {}", name);
    let arena = Bump::new();
    let bridge = manager
        .get_link_by_name(&arena, name)
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    manager.delete_link(bridge.index).context(DeleteSnafu {
        name: name.to_string(),
    })
}

/// Add a port to a bridge based on their names
pub fn add_port_name(
    manager: &mut SwitchManager,
    bridge_name: &str,
    port_name: &str,
) -> Result<(), BridgeError> {
    info!("Adding {port_name} to {bridge_name}");

    let arena = Bump::new();
    let bridge = manager
        .get_link_by_name(&arena, bridge_name)
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: bridge_name.to_string(),
        })?;
    let port = manager
        .get_link_by_name(&arena, port_name)
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: port_name.to_string(),
        })?;

    add_port_idx(manager, bridge.index, port.index).context(AddPortSnafu {
        bridge: bridge_name.to_string(),
        port: port_name.to_string(),
    })
}

/// Add a port to a bridge based on their indexes
fn add_port_idx(manager: &mut SwitchManager, bridge: u32, port: u32) -> Result<(), TransportError> {
    manager.set_link(SetLink::new(port).controller(bridge))
}
