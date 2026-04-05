use crate::{
    api::{LinkMessageExt, interfaces},
    config::dataplane::BridgeConfig,
};
use futures_util::TryStreamExt;
use rtnetlink::{Handle, LinkBridge, LinkBridgePort, packet_route::link::LinkMessage};
use snafu::prelude::*;
use tracing::{info, warn};

#[derive(Debug, Snafu)]
pub enum BridgeError {
    #[snafu(display("Failed to read bridges from kernel"))]
    Read { source: rtnetlink::Error },

    #[snafu(display("Failed to create bridge `{name}`"))]
    Create {
        source: rtnetlink::Error,
        name: String,
    },

    #[snafu(display("Failed to delete bridge `{name}`"))]
    Delete {
        source: rtnetlink::Error,
        name: String,
    },

    #[snafu(display("Failed to add port {port} to bridge {bridge}"))]
    AddPort {
        source: rtnetlink::Error,
        port: String,
        bridge: String,
    },

    #[snafu(display("Interface `{name}` not found"))]
    InterfaceNotFound { name: String },
}

pub async fn read_kernel(handle: &Handle) -> Result<Vec<BridgeConfig>, BridgeError> {
    let interfaces: Vec<LinkMessage> = handle
        .link()
        .get()
        .execute()
        .try_collect()
        .await
        .context(ReadSnafu)?;

    Ok(interfaces
        .iter()
        .filter_map(|lm| BridgeConfig::try_from(lm).ok())
        .collect())
}

pub async fn reconcile(
    handle: &Handle,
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
            delete(handle, &bridge.name).await?;
        }
    }
    if !found {
        create(handle, desired).await?;
    }

    Ok(())
}

impl TryFrom<&LinkMessage> for BridgeConfig {
    type Error = (); // not a bridge, nothing to report

    fn try_from(lm: &LinkMessage) -> Result<BridgeConfig, ()> {
        if !lm.is_bridge() {
            return Err(());
        }
        let name = lm.if_name().ok_or(())?.to_string();
        let vlan_filtering = match lm.vlan_filtering() {
            Some(vf) => vf,
            None => {
                warn!(name, "bridge didn't have vlan filtering attribute");
                return Err(());
            }
        };

        Ok(BridgeConfig {
            name,
            vlan_filtering,
        })
    }
}

pub async fn create(handle: &Handle, config: &BridgeConfig) -> Result<(), BridgeError> {
    info!("Creating bridge {}", config.name);
    handle
        .link()
        .add(
            LinkBridge::new(&config.name)
                .vlan_filtering(config.vlan_filtering)
                .build(),
        )
        .execute()
        .await
        .context(CreateSnafu {
            name: config.name.clone(),
        })
}

pub async fn delete(handle: &Handle, name: &str) -> Result<(), BridgeError> {
    info!("Deleting bridge {}", name);
    let bridge = interfaces::interface_name(handle, name.to_string())
        .await
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    handle
        .link()
        .del(bridge.header.index)
        .execute()
        .await
        .context(DeleteSnafu {
            name: name.to_string(),
        })
}

/// Add a port to a bridge based on their names
pub async fn add_port_name(
    handle: &Handle,
    bridge_name: &str,
    port_name: &str,
) -> Result<(), BridgeError> {
    info!("Adding {port_name} to {bridge_name}");
    let bridge = interfaces::interface_name(handle, bridge_name.to_string())
        .await
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: bridge_name.to_string(),
        })?;

    let port = interfaces::interface_name(handle, port_name.to_string())
        .await
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: port_name.to_string(),
        })?;

    add_port_idx(handle, bridge.header.index, port.header.index)
        .await
        .context(AddPortSnafu {
            bridge: bridge_name.to_string(),
            port: port_name.to_string(),
        })
}

/// Add a port to a bridge based on their indexes
async fn add_port_idx(
    handle: &Handle,
    bridge_index: u32,
    port_index: u32,
) -> Result<(), rtnetlink::Error> {
    handle
        .link()
        .set_port(
            LinkBridgePort::new(port_index)
                .controller(bridge_index)
                .build(),
        )
        .execute()
        .await
}
