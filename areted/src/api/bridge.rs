use crate::config::dataplane::BridgeConfig;
use itertools::Itertools;
use netlink_arena::{
    Bump, SwitchManager,
    error::TransportError,
    protocol::rtnetlink::link::{LinkInfo, SetBridge, SetLink},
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

    #[snafu(display("Failed to modify bridge `{name}`"))]
    Modify {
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

/// A single change to the kernel's bridge devices. Each variant is one
/// netlink call.
#[derive(Debug, Clone, PartialEq)]
pub enum BridgeOp {
    /// Delete a bridge whose name doesn't match the configured one.
    Delete { name: String },
    /// Update vlan_filtering on the configured bridge in place, keeping
    /// member ports, MAC, and addresses intact.
    SetVlanFiltering { name: String, enabled: bool },
    /// Create the configured bridge (it doesn't exist yet).
    Create { config: BridgeConfig },
}

impl std::fmt::Display for BridgeOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeOp::Delete { name } => write!(f, "delete={name}"),
            BridgeOp::SetVlanFiltering { enabled, .. } => write!(f, "vlan_filtering={enabled}"),
            BridgeOp::Create { config } => write!(f, "create={}", config.name),
        }
    }
}

/// Diff desired vs actual bridges into the minimal set of operations.
/// The configured bridge is never deleted — attribute drift is fixed in
/// place so a config apply doesn't flap the dataplane.
pub fn plan(desired: &BridgeConfig, actual: &[BridgeConfig]) -> Vec<BridgeOp> {
    let mut ops = Vec::new();
    let mut found = false;
    for bridge in actual {
        if bridge.name == desired.name {
            // bridges in the kernel have unique names, only one
            // bridge should match
            found = true;
            if bridge.vlan_filtering != desired.vlan_filtering {
                ops.push(BridgeOp::SetVlanFiltering {
                    name: desired.name.clone(),
                    enabled: desired.vlan_filtering,
                });
            }
        } else {
            ops.push(BridgeOp::Delete {
                name: bridge.name.clone(),
            });
        }
    }
    if !found {
        ops.push(BridgeOp::Create {
            config: desired.clone(),
        });
    }
    ops
}

fn execute_op(manager: &mut SwitchManager, op: &BridgeOp) -> Result<(), BridgeError> {
    match op {
        BridgeOp::Delete { name } => delete(manager, name),
        BridgeOp::SetVlanFiltering { name, enabled } => set_vlan_filtering(manager, name, *enabled),
        BridgeOp::Create { config } => create(manager, config),
    }
}

pub fn reconcile(
    manager: &mut SwitchManager,
    desired: &BridgeConfig,
    actual: &[BridgeConfig],
) -> Result<(), BridgeError> {
    let ops = plan(desired, actual);
    if ops.is_empty() {
        return Ok(());
    }
    tracing::info!(
        "bridge: {}",
        ops.iter().map(ToString::to_string).join(" → ")
    );
    for op in &ops {
        execute_op(manager, op)?;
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

fn set_vlan_filtering(
    manager: &mut SwitchManager,
    name: &str,
    enabled: bool,
) -> Result<(), BridgeError> {
    info!("Setting vlan_filtering={enabled} on bridge {name}");
    let arena = Bump::new();
    let bridge = manager
        .get_link_by_name(&arena, name)
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    manager
        .set_bridge(SetBridge::new(bridge.index).vlan_filtering(enabled))
        .context(ModifySnafu {
            name: name.to_string(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn bridge(name: &str, vlan_filtering: bool) -> BridgeConfig {
        BridgeConfig {
            name: name.to_string(),
            vlan_filtering,
        }
    }

    #[test]
    fn noop_when_bridge_matches() {
        let desired = bridge("bridge", true);
        let ops = plan(&desired, &[bridge("bridge", true)]);
        assert!(ops.is_empty());
    }

    #[test]
    fn create_when_no_bridges() {
        let desired = bridge("bridge", true);
        let ops = plan(&desired, &[]);
        assert_eq!(
            ops,
            vec![BridgeOp::Create {
                config: desired.clone(),
            }]
        );
    }

    #[test]
    fn vlan_filtering_drift_is_fixed_in_place() {
        let desired = bridge("bridge", true);
        let ops = plan(&desired, &[bridge("bridge", false)]);
        assert_eq!(
            ops,
            vec![BridgeOp::SetVlanFiltering {
                name: "bridge".to_string(),
                enabled: true,
            }]
        );
    }

    #[test]
    fn stray_bridge_is_deleted_matching_kept() {
        let desired = bridge("bridge", true);
        let ops = plan(&desired, &[bridge("br-old", true), bridge("bridge", true)]);
        assert_eq!(
            ops,
            vec![BridgeOp::Delete {
                name: "br-old".to_string(),
            }]
        );
    }

    #[test]
    fn rename_deletes_stray_and_creates() {
        let desired = bridge("bridge", true);
        let ops = plan(&desired, &[bridge("br-old", true)]);
        assert_eq!(
            ops,
            vec![
                BridgeOp::Delete {
                    name: "br-old".to_string(),
                },
                BridgeOp::Create {
                    config: desired.clone(),
                },
            ]
        );
    }
}
