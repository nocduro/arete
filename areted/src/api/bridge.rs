use crate::config::BRIDGE_NAME;
use crate::config::dataplane::BridgeConfig;
use itertools::Itertools;
use netlink_arena::{
    Bump, SwitchManager,
    error::TransportError,
    protocol::rtnetlink::link::{IFF_UP, LinkInfo, SetBridge, SetLink},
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

pub fn read_kernel(manager: &mut SwitchManager) -> Result<Vec<KernelBridge>, BridgeError> {
    let arena = Bump::new();
    let interfaces = manager.dump_links(&arena).context(ReadSnafu)?;
    Ok(interfaces
        .interfaces
        .iter()
        .filter_map(|i| KernelBridge::try_from(i).ok())
        .collect())
}

/// A single change to the kernel's bridge devices. Each variant is one
/// netlink call.
#[derive(Debug, Clone, PartialEq)]
pub enum BridgeOp {
    /// Delete a bridge that isn't [`BRIDGE_NAME`].
    Delete { name: String },
    /// Update vlan_filtering on the bridge in place, keeping member
    /// ports, MAC, and addresses intact.
    SetVlanFiltering { enabled: bool },
    /// Bring an admin-down bridge back up. Creation already ups it;
    /// this is for a bridge somebody downed by hand.
    SetUp,
    /// Create the bridge (it doesn't exist yet); it comes up with the
    /// create.
    Create { config: BridgeConfig },
}

impl std::fmt::Display for BridgeOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeOp::Delete { name } => write!(f, "delete={name}"),
            BridgeOp::SetVlanFiltering { enabled } => write!(f, "vlan_filtering={enabled}"),
            BridgeOp::SetUp => write!(f, "up={BRIDGE_NAME}"),
            BridgeOp::Create { .. } => write!(f, "create={BRIDGE_NAME}"),
        }
    }
}

/// Diff desired vs actual bridges into the minimal set of operations.
/// [`BRIDGE_NAME`] is never deleted — attribute drift is fixed in place
/// so a config apply doesn't flap the dataplane.
///
/// Every other bridge is deleted, unconditionally. This box is a
/// switch: it runs exactly one bridge, areted owns bridge lifecycle,
/// and a leftover would silently keep forwarding. Dev machines are
/// protected by `manage_dataplane` defaulting off, not by this layer.
pub fn plan(desired: &BridgeConfig, actual: &[KernelBridge]) -> Vec<BridgeOp> {
    let mut ops = Vec::new();
    let mut found = false;
    for bridge in actual {
        if bridge.name == BRIDGE_NAME {
            // bridges in the kernel have unique names, only one
            // bridge should match
            found = true;
            if bridge.vlan_filtering != desired.vlan_filtering {
                ops.push(BridgeOp::SetVlanFiltering {
                    enabled: desired.vlan_filtering,
                });
            }
            if !bridge.admin_up {
                ops.push(BridgeOp::SetUp);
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
        BridgeOp::SetVlanFiltering { enabled } => {
            set_vlan_filtering(manager, BRIDGE_NAME, *enabled)
        }
        BridgeOp::SetUp => set_up(manager, BRIDGE_NAME),
        BridgeOp::Create { config } => create(manager, config),
    }
}

pub fn reconcile(
    manager: &mut SwitchManager,
    desired: &BridgeConfig,
    actual: &[KernelBridge],
) -> Result<(), BridgeError> {
    let ops = plan(desired, actual);
    if ops.is_empty() {
        return Ok(());
    }
    tracing::info!("bridge: {}", ops.iter().join(" → "));
    for op in &ops {
        execute_op(manager, op)?;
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

pub fn create(manager: &mut SwitchManager, config: &BridgeConfig) -> Result<(), BridgeError> {
    info!("Creating bridge {BRIDGE_NAME}");
    manager
        .create_bridge(BRIDGE_NAME, config.vlan_filtering)
        .context(CreateSnafu { name: BRIDGE_NAME })
}

fn set_up(manager: &mut SwitchManager, name: &str) -> Result<(), BridgeError> {
    info!("Bringing bridge {name} up");
    let arena = Bump::new();
    let bridge = manager
        .get_link_by_name(&arena, name)
        .context(ReadSnafu)?
        .ok_or_else(|| BridgeError::InterfaceNotFound {
            name: name.to_string(),
        })?;

    manager
        .set_link(SetLink::new(bridge.index).up())
        .context(ModifySnafu {
            name: name.to_string(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn observed(name: &str, vlan_filtering: bool) -> KernelBridge {
        KernelBridge {
            name: name.to_string(),
            vlan_filtering,
            admin_up: true,
        }
    }

    fn desired() -> BridgeConfig {
        BridgeConfig {
            vlan_filtering: true,
        }
    }

    #[test]
    fn noop_when_bridge_matches() {
        let ops = plan(&desired(), &[observed("bridge", true)]);
        assert!(ops.is_empty());
    }

    #[test]
    fn create_when_no_bridges() {
        let ops = plan(&desired(), &[]);
        assert_eq!(ops, vec![BridgeOp::Create { config: desired() }]);
    }

    #[test]
    fn vlan_filtering_drift_is_fixed_in_place() {
        let ops = plan(&desired(), &[observed("bridge", false)]);
        assert_eq!(ops, vec![BridgeOp::SetVlanFiltering { enabled: true }]);
    }

    /// A hand-downed bridge is drift: everything hanging off it (port
    /// forwarding, the in-band vlan links) is dead until it comes back
    /// up, so the reconcile ups it rather than reading it as converged.
    #[test]
    fn admin_down_bridge_is_brought_up() {
        let mut down = observed("bridge", true);
        down.admin_up = false;
        let ops = plan(&desired(), &[down]);
        assert_eq!(ops, vec![BridgeOp::SetUp]);
    }

    #[test]
    fn stray_bridge_is_deleted_matching_kept() {
        let ops = plan(
            &desired(),
            &[observed("br-old", true), observed("bridge", true)],
        );
        assert_eq!(
            ops,
            vec![BridgeOp::Delete {
                name: "br-old".to_string(),
            }]
        );
    }

    #[test]
    fn stray_deleted_and_bridge_created() {
        let ops = plan(&desired(), &[observed("br-old", true)]);
        assert_eq!(
            ops,
            vec![
                BridgeOp::Delete {
                    name: "br-old".to_string(),
                },
                BridgeOp::Create { config: desired() },
            ]
        );
    }
}
