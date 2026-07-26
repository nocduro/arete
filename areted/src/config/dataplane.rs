//! Dataplane configuration: the switching hardware.
//!
//! Implements a desired state config model, the daemon will drive
//! the state of the switch to reach its configuration.
//!
//! The switch is always configured with a single `bridge` with
//! VLAN filtering enabled and all switch ports added to the bridge.
//!
//! This module is only the section and its apply. Persistence, the
//! running config, and rollback live one layer up in
//! [`ConfigStore`](super::ConfigStore), which owns the whole config —
//! a dataplane failure has to unwind a system change committed
//! alongside it, so the transaction can't belong to either section.

use std::fmt::Display;

use crate::api::{bridge, ports};
use crate::vlan::VlanList;

use netlink_arena::SwitchManager;
use serde::{Deserialize, Serialize};
use snafu::prelude::*;
use std::time::Instant;

/// MTU bounds for a switch port: the IPv6 minimum up to the kernel's
/// u16 ceiling. The single source for both `validate` and the edit form.
pub const MTU_MIN: u32 = 1280;
pub const MTU_MAX: u32 = 65535;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct DataplaneConfig {
    #[serde(default)]
    pub bridge: BridgeConfig,
    /// Delete kernel bridges this config doesn't name. On by default:
    /// the switch runs exactly one bridge, and a leftover from an old
    /// config would silently keep forwarding. Turning it off makes the
    /// reconcile log-and-skip foreign bridges instead — for boxes that
    /// host bridges areted doesn't own — at the cost that renaming the
    /// configured bridge then leaves the old one behind.
    ///
    /// Lives in the dataplane section on purpose: flipping it diffs as
    /// a dataplane change, so the commit that changes it also applies it.
    #[serde(default = "default_true")]
    pub delete_foreign_bridges: bool,
    #[serde(default)]
    pub ports: Vec<PortConfig>,
}

fn default_true() -> bool {
    true
}

impl Default for DataplaneConfig {
    fn default() -> Self {
        Self {
            bridge: BridgeConfig::default(),
            delete_foreign_bridges: true,
            ports: Vec::new(),
        }
    }
}

impl DataplaneConfig {
    /// Reject configs that can't describe any switch, before every
    /// apply. Self-consistency only — whether a port exists or a speed
    /// is supported needs the kernel and stays in the reconcile. That
    /// keeps this callable with no netlink socket, and turns a confusing
    /// mid-apply failure (or a boot with a half-applied dataplane) into
    /// an error that names the actual mistake.
    pub fn validate(&self) -> Result<(), InvalidDataplane> {
        ensure!(
            crate::util::valid_ifname(&self.bridge.name),
            BridgeNameSnafu {
                name: self.bridge.name.clone()
            }
        );

        let mut seen = std::collections::HashSet::new();
        for port in &self.ports {
            let name = || port.name.clone();
            ensure!(
                crate::util::valid_ifname(&port.name),
                PortNameSnafu { name: name() }
            );
            // The sorted merge-join in the reconcile would pair only the
            // first duplicate with the kernel port and silently skip the
            // rest — which entry wins would be ordering luck.
            ensure!(seen.insert(&port.name), DuplicatePortSnafu { name: name() });
            ensure!(
                port.name != self.bridge.name,
                PortIsBridgeSnafu { name: name() }
            );

            // The only controller this config defines is its one bridge.
            if let Some(controller) = &port.controller {
                ensure!(
                    matches!(controller, Controller::Bridge(b) if *b == self.bridge.name),
                    UnknownControllerSnafu {
                        port: name(),
                        controller: controller.name().to_string(),
                    }
                );
            }

            // 1280 = the IPv6 minimum; nothing on a switch port should
            // sit below it. One rule, shared with the edit form, so the
            // UI and a hand-edited (or future gNMI) config agree.
            ensure!(
                (MTU_MIN..=MTU_MAX).contains(&port.mtu),
                MtuSnafu {
                    port: name(),
                    mtu: port.mtu
                }
            );
            if let Some(vlan) = port.native_vlan {
                ensure!(
                    (crate::vlan::VLAN_MIN..=crate::vlan::VLAN_MAX).contains(&vlan),
                    NativeVlanSnafu { port: name(), vlan }
                );
            }
        }
        Ok(())
    }

    /// Drive the kernel to this desired state.
    ///
    /// `&self` on purpose: the reconcile sorts its inputs, and doing
    /// that to the caller's config would silently reorder the running
    /// config away from the published snapshot and the file on disk.
    /// The ports are cloned into a scratch list instead — trivial next
    /// to the netlink round-trips this call already makes.
    pub fn apply_all(&self, manager: &mut SwitchManager) -> Result<(), DataplaneError> {
        let start = Instant::now();

        let current_bridges = bridge::read_kernel(manager)?;
        bridge::reconcile(
            manager,
            &self.bridge,
            &current_bridges,
            self.delete_foreign_bridges,
        )?;

        let mut desired_ports = self.ports.clone();
        let mut current_ports = ports::read_kernel(manager)?;
        ports::reconcile_all(
            manager,
            &self.bridge.name,
            &mut desired_ports,
            &mut current_ports,
        )
        .map_err(|e| DataplaneError::PortReconcile { errors: e })?;

        tracing::info!("applied config in {:?}", start.elapsed());
        Ok(())
    }
}

/// A config that can't describe any switch, caught before any apply.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum InvalidDataplane {
    #[snafu(display("bridge name {name:?} is not a valid interface name"))]
    BridgeName { name: String },

    #[snafu(display("port name {name:?} is not a valid interface name"))]
    PortName { name: String },

    #[snafu(display("port {name:?} is configured twice"))]
    DuplicatePort { name: String },

    #[snafu(display("port {name:?} has the same name as the bridge"))]
    PortIsBridge { name: String },

    #[snafu(display(
        "port {port:?} references controller {controller:?}, which this config does not define"
    ))]
    UnknownController { port: String, controller: String },

    #[snafu(display("port {port:?} has MTU {mtu}, outside {MTU_MIN}-{MTU_MAX}"))]
    Mtu { port: String, mtu: u32 },

    #[snafu(display("port {port:?} has native VLAN {vlan}, outside 1-4094"))]
    NativeVlan { port: String, vlan: u16 },
}

#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum DataplaneError {
    #[snafu(transparent)]
    Invalid { source: InvalidDataplane },

    #[snafu(transparent)]
    Bridge { source: bridge::BridgeError },

    #[snafu(transparent)]
    Ports { source: ports::PortsError },

    #[snafu(display(
        "Failed to reconcile {} ports: {}",
        errors.len(),
        errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
    ))]
    PortReconcile { errors: Vec<ports::PortsError> },

    #[snafu(display("dataplane management is disabled (system.manage_dataplane in config.json)"))]
    ManagementDisabled,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct BridgeConfig {
    pub name: String,
    pub vlan_filtering: bool,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            name: "bridge".to_string(),
            vlan_filtering: true,
        }
    }
}

/// Physical switch port config
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PortConfig {
    pub name: String,
    pub description: String,
    pub admin_up: bool,
    pub mtu: u32,
    pub speed: PortSpeed,
    pub allowed_vlans: VlanList,
    pub native_vlan: Option<u16>,
    /// Bridge or bond membership
    pub controller: Option<Controller>,
}

#[derive(Debug, PartialEq)]
pub struct KernelPortState {
    pub index: u32,
    pub name: String,
    pub admin_up: bool,
    pub mtu: u32,
    /// Autoneg admin state. `None` when the interface has no ethtool link
    /// modes (bridges, bonds, loopback) — speed is not reconcilable then.
    pub autoneg: Option<bool>,
    /// Best-effort configured speed: `Auto` when autoneg is on, otherwise
    /// the forced speed where visible. mlxsw hides the forced speed while
    /// the link is down (reads as `None`), so `None` here means unknown,
    /// not unset.
    pub speed: Option<PortSpeed>,
    /// Speeds the port hardware supports (Mb/s, sorted).
    pub supported_speeds: Vec<u32>,
    /// Speeds in the advertised (admin) mask; on mlxsw only meaningful
    /// while autoneg is on.
    pub advertised_speeds: Vec<u32>,
    /// Bit indices of the supported speed modes; advertised (flag bits
    /// preserved) when returning a port to full autoneg.
    pub supported_speed_bits: Vec<u32>,
    pub allowed_vlans: VlanList,
    pub native_vlan: Option<u16>,
    /// Bridge or bond membership
    pub controller: Option<ControllerId>,
}

impl Default for PortConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            description: String::new(),
            admin_up: true,
            mtu: 9216,
            speed: PortSpeed::Auto,
            allowed_vlans: VlanList::from(vec![1]),
            native_vlan: Some(1),
            controller: None,
        }
    }
}

/// Controller (master) membership by interface name. The config stores
/// names because ifindexes aren't stable across reboots; the live index
/// is resolved from the kernel dump at reconcile time.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub enum Controller {
    Bridge(String),
    Bond(String),
}

impl Controller {
    pub fn name(&self) -> &str {
        match self {
            Controller::Bridge(name) | Controller::Bond(name) => name,
        }
    }
}

impl Display for Controller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Controller::Bridge(name) => write!(f, "Bridge {name}"),
            Controller::Bond(name) => write!(f, "Bond {name}"),
        }
    }
}

/// A resolved controller: the kernel ifindex of a bridge or bond.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ControllerId {
    Bridge(u32),
    Bond(u32),
}

impl Display for ControllerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ControllerId::Bond(id) => write!(f, "Bond {}", id),
            ControllerId::Bridge(id) => write!(f, "Bridge {}", id),
        }
    }
}

impl ControllerId {
    pub fn id(&self) -> u32 {
        match *self {
            ControllerId::Bridge(id) => id,
            ControllerId::Bond(id) => id,
        }
    }
}

// No FEC config: mlxsw has no ethtool FEC support (no get/set_fecparam);
// on Spectrum switches FEC is selected by port firmware per cable/speed.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq)]
pub enum PortSpeed {
    Auto,
    S10M,
    S100M,
    S1G,
    S2G5,
    S5G,
    S10G,
    S25G,
    S40G,
    S50G,
    S100G,
    S200G,
}

impl PortSpeed {
    /// Best-effort read of the configured speed from kernel state: `Auto`
    /// when autoneg is on. With autoneg off the admin speed isn't directly
    /// readable on mlxsw — advertising reads empty and SPEED is operational
    /// only — so use a lone advertised speed when present, else fall back
    /// to the oper speed (correct while the link is up, `None`/unknown
    /// while it's down).
    pub fn infer(
        autoneg: Option<bool>,
        advertised_speeds: &[u32],
        oper_speed: Option<u32>,
    ) -> Option<Self> {
        match (autoneg, advertised_speeds) {
            (Some(true), _) => Some(Self::Auto),
            (_, &[mbps]) => Self::from_kernel(mbps),
            _ => oper_speed.and_then(Self::from_kernel),
        }
    }

    pub fn from_kernel(mbps: u32) -> Option<Self> {
        match mbps {
            10 => Some(Self::S10M),
            100 => Some(Self::S100M),
            1000 => Some(Self::S1G),
            2500 => Some(Self::S2G5),
            5000 => Some(Self::S5G),
            10000 => Some(Self::S10G),
            25000 => Some(Self::S25G),
            40000 => Some(Self::S40G),
            50000 => Some(Self::S50G),
            100000 => Some(Self::S100G),
            200000 => Some(Self::S200G),
            _ => None,
        }
    }

    pub fn as_kernel(&self) -> Option<u32> {
        match self {
            Self::Auto => None,
            Self::S10M => Some(10),
            Self::S100M => Some(100),
            Self::S1G => Some(1000),
            Self::S2G5 => Some(2500),
            Self::S5G => Some(5000),
            Self::S10G => Some(10000),
            Self::S25G => Some(25000),
            Self::S40G => Some(40000),
            Self::S50G => Some(50000),
            Self::S100G => Some(100000),
            Self::S200G => Some(200000),
        }
    }
}

impl std::fmt::Display for PortSpeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PortSpeed::Auto => f.write_str("Auto"),
            PortSpeed::S10M => f.write_str("10M"),
            PortSpeed::S100M => f.write_str("100M"),
            PortSpeed::S1G => f.write_str("1G"),
            PortSpeed::S2G5 => f.write_str("2.5G"),
            PortSpeed::S5G => f.write_str("5G"),
            PortSpeed::S10G => f.write_str("10G"),
            PortSpeed::S25G => f.write_str("25G"),
            PortSpeed::S40G => f.write_str("40G"),
            PortSpeed::S50G => f.write_str("50G"),
            PortSpeed::S100G => f.write_str("100G"),
            PortSpeed::S200G => f.write_str("200G"),
        }
    }
}

/// Inverse of `Display`, for parsing form values ("25G", "Auto").
impl std::str::FromStr for PortSpeed {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, ()> {
        Ok(match s {
            "Auto" => Self::Auto,
            "10M" => Self::S10M,
            "100M" => Self::S100M,
            "1G" => Self::S1G,
            "2.5G" => Self::S2G5,
            "5G" => Self::S5G,
            "10G" => Self::S10G,
            "25G" => Self::S25G,
            "40G" => Self::S40G,
            "50G" => Self::S50G,
            "100G" => Self::S100G,
            "200G" => Self::S200G,
            _ => return Err(()),
        })
    }
}

// No addresses, routes, or breakout config yet: fields that are
// accepted, persisted, and silently ignored are the one failure mode a
// desired-state system must not have (and a hand-written address in a
// placeholder field used to abort boot). They return with their apply.

#[cfg(test)]
mod tests {
    use super::*;

    impl PortConfig {
        pub fn new(name: &str) -> Self {
            Self {
                name: name.to_string(),
                ..Self::default()
            }
        }
    }

    fn valid() -> DataplaneConfig {
        let mut config = DataplaneConfig::default();
        let mut port = PortConfig::new("swp1");
        port.controller = Some(Controller::Bridge(config.bridge.name.clone()));
        config.ports.push(port);
        config.ports.push(PortConfig::new("swp2"));
        config
    }

    #[test]
    fn rejects_configs_that_describe_no_switch() {
        let cases: Vec<(&str, Box<dyn Fn(&mut DataplaneConfig)>)> = vec![
            (
                "empty bridge name",
                Box::new(|c: &mut DataplaneConfig| c.bridge.name.clear()),
            ),
            (
                "bad port name",
                Box::new(|c: &mut DataplaneConfig| c.ports[0].name = "sw p1".into()),
            ),
            (
                "duplicate port",
                Box::new(|c: &mut DataplaneConfig| c.ports[1].name = "swp1".into()),
            ),
            (
                "port named as bridge",
                Box::new(|c: &mut DataplaneConfig| c.ports[1].name = c.bridge.name.clone()),
            ),
            (
                "dangling controller",
                Box::new(|c: &mut DataplaneConfig| {
                    c.ports[0].controller = Some(Controller::Bridge("br-nope".into()))
                }),
            ),
            (
                "impossible mtu",
                Box::new(|c: &mut DataplaneConfig| c.ports[0].mtu = 0),
            ),
            (
                "native vlan out of range",
                Box::new(|c: &mut DataplaneConfig| c.ports[0].native_vlan = Some(4095)),
            ),
        ];
        for (name, break_it) in cases {
            let mut config = valid();
            break_it(&mut config);
            assert!(config.validate().is_err(), "{name} should be rejected");
        }
        assert!(valid().validate().is_ok());
    }

    /// Configs written before VlanList stored allowed_vlans as a plain
    /// number array; those files must still load. The stale "fec" and
    /// "breakout" keys are intentional: configs written before those
    /// fields were dropped must also load.
    #[test]
    fn port_config_accepts_legacy_vlan_array() {
        let json = r#"{
            "name": "swp1",
            "description": "",
            "admin_up": true,
            "mtu": 9216,
            "speed": "Auto",
            "fec": "Auto",
            "allowed_vlans": [1, 2, 3, 4, 5, 10],
            "native_vlan": 1,
            "controller": null,
            "breakout": null
        }"#;
        let config: PortConfig = serde_json::from_str(json).unwrap();
        assert_eq!(&*config.allowed_vlans, &[1, 2, 3, 4, 5, 10]);

        // Re-serializing normalizes to the compact string form.
        let value = serde_json::to_value(&config).unwrap();
        assert_eq!(value["allowed_vlans"], "1-5,10");
    }

    /// The foreign-bridge sweep defaults ON in both places that must
    /// agree: the serde default (an old config.json without the key)
    /// and Default::default(). A silent flip of either would change
    /// the most destructive thing the daemon does.
    #[test]
    fn foreign_bridge_sweep_defaults_on() {
        let from_empty: DataplaneConfig = serde_json::from_str("{}").unwrap();
        assert!(from_empty.delete_foreign_bridges);
        assert!(DataplaneConfig::default().delete_foreign_bridges);
    }

    #[test]
    fn port_config_accepts_compact_vlan_string() {
        let json = r#"{
            "name": "swp1",
            "description": "",
            "admin_up": true,
            "mtu": 9216,
            "speed": "Auto",
            "fec": "Auto",
            "allowed_vlans": "1-5,10",
            "native_vlan": 1,
            "controller": null,
            "breakout": null
        }"#;
        let config: PortConfig = serde_json::from_str(json).unwrap();
        assert_eq!(&*config.allowed_vlans, &[1, 2, 3, 4, 5, 10]);
    }
}
