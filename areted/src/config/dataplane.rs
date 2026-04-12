//! Dataplane configuration.
//!
//! Implements a desired state config model, the daemon will drive
//! the state of the switch to reach its configuration.
//!
//! The switch is always configured with a single `bridge` with
//! VLAN filtering enabled and all switch ports added to the bridge.
//!
//! TODO: diffing of running config and desired

#![allow(unused)]

use std::fmt::Display;

use crate::api::{bridge, htmx_ports, ports};

use netlink::{Bump, SwitchManager};
use serde::{Deserialize, Serialize};
use snafu::prelude::*;

#[derive(Serialize, Deserialize, Clone)]
pub struct DataplaneConfig {
    bridge: BridgeConfig,
    ports: Vec<PortConfig>,
    vlans: Vec<VlanConfig>,
    addresses: Vec<AddressConfig>,
    routes: Vec<RouteConfig>,
}

impl DataplaneConfig {
    pub async fn apply_all(&mut self, manager: &mut SwitchManager) -> Result<(), DataplaneError> {
        let current_bridges = bridge::read_kernel(manager)?;
        bridge::reconcile(manager, &self.bridge, &current_bridges)?;

        // get the bridge id so we can set unconfigured ports to the
        // default config of PVID 1 on the bridge
        let arena = Bump::new();
        let bridge_id = manager
            .get_link_by_name(&arena, &self.bridge.name)
            .map_err(|e| bridge::BridgeError::Read { source: e })?
            .ok_or_else(|| bridge::BridgeError::InterfaceNotFound {
                name: self.bridge.name.clone(),
            })?
            .index;

        let mut current_ports = ports::read_kernel(manager)?;
        ports::reconcile(manager, bridge_id, &mut self.ports, &mut current_ports)
            .map_err(|e| DataplaneError::PortReconcile { errors: e })?;

        todo!()
    }
}

#[derive(Debug, Snafu)]
pub enum DataplaneError {
    #[snafu(transparent)]
    Bridge { source: bridge::BridgeError },

    #[snafu(transparent)]
    Ports { source: ports::PortsError },

    #[snafu(display("Failed to reconcile {} ports", errors.len()))]
    PortReconcile { errors: Vec<ports::PortsError> },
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
#[derive(Serialize, Deserialize, Clone)]
pub struct PortConfig {
    pub name: String,
    pub description: String,
    pub admin_up: bool,
    pub mtu: u32,
    pub speed: PortSpeed,
    pub fec: PortFec,
    pub allowed_vlans: Vec<u16>,
    pub native_vlan: Option<u16>,
    /// Bridge or bond membership
    pub controller: Option<ControllerId>,
    pub breakout: Option<BreakoutMode>,
}

#[derive(Debug, PartialEq)]
pub struct KernelPortState {
    pub index: u32,
    pub name: String,
    pub admin_up: bool,
    pub mtu: u32,
    pub speed: Option<PortSpeed>,
    pub fec: Option<PortFec>,
    pub allowed_vlans: Vec<u16>,
    pub native_vlan: Option<u16>,
    /// Bridge or bond membership
    pub controller: Option<ControllerId>,
    pub breakout: Option<BreakoutMode>,
}

impl PortConfig {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            ..Self::default()
        }
    }
}

impl Default for PortConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            description: String::new(),
            admin_up: true,
            mtu: 9216,
            speed: PortSpeed::Auto,
            fec: PortFec::Auto,
            allowed_vlans: vec![1],
            native_vlan: Some(1),
            controller: None,
            breakout: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq)]
pub enum BreakoutMode {
    B4x10G,
    B4x25G,
    B2x50G,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq)]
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

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq)]
pub enum PortFec {
    Auto,
    Off,
    Baser,
    Rs,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq)]
pub enum PortSpeed {
    Auto,
    S10M,
    S100M,
    S1G,
    S10G,
    S25G,
    S40G,
    S50G,
    S100G,
    S200G,
}

impl PortSpeed {
    pub fn from_kernel(mbps: u32) -> Option<Self> {
        match mbps {
            10 => Some(Self::S10M),
            100 => Some(Self::S100M),
            1000 => Some(Self::S1G),
            10000 => Some(Self::S10G),
            25000 => Some(Self::S25G),
            40000 => Some(Self::S40G),
            50000 => Some(Self::S50G),
            100000 => Some(Self::S100G),
            200000 => Some(Self::S200G),
            _ => None,
        }
    }

    pub fn to_kernel(&self) -> Option<u32> {
        match self {
            Self::Auto => None,
            Self::S10M => Some(10),
            Self::S100M => Some(100),
            Self::S1G => Some(1000),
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
            PortSpeed::S10G => f.write_str("10G"),
            PortSpeed::S25G => f.write_str("25G"),
            PortSpeed::S40G => f.write_str("40G"),
            PortSpeed::S50G => f.write_str("50G"),
            PortSpeed::S100G => f.write_str("100G"),
            PortSpeed::S200G => f.write_str("200G"),
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct VlanConfig;
#[derive(Serialize, Deserialize, Clone)]
pub struct AddressConfig;
#[derive(Serialize, Deserialize, Clone)]
pub struct RouteConfig;
