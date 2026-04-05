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

use crate::api::{bridge, htmx_ports, interfaces, routes};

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
    pub async fn apply_all(&self, handle: &rtnetlink::Handle) -> Result<(), DataplaneError> {
        let current_bridges = bridge::read_kernel(handle).await?;
        bridge::reconcile(handle, &self.bridge, &current_bridges).await?;

        todo!()
    }
}

#[derive(Debug, Snafu)]
pub enum DataplaneError {
    #[snafu(transparent)]
    Bridge { source: bridge::BridgeError },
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
    name: String,
    description: String,
    admin_up: bool,
    mtu: u32,
    speed: PortSpeed,
    fec: PortFec,
    mode: PortMode,
    /// Bridge or bond membership
    controller: Option<ControllerId>,
    breakout: Option<BreakoutMode>,
}

#[derive(Debug)]
pub struct KernelPortState {
    pub name: String,
    pub admin_up: bool,
    pub mtu: u32,
    pub speed: Option<PortSpeed>,
    pub fec: Option<PortFec>,
    pub mode: Option<PortMode>,
    /// Bridge or bond membership
    pub controller: Option<ControllerId>,
    pub breakout: Option<BreakoutMode>,
}

impl PortConfig {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            description: String::new(),
            admin_up: true,
            mtu: 9216,
            speed: PortSpeed::Auto,
            fec: PortFec::Auto,
            mode: PortMode::Access { vlan: 1 },
            controller: None,
            breakout: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum BreakoutMode {
    B4x10G,
    B4x25G,
    B2x50G,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum ControllerId {
    Bridge(u32),
    Bond(u32),
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum PortFec {
    Auto,
    Off,
    Baser,
    Rs,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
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

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum PortMode {
    Access {
        vlan: u16,
    },
    Trunk {
        allowed_vlans: Vec<u16>,
        native_vlan: Option<u16>,
    },
    // TrunkAll {
    //   native_vlan: Option<u16>,
    // }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct VlanConfig;
#[derive(Serialize, Deserialize, Clone)]
pub struct AddressConfig;
#[derive(Serialize, Deserialize, Clone)]
pub struct RouteConfig;
