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
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::api::{bridge, ports};
use crate::vlan::VlanList;

use netlink_arena::SwitchManager;
use serde::{Deserialize, Serialize};
use snafu::prelude::*;
use tokio::time::Instant;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct DataplaneConfig {
    #[serde(default)]
    pub bridge: BridgeConfig,
    #[serde(default)]
    pub ports: Vec<PortConfig>,
    #[serde(default)]
    pub addresses: Vec<AddressConfig>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
}

/// Desired dataplane state plus the machinery to persist it and roll back.
///
/// `config` is what the daemon drives the kernel toward. `last_good` is the
/// most recent config that applied cleanly and is the revert target when a
/// new config fails partway through.
pub struct Dataplane {
    pub config: DataplaneConfig,
    last_good: DataplaneConfig,
    path: PathBuf,
    /// When false, `apply` and `commit` refuse to touch the kernel.
    managed: bool,
}

impl Dataplane {
    /// Load from `path`, starting from defaults when no file exists yet.
    /// A file that exists but doesn't parse is an error: silently falling
    /// back to defaults would wipe the switch's real config on next apply.
    pub fn load(path: impl Into<PathBuf>, managed: bool) -> Result<Self, PersistError> {
        let path = path.into();
        let config = match DataplaneConfig::load(&path)? {
            Some(config) => {
                tracing::info!("loaded dataplane config from {}", path.display());
                config
            }
            None => {
                tracing::info!(
                    "no dataplane config at {}; starting from defaults",
                    path.display()
                );
                DataplaneConfig::default()
            }
        };
        Ok(Self {
            last_good: config.clone(),
            config,
            path,
            managed,
        })
    }

    pub fn managed(&self) -> bool {
        self.managed
    }

    /// Drive the kernel to the current desired config.
    pub fn apply(&mut self, manager: &mut SwitchManager) -> Result<(), DataplaneError> {
        ensure!(self.managed, ManagementDisabledSnafu);
        self.config.apply_all(manager)
    }

    /// Apply `new` and make it the running config: revert to
    /// last-known-good on failure, persist to disk on success.
    pub fn commit(
        &mut self,
        mut new: DataplaneConfig,
        manager: &mut SwitchManager,
    ) -> Result<(), CommitError> {
        if !self.managed {
            return Err(CommitError::NotManaged);
        }
        new.apply_or_revert(&mut self.last_good, manager)?;
        self.config = new.clone();
        self.last_good = new;
        // The kernel is already at the new state, so it stays the running
        // config even if the write fails — the caller just learns the config
        // won't survive a restart.
        self.config.save(&self.path)?;
        Ok(())
    }
}

impl DataplaneConfig {
    /// Load from `path`. Returns `None` if the file doesn't exist.
    pub fn load(path: &Path) -> Result<Option<Self>, PersistError> {
        let data = match std::fs::read_to_string(path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(PersistError::ReadFile {
                    source,
                    path: path.to_owned(),
                });
            }
        };
        let config = serde_json::from_str(&data).context(ParseSnafu { path })?;
        Ok(Some(config))
    }

    /// Persist to `path` atomically (temp file, fsync, rename) so a power
    /// cut mid-write can't corrupt the stored config.
    pub fn save(&self, path: &Path) -> Result<(), PersistError> {
        let json = serde_json::to_vec_pretty(self).context(SerializeSnafu)?;
        let tmp = path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&json)?;
            file.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        write().context(WriteFileSnafu { path })
    }

    pub fn apply_all(&mut self, manager: &mut SwitchManager) -> Result<(), DataplaneError> {
        let start = Instant::now();

        let current_bridges = bridge::read_kernel(manager)?;
        bridge::reconcile(manager, &self.bridge, &current_bridges)?;

        let mut current_ports = ports::read_kernel(manager)?;
        ports::reconcile_all(
            manager,
            &self.bridge.name,
            &mut self.ports,
            &mut current_ports,
        )
        .map_err(|e| DataplaneError::PortReconcile { errors: e })?;

        tracing::info!("applied config in {:?}", start.elapsed());
        Ok(())
    }
}

impl DataplaneConfig {
    /// Apply `self` and, on any failure, re-apply `last_good` to restore the
    /// previously-working state. Caller is responsible for persisting `self`
    /// as the new last-known-good only when this returns `Ok(())`.
    pub fn apply_or_revert(
        &mut self,
        last_good: &mut DataplaneConfig,
        manager: &mut SwitchManager,
    ) -> Result<(), ApplyError> {
        match self.apply_all(manager) {
            Ok(()) => Ok(()),
            Err(primary) => {
                tracing::error!(?primary, "apply failed; reverting to last-known-good");
                match last_good.apply_all(manager) {
                    Ok(()) => Err(ApplyError::Reverted { primary }),
                    Err(revert) => {
                        tracing::error!(
                            ?revert,
                            "revert to last-known-good failed; dataplane is inconsistent"
                        );
                        Err(ApplyError::RevertFailed { primary, revert })
                    }
                }
            }
        }
    }
}

#[derive(Debug, Snafu)]
pub enum PersistError {
    #[snafu(display("failed to read dataplane config {}", path.display()))]
    ReadFile {
        source: std::io::Error,
        path: PathBuf,
    },

    #[snafu(display("invalid dataplane config {}", path.display()))]
    Parse {
        source: serde_json::Error,
        path: PathBuf,
    },

    #[snafu(display("failed to serialize dataplane config"))]
    Serialize { source: serde_json::Error },

    #[snafu(display("failed to write dataplane config {}", path.display()))]
    WriteFile {
        source: std::io::Error,
        path: PathBuf,
    },
}

#[derive(Debug, Snafu)]
pub enum CommitError {
    #[snafu(transparent)]
    Apply { source: ApplyError },

    #[snafu(transparent)]
    Persist { source: PersistError },

    #[snafu(display("dataplane management is disabled (manage_dataplane in config.json)"))]
    NotManaged,
}

#[derive(Debug, Snafu)]
pub enum DataplaneError {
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

    #[snafu(display("dataplane management is disabled (manage_dataplane in config.json)"))]
    ManagementDisabled,
}

#[derive(Debug, Snafu)]
pub enum ApplyError {
    #[snafu(display("apply failed; reverted to last-known-good: {primary}"))]
    Reverted { primary: DataplaneError },

    #[snafu(display(
        "apply failed AND revert to last-known-good failed; dataplane is inconsistent. \
         primary: {primary}; revert: {revert}"
    ))]
    RevertFailed {
        primary: DataplaneError,
        revert: DataplaneError,
    },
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
    pub allowed_vlans: VlanList,
    pub native_vlan: Option<u16>,
    /// Bridge or bond membership
    pub controller: Option<Controller>,
    pub breakout: Option<BreakoutMode>,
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
            allowed_vlans: VlanList::from(vec![1]),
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

#[derive(Serialize, Deserialize, Clone)]
pub struct AddressConfig;
#[derive(Serialize, Deserialize, Clone)]
pub struct RouteConfig;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_load_round_trip() {
        let path =
            std::env::temp_dir().join(format!("areted-dataplane-test-{}.json", std::process::id()));

        assert!(DataplaneConfig::load(&path).unwrap().is_none());

        let mut config = DataplaneConfig::default();
        config.bridge.name = "br-test".to_string();
        config.ports.push(PortConfig::new("swp1"));
        config.save(&path).unwrap();

        let loaded = DataplaneConfig::load(&path).unwrap().unwrap();
        assert_eq!(loaded.bridge, config.bridge);
        assert_eq!(loaded.ports.len(), 1);
        assert_eq!(loaded.ports[0].name, "swp1");

        std::fs::remove_file(&path).unwrap();
    }

    /// Configs written before VlanList stored allowed_vlans as a plain
    /// number array; those files must still load. The stale "fec" key is
    /// intentional: configs written before FEC was dropped must also load.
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
