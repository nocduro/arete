//! Daemon configuration.
//! Kept separate from the dataplane networking config.

use std::sync::Arc;

use arc_swap::ArcSwap;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};

use crate::auth::HmacKey;
use crate::config::dataplane::Dataplane;
use crate::config::device_map::SwitchModel;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserEntry {
    pub username: String,
    pub password_hash: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DaemonConfig {
    pub domain: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_https_port")]
    pub https_port: u16,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default)]
    pub sans: Vec<String>,
    #[serde(default = "default_certs_dir")]
    pub certs_dir: String,
    #[serde(default = "default_dataplane_path")]
    pub dataplane_path: String,
    /// Allow the daemon to mutate kernel network state at all: boot
    /// apply, config commits, and manual reconcile/bridge actions.
    /// Off by default so accidentally running areted on a dev machine
    /// can't clobber its network config; the switch image enables it.
    #[serde(default)]
    pub manage_dataplane: bool,
    /// Allow instantiating the platform's extra i2c sensor chips at
    /// startup (writes to /sys/bus/i2c/.../new_device). On by default:
    /// unlike manage_dataplane this only runs after a positive
    /// Mellanox/NVIDIA DMI vendor+model match, so it can't fire on a
    /// dev machine; the flag is the operator off-switch.
    #[serde(default = "default_true")]
    pub manage_sensors: bool,
    /// Answer mDNS queries for <hostname>.local and advertise the web
    /// UI over DNS-SD on the management interface. Off by default.
    #[serde(default)]
    pub mdns: bool,
    /// Interface the mDNS responder binds to.
    #[serde(default = "default_mdns_iface")]
    pub mdns_iface: String,
    pub users: Vec<UserEntry>,
}

fn default_mdns_iface() -> String {
    "eth0".to_string()
}

fn default_dataplane_path() -> String {
    "dataplane.json".to_string()
}

fn default_certs_dir() -> String {
    "certs".to_string()
}

fn default_listen() -> String {
    "0.0.0.0".to_string()
}
fn default_https_port() -> u16 {
    443
}
fn default_http_port() -> u16 {
    80
}
fn default_true() -> bool {
    true
}

impl DaemonConfig {
    pub fn load(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let data = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&data)?)
    }
}

pub struct AppState {
    pub config: DaemonConfig,
    pub hmac_key: HmacKey,
}

impl AppState {
    pub fn new(config: DaemonConfig) -> Self {
        Self {
            config,
            hmac_key: HmacKey::generate(),
        }
    }

    pub fn find_user(&self, username: &str) -> Option<&UserEntry> {
        self.config.users.iter().find(|u| u.username == username)
    }
}

pub type SharedState = Arc<ArcSwap<AppState>>;

/// Switch state shared across handlers: the netlink connection and the
/// desired dataplane config. One lock guards both so a reconcile can't
/// race a config edit.
pub struct Switch {
    pub manager: netlink_arena::SwitchManager,
    pub dataplane: Dataplane,
    /// Hardware model, detected from DMI once at startup.
    pub model: SwitchModel,
}

pub type SharedSwitch = Arc<tokio::sync::Mutex<Switch>>;

pub struct InjectState {
    pub state: SharedState,
    pub switch: SharedSwitch,
    pub sample: crate::stats::SampleSubscriber,
}

#[handler]
impl InjectState {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        depot.inject(self.state.clone());
        depot.inject(self.switch.clone());
        depot.inject(self.sample.clone());
        ctrl.call_next(req, depot, res).await;
    }
}
