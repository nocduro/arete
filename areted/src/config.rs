use std::sync::Arc;

use arc_swap::ArcSwap;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};

use crate::auth::HmacKey;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserEntry {
    pub username: String,
    pub password_hash: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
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
    pub users: Vec<UserEntry>,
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

impl Config {
    pub fn load(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let data = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&data)?)
    }
}

pub struct AppState {
    pub config: Config,
    pub hmac_key: HmacKey,
}

impl AppState {
    pub fn new(config: Config) -> Self {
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

pub struct InjectState {
    pub state: SharedState,
    pub netlink: rtnetlink::Handle,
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
        depot.inject(self.netlink.clone());
        ctrl.call_next(req, depot, res).await;
    }
}
