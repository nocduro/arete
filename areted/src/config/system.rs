//! System configuration: the daemon and the OS around it.
//!
//! Distinct from the dataplane section, which is the switching hardware.
//! Both are sections of the same [`Config`](super::Config) and commit
//! together, but only a section that changed is applied.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use snafu::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserEntry {
    pub username: String,
    pub password_hash: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemConfig {
    #[serde(default = "default_domain")]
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
    #[serde(default)]
    pub users: Vec<UserEntry>,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            domain: default_domain(),
            listen: default_listen(),
            https_port: default_https_port(),
            http_port: default_http_port(),
            sans: Vec::new(),
            certs_dir: default_certs_dir(),
            manage_dataplane: false,
            manage_sensors: true,
            mdns: false,
            mdns_iface: default_mdns_iface(),
            users: Vec::new(),
        }
    }
}

fn default_domain() -> String {
    "arete".to_string()
}
fn default_mdns_iface() -> String {
    "eth0".to_string()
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

impl SystemConfig {
    /// Reject configs the daemon can't act on, at load and before every
    /// apply. Catching a bad listen address here turns a boot failure
    /// after the next restart into a rejected commit now.
    pub fn validate(&self) -> Result<(), SystemError> {
        ensure!(
            self.listen.parse::<IpAddr>().is_ok(),
            ListenAddrSnafu {
                addr: self.listen.clone()
            }
        );
        ensure!(
            self.https_port != 0 && self.http_port != 0 && self.https_port != self.http_port,
            PortsSnafu {
                http: self.http_port,
                https: self.https_port,
            }
        );
        // IFNAMSIZ is 16 including the NUL.
        let iface = &self.mdns_iface;
        ensure!(
            !iface.is_empty()
                && iface.len() < 16
                && iface
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_'),
            MdnsIfaceSnafu {
                iface: iface.clone()
            }
        );
        ensure!(!self.users.is_empty(), NoUsersSnafu);
        Ok(())
    }

    pub fn find_user(&self, username: &str) -> Option<&UserEntry> {
        self.users.iter().find(|u| u.username == username)
    }
}

#[derive(Debug, Snafu)]
pub enum SystemError {
    #[snafu(display("listen address {addr:?} is not an IP address"))]
    ListenAddr { addr: String },

    #[snafu(display("http_port ({http}) and https_port ({https}) must be non-zero and different"))]
    Ports { http: u16, https: u16 },

    #[snafu(display("{iface:?} is not a valid interface name for mdns_iface"))]
    MdnsIface { iface: String },

    #[snafu(display("at least one user must be configured, or nobody can log in"))]
    NoUsers,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> SystemConfig {
        SystemConfig {
            users: vec![UserEntry {
                username: "admin".into(),
                password_hash: "x".into(),
            }],
            ..SystemConfig::default()
        }
    }

    #[test]
    fn rejects_unusable_configs() {
        let cases: Vec<(&str, Box<dyn Fn(&mut SystemConfig)>)> = vec![
            (
                "listen",
                Box::new(|c: &mut SystemConfig| c.listen = "not-an-ip".into()),
            ),
            (
                "same ports",
                Box::new(|c: &mut SystemConfig| c.http_port = c.https_port),
            ),
            (
                "zero port",
                Box::new(|c: &mut SystemConfig| c.http_port = 0),
            ),
            (
                "empty iface",
                Box::new(|c: &mut SystemConfig| c.mdns_iface = String::new()),
            ),
            (
                "iface too long",
                Box::new(|c: &mut SystemConfig| c.mdns_iface = "e".repeat(16)),
            ),
            ("no users", Box::new(|c: &mut SystemConfig| c.users.clear())),
        ];
        for (name, break_it) in cases {
            let mut config = valid();
            break_it(&mut config);
            assert!(config.validate().is_err(), "{name} should be rejected");
        }
        assert!(valid().validate().is_ok());
    }
}
