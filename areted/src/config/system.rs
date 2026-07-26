//! System configuration: the daemon and the OS around it.
//!
//! Distinct from the dataplane section, which is the switching hardware.
//! Both are sections of the same [`Config`](super::Config) and commit
//! together, but they apply independently — see [`SystemConfig::apply`].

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

/// Changed fields that only take effect once the daemon restarts,
/// because applying them means establishing the daemon's own process
/// state — listeners, TLS, the mDNS task — which only happens at
/// startup. Changing one is a valid commit; it just isn't live yet, and
/// the operator is told so rather than left to wonder why nothing
/// happened.
///
/// The destructuring is exhaustive on purpose: no `..` rest pattern, so
/// adding a field to [`SystemConfig`] fails to compile until it is
/// classified here. Forgetting it would otherwise silently report a
/// restart-bound setting as live.
fn restart_bound(new: &SystemConfig, prev: &SystemConfig) -> Vec<&'static str> {
    let SystemConfig {
        domain,
        listen,
        https_port,
        http_port,
        sans,
        certs_dir,
        manage_dataplane,
        manage_sensors,
        mdns,
        mdns_iface,
        // Read straight from the published snapshot on the next login,
        // so a change is live the moment the commit republishes.
        users: _,
    } = new;

    let mut out = Vec::new();
    let mut check = |changed: bool, field| {
        if changed {
            out.push(field);
        }
    };
    check(*domain != prev.domain, "domain");
    check(*listen != prev.listen, "listen");
    check(*https_port != prev.https_port, "https_port");
    check(*http_port != prev.http_port, "http_port");
    check(*sans != prev.sans, "sans");
    check(*certs_dir != prev.certs_dir, "certs_dir");
    check(
        *manage_dataplane != prev.manage_dataplane,
        "manage_dataplane",
    );
    check(*manage_sensors != prev.manage_sensors, "manage_sensors");
    check(*mdns != prev.mdns, "mdns");
    check(*mdns_iface != prev.mdns_iface, "mdns_iface");
    out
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

    /// Drive external state to match `self`, returning what the commit
    /// couldn't make live.
    ///
    /// `prev` is the config the daemon is currently running with, or
    /// `None` at boot, when the process was started with `self` and
    /// there is nothing to converge.
    ///
    /// Today every field here is either read straight from the published
    /// snapshot (`users`) or only consumed at startup, so there is no
    /// external state to touch. Settings that own OS state — hostname,
    /// management addressing — hang their real work off this method.
    /// [`ConfigStore::commit`] then unwinds them when a later section
    /// fails, by calling this again with the last-known-good config and
    /// `prev` set to the candidate the world was driven to.
    ///
    /// [`ConfigStore::commit`]: super::ConfigStore::commit
    pub fn apply(&self, prev: Option<&SystemConfig>) -> Result<SystemChange, SystemError> {
        self.validate()?;
        let Some(prev) = prev else {
            return Ok(SystemChange::default());
        };
        Ok(SystemChange {
            needs_restart: restart_bound(self, prev),
        })
    }

    pub fn find_user(&self, username: &str) -> Option<&UserEntry> {
        self.users.iter().find(|u| u.username == username)
    }
}

/// What applying a system change did, and didn't, make live.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SystemChange {
    /// Changed fields that only take effect once the daemon restarts.
    pub needs_restart: Vec<&'static str>,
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

    /// Editing a user is live as soon as the snapshot is republished;
    /// the listener settings are not.
    #[test]
    fn reports_only_restart_bound_fields() {
        let prev = valid();

        let mut users_only = prev.clone();
        users_only.users[0].password_hash = "y".into();
        assert_eq!(
            users_only.apply(Some(&prev)).unwrap().needs_restart,
            &[] as &[&str]
        );

        let mut listener = prev.clone();
        listener.https_port = 8443;
        listener.mdns = !prev.mdns;
        assert_eq!(
            listener.apply(Some(&prev)).unwrap().needs_restart,
            &["https_port", "mdns"]
        );
    }

    /// At boot the daemon already started with this config, so nothing
    /// is pending a restart even though every field is "new".
    #[test]
    fn boot_apply_reports_nothing_pending() {
        assert_eq!(valid().apply(None).unwrap(), SystemChange::default());
    }

    #[test]
    fn apply_rejects_invalid_config_before_touching_anything() {
        let prev = valid();
        let mut broken = prev.clone();
        broken.listen = "eth0".into();
        assert!(broken.apply(Some(&prev)).is_err());
    }
}
