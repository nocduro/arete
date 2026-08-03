//! Bootstrap configuration: settings consumed once at daemon startup.
//!
//! The sections split by *when* a field acts. `system` fields act at
//! runtime (users are read per request, hostname is reconciled onto the
//! OS); `dataplane` fields are reconciled at runtime; bootstrap fields
//! are read exactly once, before the daemon can serve a request —
//! listeners, TLS identity, the mDNS responder, and the manage gates.
//! They are therefore immutable for the life of the process:
//! [`commit`](super::ConfigStore::commit) refuses a config whose
//! bootstrap section differs from the running one, and the only way to
//! change them is to edit `config.json` and restart areted.
//!
//! The immutability is load-bearing, not cosmetic. Because a commit can
//! never flip a manage gate, an apply and its rollback always run under
//! the same gates — the whole family of "a commit enabled management,
//! then failed mid-apply; roll back under whose flags?" edge cases is
//! unrepresentable rather than handled. (Prior art for the split:
//! Envoy's bootstrap config vs xDS, PostgreSQL's context=postmaster
//! parameters, Docker's restart-bound daemon.json.)

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use snafu::prelude::*;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BootConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_https_port")]
    pub https_port: u16,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    /// Extra TLS SANs beyond the derived web identity.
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
    /// Allow the daemon to mutate OS state outside its own config file:
    /// hostname, `/etc/hosts`, credentials, management addressing.
    /// Off by default for the same reason as `manage_dataplane`.
    #[serde(default)]
    pub manage_system: bool,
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
}

impl Default for BootConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            https_port: default_https_port(),
            http_port: default_http_port(),
            sans: Vec::new(),
            certs_dir: default_certs_dir(),
            manage_dataplane: false,
            manage_system: false,
            manage_sensors: true,
            mdns: false,
            mdns_iface: default_mdns_iface(),
        }
    }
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
fn default_certs_dir() -> String {
    "certs".to_string()
}
fn default_mdns_iface() -> String {
    "eth0".to_string()
}
fn default_true() -> bool {
    true
}

impl BootConfig {
    /// Reject configs the daemon can't start on. Fatal at load — a bad
    /// listen address means the daemon can't even serve the page to fix
    /// it — and never re-checked after: the section is immutable while
    /// the daemon runs.
    pub fn validate(&self) -> Result<(), BootError> {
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
        ensure!(
            crate::util::valid_ifname(&self.mdns_iface),
            MdnsIfaceSnafu {
                iface: self.mdns_iface.clone()
            }
        );
        Ok(())
    }
}

#[derive(Debug, Snafu)]
pub enum BootError {
    #[snafu(display("listen address {addr:?} is not an IP address"))]
    ListenAddr { addr: String },

    #[snafu(display("http_port ({http}) and https_port ({https}) must be non-zero and different"))]
    Ports { http: u16, https: u16 },

    #[snafu(display("{iface:?} is not a valid interface name for mdns_iface"))]
    MdnsIface { iface: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unusable_configs() {
        let cases: Vec<(&str, Box<dyn Fn(&mut BootConfig)>)> = vec![
            (
                "listen",
                Box::new(|c: &mut BootConfig| c.listen = "not-an-ip".into()),
            ),
            (
                "same ports",
                Box::new(|c: &mut BootConfig| c.http_port = c.https_port),
            ),
            ("zero port", Box::new(|c: &mut BootConfig| c.http_port = 0)),
            (
                "empty iface",
                Box::new(|c: &mut BootConfig| c.mdns_iface = String::new()),
            ),
            (
                "iface too long",
                Box::new(|c: &mut BootConfig| c.mdns_iface = "e".repeat(16)),
            ),
        ];
        for (name, break_it) in cases {
            let mut config = BootConfig::default();
            break_it(&mut config);
            assert!(config.validate().is_err(), "{name} should be rejected");
        }
        // The shipped defaults must pass, or nothing boots.
        assert!(BootConfig::default().validate().is_ok());
    }
}
