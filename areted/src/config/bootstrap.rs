//! Startup-only configuration (listeners, TLS, mDNS, manage gates).
//! Immutable at runtime — changes require editing `config.json` and
//! restarting `areted` so an apply and its rollback always share the
//! same manage gates.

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
    /// Allow mutating kernel network state (off by default for dev machines).
    #[serde(default)]
    pub manage_dataplane: bool,
    /// Allow mutating OS state outside config.json (off by default for dev machines).
    #[serde(default)]
    pub manage_system: bool,
    /// Instantiate extra platform i2c sensors on DMI-matched Mellanox/NVIDIA hardware.
    #[serde(default = "default_true")]
    pub manage_sensors: bool,
    /// Run the built-in mDNS/DNS-SD responder on `mdns_iface`.
    #[serde(default)]
    pub mdns: bool,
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
