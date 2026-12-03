//! Facts: what areted reads from the box itself, not from the config.
//!
//! A reconcile that needs a per-box value takes a desired
//! type built from its config section plus [`Facts`], such as
//! [`DesiredBridge`](crate::converge::bridge::DesiredBridge).
//!
//! Facts are read once at startup. areted starts after arete-ports, so
//! the switch ports exist by then.

use netlink_arena::types::Mac;
use tracing::{info, warn};

/// What areted reads from the box itself.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Facts {
    /// The ASIC base MAC. None on a box without switch ports.
    pub base_mac: Option<Mac>,
}

impl Facts {
    pub fn read() -> Self {
        let base_mac = asic_base_mac();
        match base_mac {
            Some(mac) => info!("ASIC base MAC {mac}"),
            None => warn!("no ASIC base MAC; the kernel picks the bridge MAC"),
        }
        Self { base_mac }
    }
}

/// The ASIC base MAC: mlxsw reports it as every switch port's
/// phys_switch_id.
fn asic_base_mac() -> Option<Mac> {
    let id = std::fs::read_dir("/sys/class/net")
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("swp"))
        .find_map(|e| std::fs::read_to_string(e.path().join("phys_switch_id")).ok())?;
    parse_mac(id.trim())
}

/// A MAC from 12 hex digits, such as "043f7230a500".
fn parse_mac(hex: &str) -> Option<Mac> {
    let bytes: Vec<u8> = (0..12)
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    (hex.len() == 12).then(|| Mac(bytes.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mac_of_an_sn2410_switch_id() {
        assert_eq!(
            parse_mac("043f7230a500"),
            Some(Mac([0x04, 0x3f, 0x72, 0x30, 0xa5, 0x00]))
        );
    }

    #[test]
    fn parse_mac_rejects_bad_input() {
        assert_eq!(parse_mac(""), None);
        assert_eq!(parse_mac("043f7230a5"), None);
        assert_eq!(parse_mac("043f7230a50011"), None);
        assert_eq!(parse_mac("043f7230a5zz"), None);
    }
}
