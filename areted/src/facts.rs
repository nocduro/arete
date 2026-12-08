//! Facts: what areted reads from the box itself, not from the config.
//!
//! A reconcile that needs a per-box value takes a desired
//! type built from its config section plus [`Facts`], such as
//! [`DesiredBridge`](crate::converge::bridge::DesiredBridge).
//!
//! Facts are read once at startup. areted starts after arete-ports, so
//! the switch ports exist by then.

use std::path::{Path, PathBuf};

use netlink_arena::types::Mac;
use tracing::{info, warn};

/// What areted reads from the box itself.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Facts {
    /// The bridge's base MAC: the ASIC base MAC on mlxsw hardware, or
    /// the lowest `swp*` port MAC on boxes without an ASIC (such as
    /// QEMU). None when there are no switch ports.
    pub base_mac: Option<Mac>,
}

impl Facts {
    pub fn read() -> Self {
        let base_mac = base_mac_in(Path::new("/sys/class/net"));
        match base_mac {
            Some(mac) => info!("bridge base MAC {mac}"),
            None => warn!("no switch port MAC; the kernel picks the bridge MAC"),
        }
        Self { base_mac }
    }
}

/// Read the bridge's base MAC from `sys_net` (`/sys/class/net`): mlxsw
/// reports the ASIC base MAC as every switch port's `phys_switch_id`;
/// without an ASIC (e.g. QEMU), fall back to the lowest `swp*` MAC.
fn base_mac_in(sys_net: &Path) -> Option<Mac> {
    let ports: Vec<PathBuf> = std::fs::read_dir(sys_net)
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("swp"))
        .map(|e| e.path())
        .collect();
    if let Some(mac) = ports.iter().find_map(|p| {
        let id = std::fs::read_to_string(p.join("phys_switch_id")).ok()?;
        parse_mac_hex(id.trim())
    }) {
        return Some(mac);
    }
    ports
        .iter()
        .filter_map(|p| {
            let addr = std::fs::read_to_string(p.join("address")).ok()?;
            parse_mac_colon(addr.trim())
        })
        .min_by_key(|m| m.0)
}

/// A MAC from 12 hex digits (`phys_switch_id`), such as `"043f7230a500"`.
fn parse_mac_hex(hex: &str) -> Option<Mac> {
    if hex.len() != 12 {
        return None;
    }
    let bytes: Vec<u8> = (0..12)
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    Some(Mac(bytes.try_into().ok()?))
}

/// A colon-separated MAC (`address`), such as `"52:54:00:a1:b2:c4"`.
fn parse_mac_colon(s: &str) -> Option<Mac> {
    let bytes: Vec<u8> = s
        .split(':')
        .map(|part| (part.len() == 2).then(|| u8::from_str_radix(part, 16).ok())?)
        .collect::<Option<_>>()?;
    Some(Mac(bytes.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mac_of_an_sn2410_switch_id() {
        assert_eq!(
            parse_mac_hex("043f7230a500"),
            Some(Mac([0x04, 0x3f, 0x72, 0x30, 0xa5, 0x00]))
        );
    }

    #[test]
    fn parse_mac_rejects_bad_input() {
        for bad in ["", "043f7230a5", "043f7230a50011", "043f7230a5zz"] {
            assert_eq!(parse_mac_hex(bad), None, "{bad}");
        }
        assert_eq!(
            parse_mac_colon("52:54:00:a1:b2:c4"),
            Some(Mac([0x52, 0x54, 0x00, 0xa1, 0xb2, 0xc4]))
        );
        for bad in [
            "",
            "52:54:00:a1:b2",
            "52:54:0:a1:b2:c4",
            "52:54:00:a1:b2:zz",
        ] {
            assert_eq!(parse_mac_colon(bad), None, "{bad}");
        }
    }

    #[test]
    fn base_mac_prefers_phys_switch_id_then_lowest_swp_mac() {
        let dir = std::env::temp_dir().join(format!("areted-facts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("eth0")).unwrap();
        std::fs::create_dir_all(dir.join("swp1")).unwrap();
        std::fs::create_dir_all(dir.join("swp2")).unwrap();
        // eth0 has a lower MAC than swp* and must be ignored.
        std::fs::write(dir.join("eth0/address"), "00:00:00:00:00:01\n").unwrap();
        std::fs::write(dir.join("swp1/address"), "52:54:00:a1:b2:c5\n").unwrap();
        std::fs::write(dir.join("swp2/address"), "52:54:00:a1:b2:c4\n").unwrap();

        assert_eq!(
            base_mac_in(&dir),
            Some(Mac([0x52, 0x54, 0x00, 0xa1, 0xb2, 0xc4]))
        );

        std::fs::write(dir.join("swp1/phys_switch_id"), "043f7230a500\n").unwrap();
        assert_eq!(
            base_mac_in(&dir),
            Some(Mac([0x04, 0x3f, 0x72, 0x30, 0xa5, 0x00]))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
