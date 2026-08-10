//! Config and scratch-root builders shared by the test modules under
//! `system/`. Not a test module itself: the submodules' `mod tests` all
//! need the same handful of shapes, and duplicating them is how the
//! copies drift apart.

use std::path::PathBuf;

use crate::config::system::{
    Addressing, Inband, Ipv4Mode, Ipv6Mode, OobIface, SystemConfig, UserEntry,
};

use super::{SystemFiles, SystemOp};

pub(super) fn config(hostname: &str, domain: &str) -> SystemConfig {
    SystemConfig {
        hostname: hostname.into(),
        domain: domain.into(),
        users: vec![UserEntry {
            username: "admin".into(),
            password_hash: "x".into(),
        }],
        ..SystemConfig::default()
    }
}

pub(super) fn op_labels(ops: &[SystemOp]) -> Vec<&'static str> {
    ops.iter().map(SystemOp::label).collect()
}

/// A scratch root with the directories the apply writes into, so the
/// live-hostname write lands somewhere assertable instead of being
/// skipped in tests.
pub(super) fn scratch(tag: &str) -> SystemFiles {
    let root: PathBuf =
        std::env::temp_dir().join(format!("areted-sysapply-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
    SystemFiles::under(root)
}

pub(super) fn cleanup(files: &SystemFiles) {
    let _ = std::fs::remove_dir_all(&files.root);
}

pub(super) fn addressing(ipv4: Ipv4Mode, ipv6: Ipv6Mode, dns: &[&str]) -> Addressing {
    Addressing {
        ipv4,
        ipv6,
        dns: dns.iter().map(|d| d.parse().unwrap()).collect(),
    }
}

pub(super) fn oob(name: &str, a: Addressing) -> Option<OobIface> {
    Some(OobIface {
        name: name.into(),
        addressing: a,
    })
}

/// The default OOB shape: DHCP + SLAAC, DNS from lease/RA.
pub(super) fn oob_dhcp(name: &str) -> Option<OobIface> {
    oob(name, Addressing::default())
}

pub(super) fn inband(vid: u16) -> Option<Inband> {
    Some(Inband::Vlan {
        vid,
        addressing: Addressing::default(),
    })
}

pub(super) fn native() -> Option<Inband> {
    Some(Inband::Native(Addressing::default()))
}
