//! IPv6 sysctl control on network links.
//!
//! A link has IPv6 enabled if and only if it carries management with
//! IPv6 configured (`slaac` or `static`). Every other link — switch
//! ports, an unmanaged bridge, and management links with `ipv6: none` —
//! has `disable_ipv6 = 1` so no link-local or RA-learned global address
//! is ever present.
//!
//! IPv6 is switched through `/proc/sys/net/ipv6/conf/<link>/*`: netlink
//! reports `disable_ipv6` in link dumps but refuses to set it. Writing
//! `disable_ipv6 = 1` removes the link's addresses at once. When turning
//! IPv6 on, `accept_ra` and `autoconf` are written to `0` first so the
//! kernel never acts on a router advertisement ahead of dhcpcd.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use snafu::prelude::*;

#[derive(Debug, Snafu)]
#[snafu(display("Failed to access {}", path.display()))]
pub struct Ipv6Error {
    source: std::io::Error,
    path: PathBuf,
}

/// Observed IPv6 sysctl state of one link under `/proc/sys/net/ipv6/conf/<link>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkIpv6 {
    /// `disable_ipv6 == 0`.
    pub enabled: bool,
    /// `accept_ra != 0`.
    pub accept_ra: bool,
    /// `autoconf != 0`.
    pub autoconf: bool,
}

impl LinkIpv6 {
    /// Whether this link's sysctls already match the desired IPv6 state.
    /// When enabled, kernel RA/autoconf must be off so dhcpcd owns them;
    /// when disabled, `disable_ipv6 = 1` alone is sufficient.
    pub fn matches(self, enabled: bool) -> bool {
        if enabled {
            self.enabled && !self.accept_ra && !self.autoconf
        } else {
            !self.enabled
        }
    }
}

/// Disable IPv6 on the live link `name`.
pub fn disable(name: &str) -> Result<(), Ipv6Error> {
    configure_link(Path::new("/"), name, false)
}

/// Configure IPv6 sysctls for `name` under `root`.
///
/// When enabling, writes `accept_ra = 0` and `autoconf = 0` before
/// `disable_ipv6 = 0` so the kernel never accepts an RA before dhcpcd
/// starts on the link.
pub fn configure_link(root: &Path, name: &str, enabled: bool) -> Result<(), Ipv6Error> {
    let dir = conf_dir(root, name);
    if enabled {
        write_sysctl(&dir.join("accept_ra"), "0")?;
        write_sysctl(&dir.join("autoconf"), "0")?;
        write_sysctl(&dir.join("disable_ipv6"), "0")?;
    } else {
        write_sysctl(&dir.join("disable_ipv6"), "1")?;
    }
    Ok(())
}

/// Read the IPv6 sysctl state of every non-switchport link under
/// `<root>/proc/sys/net/ipv6/conf`. Returns an empty map if the proc
/// directory does not exist (scratch roots in file-only unit tests).
pub fn read_all(root: &Path) -> Result<BTreeMap<String, LinkIpv6>, Ipv6Error> {
    let base = root.join("proc/sys/net/ipv6/conf");
    let entries = match std::fs::read_dir(&base) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(source) => return Err(Ipv6Error { source, path: base }),
    };

    let mut out = BTreeMap::new();
    for entry in entries {
        let entry = entry.context(Ipv6Snafu { path: base.clone() })?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if matches!(name.as_str(), "all" | "default" | "lo") || name.starts_with("swp") {
            continue;
        }
        if let Some(state) = read_link(root, &name)? {
            out.insert(name, state);
        }
    }
    Ok(out)
}

/// Read one link's IPv6 sysctls under `root`, or `None` if absent.
fn read_link(root: &Path, name: &str) -> Result<Option<LinkIpv6>, Ipv6Error> {
    let dir = conf_dir(root, name);
    let Some(disabled) = read_flag(&dir.join("disable_ipv6"))? else {
        return Ok(None);
    };
    let accept_ra = read_flag(&dir.join("accept_ra"))?.unwrap_or(false);
    let autoconf = read_flag(&dir.join("autoconf"))?.unwrap_or(false);
    Ok(Some(LinkIpv6 {
        enabled: !disabled,
        accept_ra,
        autoconf,
    }))
}

fn conf_dir(root: &Path, name: &str) -> PathBuf {
    root.join("proc/sys/net/ipv6/conf").join(name)
}

fn write_sysctl(path: &Path, value: &str) -> Result<(), Ipv6Error> {
    std::fs::write(path, value).context(Ipv6Snafu {
        path: path.to_owned(),
    })
}

fn read_flag(path: &Path) -> Result<Option<bool>, Ipv6Error> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s.trim() != "0")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Ipv6Error {
            source,
            path: path.to_owned(),
        }),
    }
}
