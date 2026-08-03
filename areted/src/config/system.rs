//! System configuration: the daemon and the OS around it.
//!
//! Distinct from the dataplane section (the switching hardware) and the
//! bootstrap section (settings consumed once at startup — see
//! [`bootstrap`](super::bootstrap)). Every field here acts at runtime:
//! read live from the published snapshot (`users`), or reconciled onto
//! the OS by the system apply (`hostname`).

use std::net::{IpAddr, Ipv4Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use snafu::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserEntry {
    pub username: String,
    pub password_hash: String,
}

/// One management interface areted addresses (through dhcpcd — areted
/// renders /etc/dhcpcd.conf and reloads; dhcpcd owns the addresses).
/// Physical interfaces only until the in-band VLAN work lands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManagementIface {
    pub name: String,
    #[serde(default)]
    pub ipv4: Ipv4Mode,
    #[serde(default)]
    pub ipv6: Ipv6Mode,
    /// Static DNS servers, rendered as dhcpcd's
    /// `static domain_name_servers` — they override lease- and
    /// RA-provided DNS. Empty means lease/RA DNS wins.
    #[serde(default)]
    pub dns: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Ipv4Mode {
    #[default]
    Dhcp,
    Static {
        address: Ipv4Net,
        gateway: Option<Ipv4Addr>,
    },
    None,
}

/// No Dhcpv6 variant on purpose: unwanted (operator decision) and
/// unbenchable in the lab. It can return as a plain variant if that
/// ever changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Ipv6Mode {
    /// dhcpcd processes RAs: SLAAC address, default route, RDNSS.
    #[default]
    Slaac,
    /// Static address; RAs are still processed, so the default route
    /// (and any RDNSS) continue to come from RA — there is no static
    /// v6 gateway, matching the seed's contract.
    Static {
        address: Ipv6Net,
    },
    None,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemConfig {
    /// The box's name, as a single DNS label. Source of truth for
    /// `/etc/hostname`, `/etc/hosts`, the live `sethostname`, and the
    /// mDNS name — all of which used to be set behind the daemon's back
    /// by `arete-apply-config`.
    #[serde(default = "default_hostname")]
    pub hostname: String,
    /// DNS domain the box belongs to, or empty for none. Combined with
    /// `hostname` by [`SystemConfig::fqdn`].
    ///
    /// This used to be the *web* identity (the redirect target and first
    /// TLS SAN) rather than a DNS domain. Those are now derived from
    /// `hostname` + this, so an old config's `"domain": "arete"` yields
    /// the FQDN `arete.arete` in a certificate SAN until it is reseeded —
    /// cosmetic on a self-signed cert, and the redirect no longer depends
    /// on it at all.
    #[serde(default)]
    pub domain: String,
    /// Root's password hash for `/etc/shadow`, in crypt format
    /// (`$6$...`) or a lock marker (`!`, `*`). None leaves root's
    /// entry entirely alone — absent is "not managed", not "locked".
    #[serde(default)]
    pub root_password_hash: Option<String>,
    /// Management addressing, applied by rendering /etc/dhcpcd.conf
    /// and reloading dhcpcd. Empty means hands-off: areted neither
    /// writes nor reloads, and whatever the seed or the shipped
    /// baseline put there governs — so upgrading a box never has
    /// areted seize a file the operator didn't ask it to own.
    #[serde(default)]
    pub management: Vec<ManagementIface>,
    #[serde(default)]
    pub users: Vec<UserEntry>,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            hostname: default_hostname(),
            domain: String::new(),
            root_password_hash: None,
            management: Vec::new(),
            users: Vec::new(),
        }
    }
}

fn default_hostname() -> String {
    "arete".to_string()
}

impl SystemConfig {
    /// Reject configs the daemon can't act on, at load and before every
    /// apply.
    pub fn validate(&self) -> Result<(), SystemError> {
        ensure!(
            valid_hostname(&self.hostname),
            HostnameSnafu {
                hostname: self.hostname.clone()
            }
        );
        ensure!(
            valid_domain(&self.domain),
            DomainSnafu {
                domain: self.domain.clone()
            }
        );
        if let Some(hash) = &self.root_password_hash {
            // A colon or newline would corrupt the shadow line format;
            // requiring a crypt prefix or lock marker catches the
            // likelier mistake of pasting the plaintext password.
            ensure!(
                (hash.starts_with('$') || hash == "!" || hash == "*")
                    && !hash.contains([':', '\n']),
                RootHashSnafu
            );
        }
        let mut seen = std::collections::HashSet::new();
        for m in &self.management {
            ensure!(
                crate::util::valid_ifname(&m.name),
                MgmtIfaceSnafu {
                    name: m.name.clone()
                }
            );
            // Two entries for one interface would render two dhcpcd
            // blocks whose winner is parse-order luck.
            ensure!(
                seen.insert(&m.name),
                DuplicateMgmtIfaceSnafu {
                    name: m.name.clone()
                }
            );
            // ipnet accepts /0, but as an interface address it can
            // only be a typo.
            if let Ipv4Mode::Static { address, .. } = &m.ipv4 {
                ensure!(
                    address.prefix_len() >= 1,
                    MgmtPrefixSnafu {
                        name: m.name.clone()
                    }
                );
            }
            if let Ipv6Mode::Static { address } = &m.ipv6 {
                ensure!(
                    address.prefix_len() >= 1,
                    MgmtPrefixSnafu {
                        name: m.name.clone()
                    }
                );
            }
        }
        ensure!(!self.users.is_empty(), NoUsersSnafu);
        Ok(())
    }

    pub fn find_user(&self, username: &str) -> Option<&UserEntry> {
        self.users.iter().find(|u| u.username == username)
    }

    /// The box's fully-qualified name: `hostname.domain`, or bare
    /// `hostname` when no domain is set.
    ///
    /// This is the web identity — the TLS SAN and the HTTPS redirect
    /// fallback — so it is derived rather than separately configurable.
    /// Two fields that must agree to work is a config you can get wrong.
    pub fn fqdn(&self) -> String {
        if self.domain.is_empty() {
            self.hostname.clone()
        } else {
            format!("{}.{}", self.hostname, self.domain)
        }
    }
}

/// Whether `label` is a usable single DNS label: 1–63 bytes, ASCII
/// alphanumeric plus `-`, and not starting or ending with `-`.
///
/// Deliberately stricter than `/etc/hostname` allows and stricter than
/// the old `arete-config.txt` regex in one respect: no dots. A dot would
/// make `fqdn()` produce a name with the domain in the middle, and the
/// mDNS responder only ever answers for the first label anyway — so an
/// FQDN here is a config whose parts silently disagree.
fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// Shared with the settings form, so the field-level error and the
/// commit-level rejection can never disagree.
pub(crate) fn valid_hostname(hostname: &str) -> bool {
    valid_label(hostname)
}

/// Whether `domain` is a usable DNS domain: empty (none), or dot-joined
/// labels within the 253-byte name limit. Shared with the settings form.
pub(crate) fn valid_domain(domain: &str) -> bool {
    domain.is_empty() || (domain.len() <= 253 && domain.split('.').all(valid_label))
}

#[derive(Debug, Snafu)]
pub enum SystemError {
    #[snafu(display(
        "hostname {hostname:?} is not a single DNS label \
         (1-63 characters of a-z, 0-9 and -, not starting or ending with -)"
    ))]
    Hostname { hostname: String },

    #[snafu(display("domain {domain:?} is not a valid DNS domain"))]
    Domain { domain: String },

    #[snafu(display(
        "root_password_hash must be a crypt hash ($6$...) or a lock marker (! or *), \
         not a plaintext password"
    ))]
    RootHash,

    #[snafu(display("{name:?} is not a valid interface name for management"))]
    MgmtIface { name: String },

    #[snafu(display("management interface {name:?} is configured twice"))]
    DuplicateMgmtIface { name: String },

    #[snafu(display("management interface {name:?} has a /0 prefix"))]
    MgmtPrefix { name: String },

    #[snafu(display("at least one user must be configured, or nobody can log in"))]
    NoUsers,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eth(name: &str) -> ManagementIface {
        ManagementIface {
            name: name.into(),
            ipv4: Ipv4Mode::default(),
            ipv6: Ipv6Mode::default(),
            dns: Vec::new(),
        }
    }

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
            ("no users", Box::new(|c: &mut SystemConfig| c.users.clear())),
            (
                "empty hostname",
                Box::new(|c: &mut SystemConfig| c.hostname = String::new()),
            ),
            (
                "hostname too long",
                Box::new(|c: &mut SystemConfig| c.hostname = "a".repeat(64)),
            ),
            (
                "hostname with underscore",
                Box::new(|c: &mut SystemConfig| c.hostname = "leaf_01".into()),
            ),
            // An FQDN here would put the domain in the middle of fqdn()
            // and be truncated to its first label by the mDNS responder.
            (
                "hostname with a dot",
                Box::new(|c: &mut SystemConfig| c.hostname = "leaf-01.example.net".into()),
            ),
            (
                "hostname leading dash",
                Box::new(|c: &mut SystemConfig| c.hostname = "-leaf".into()),
            ),
            (
                "hostname trailing dash",
                Box::new(|c: &mut SystemConfig| c.hostname = "leaf-".into()),
            ),
            (
                "domain with an empty label",
                Box::new(|c: &mut SystemConfig| c.domain = "example..net".into()),
            ),
            (
                "domain with a trailing dot",
                Box::new(|c: &mut SystemConfig| c.domain = "example.net.".into()),
            ),
            // The mistake this rule exists for: a plaintext password
            // where the hash belongs would lock root out silently.
            (
                "plaintext root password",
                Box::new(|c: &mut SystemConfig| c.root_password_hash = Some("hunter2".into())),
            ),
            (
                "root hash with a colon",
                Box::new(|c: &mut SystemConfig| {
                    c.root_password_hash = Some("$6$a:b".into());
                }),
            ),
            (
                "empty root hash",
                Box::new(|c: &mut SystemConfig| c.root_password_hash = Some(String::new())),
            ),
            (
                "management iface with an invalid name",
                Box::new(|c: &mut SystemConfig| {
                    c.management = vec![eth("this-name-is-too-long")];
                }),
            ),
            (
                "management iface configured twice",
                Box::new(|c: &mut SystemConfig| c.management = vec![eth("eth0"), eth("eth0")]),
            ),
            // ipnet parses /0, but as an interface address it can only
            // be a typo.
            (
                "management static v4 with /0",
                Box::new(|c: &mut SystemConfig| {
                    let mut m = eth("eth0");
                    m.ipv4 = Ipv4Mode::Static {
                        address: "10.0.0.2/0".parse().unwrap(),
                        gateway: None,
                    };
                    c.management = vec![m];
                }),
            ),
        ];
        for (name, break_it) in cases {
            let mut config = valid();
            break_it(&mut config);
            assert!(config.validate().is_err(), "{name} should be rejected");
        }
        assert!(valid().validate().is_ok());
    }

    /// The empty domain is the shipped default, so it must be accepted —
    /// and the defaults as a whole must pass, or nothing boots.
    #[test]
    fn accepts_a_bare_hostname_with_no_domain() {
        let config = valid();
        assert_eq!(config.domain, "");
        assert!(config.validate().is_ok());
        assert_eq!(config.fqdn(), "arete");
    }

    #[test]
    fn accepts_crypt_hashes_and_lock_markers_for_root() {
        for hash in ["$6$rounds=5000$salt$digest", "$6$s$d", "!", "*"] {
            let mut config = valid();
            config.root_password_hash = Some(hash.into());
            assert!(config.validate().is_ok(), "{hash} should be accepted");
        }
    }

    #[test]
    fn fqdn_joins_hostname_and_domain() {
        let mut config = valid();
        config.hostname = "leaf-01".into();
        config.domain = "example.net".into();
        assert!(config.validate().is_ok());
        assert_eq!(config.fqdn(), "leaf-01.example.net");
    }
}
