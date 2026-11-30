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

use super::BRIDGE_NAME;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserEntry {
    pub username: String,
    pub password_hash: String,
}

/// The name of the tagged in-band link for `vid`: `bridge.<vid>`.
pub fn inband_link_name(vid: u16) -> String {
    format!("{BRIDGE_NAME}.{vid}")
}

/// The vid of an in-band link name areted could have created, or None
/// for any other name. A link is areted's to replace and delete
/// exactly when its name parses here: a valid vid in canonical form —
/// the round trip through [`inband_link_name`] rejects `bridge.0100`
/// and `bridge.+100`, which the `u16` parse alone would accept.
/// `bridge.9999` or `bridge.1` can only be hand-made — no config
/// produces them — so they are foreign and never touched.
pub fn parse_inband_link_name(name: &str) -> Option<u16> {
    let vid: u16 = name
        .strip_prefix(BRIDGE_NAME)?
        .strip_prefix('.')?
        .parse()
        .ok()?;
    ((2..=crate::vlan::VLAN_MAX).contains(&vid) && name == inband_link_name(vid)).then_some(vid)
}

/// Management addressing (through dhcpcd — areted renders
/// /etc/dhcpcd.conf and reloads; dhcpcd owns the addresses). At most
/// two interfaces exist by construction: the physical out-of-band port
/// and the in-band path over the dataplane bridge. Both `None` means
/// hands-off — areted neither writes dhcpcd.conf nor touches links, and
/// whatever the seed or the shipped baseline put there governs, so
/// upgrading a box never has areted seize a file the operator didn't
/// ask it to own.
/// `deny_unknown_fields` because a typo'd slot key would otherwise
/// parse silently to an *empty* Management — and empty means hands-off,
/// which on an in-band box would read as "tear the management link
/// down". The two slot keys are the one place a typo turns into a
/// teardown instead of a parse error, so they parse strictly.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Management {
    /// The out-of-band port (`eth0` on the SN2410; the seed's
    /// MGMT_IFACE can name another). Must be a plain physical
    /// interface that already exists — areted only addresses it.
    #[serde(default)]
    pub oob: Option<OobIface>,
    #[serde(default)]
    pub inband: Option<Inband>,
}

impl Management {
    pub fn is_empty(&self) -> bool {
        self.oob.is_none() && self.inband.is_none()
    }

    /// The interfaces dhcpcd manages, as (link name, addressing) —
    /// oob first, deterministically.
    pub fn interfaces(&self) -> Vec<(String, &Addressing)> {
        self.oob
            .iter()
            .map(|o| (o.name.clone(), &o.addressing))
            .chain(self.inband.iter().map(|i| (i.link_name(), i.addressing())))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OobIface {
    pub name: String,
    #[serde(flatten)]
    pub addressing: Addressing,
}

/// In-band management, over the dataplane bridge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Inband {
    /// The untagged/default vlan: dhcpcd runs on the bridge device
    /// itself. No link is created — the kernel already delivers
    /// untagged traffic to the bridge.
    Native(Addressing),
    /// A tagged vlan: areted creates `bridge.<vid>` and owns it.
    Vlan {
        /// 802.1Q vid on the bridge. 2-4094: vid 1 is the kernel's
        /// default_pvid and is never areted's to manage — the
        /// untagged case is `Native`.
        vid: u16,
        #[serde(flatten)]
        addressing: Addressing,
    },
}

impl Inband {
    pub fn addressing(&self) -> &Addressing {
        match self {
            Inband::Native(addressing) => addressing,
            Inband::Vlan { addressing, .. } => addressing,
        }
    }

    /// The interface dhcpcd manages for this mode.
    pub fn link_name(&self) -> String {
        match self {
            Inband::Native(_) => BRIDGE_NAME.to_string(),
            Inband::Vlan { vid, .. } => inband_link_name(*vid),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Addressing {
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
    /// Public keys for root's `/root/.ssh/authorized_keys`, one per
    /// entry. Empty leaves the file alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_authorized_keys: Vec<String>,
    /// Management addressing, applied by rendering /etc/dhcpcd.conf
    /// and reloading dhcpcd. See [`Management`] for the both-slots-
    /// `None` hands-off rule.
    #[serde(default)]
    pub management: Management,
    #[serde(default)]
    pub users: Vec<UserEntry>,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            hostname: default_hostname(),
            domain: String::new(),
            root_password_hash: None,
            ssh_authorized_keys: Vec::new(),
            management: Management::default(),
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
            ensure!(valid_root_hash(hash), RootHashSnafu);
        }
        for key in &self.ssh_authorized_keys {
            ensure!(valid_ssh_key(key), SshKeySnafu { key: key.clone() });
        }
        if let Some(oob) = &self.management.oob {
            ensure!(
                crate::util::valid_ifname(&oob.name),
                MgmtIfaceSnafu {
                    name: oob.name.clone()
                }
            );
            // The bridge and every name in-band could create are the
            // in-band path, reserved even when no in-band is
            // configured: enabling it later must never collide.
            ensure!(
                oob.name != BRIDGE_NAME && parse_inband_link_name(&oob.name).is_none(),
                OobNameReservedSnafu {
                    name: oob.name.clone()
                }
            );
            validate_addressing(&oob.name, &oob.addressing)?;
        }
        if let Some(inband) = &self.management.inband {
            if let Inband::Vlan { vid, .. } = inband {
                // vid 1 is never areted's to manage (the `vid` field
                // doc); untagged management is `Native`.
                ensure!(
                    (2..=crate::vlan::VLAN_MAX).contains(vid),
                    VlanVidSnafu { vid: *vid }
                );
            }
            validate_addressing(&inband.link_name(), inband.addressing())?;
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

/// Check a slot's static addresses: prefix lengths must be at least 1.
/// ipnet accepts /0, but as an interface address it can only be a typo.
fn validate_addressing(name: &str, addressing: &Addressing) -> Result<(), SystemError> {
    if let Ipv4Mode::Static { address, .. } = &addressing.ipv4 {
        ensure!(
            address.prefix_len() >= 1,
            MgmtPrefixSnafu {
                name: name.to_string()
            }
        );
    }
    if let Ipv6Mode::Static { address } = &addressing.ipv6 {
        ensure!(
            address.prefix_len() >= 1,
            MgmtPrefixSnafu {
                name: name.to_string()
            }
        );
    }
    Ok(())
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

/// Whether `hash` can be root's password field in /etc/shadow: a crypt
/// hash (`$...`) or a lock marker (`!` or `*`).
pub(crate) fn valid_root_hash(hash: &str) -> bool {
    // A colon or newline would corrupt the shadow line format;
    // requiring a crypt prefix or lock marker catches the likelier
    // mistake of pasting the plaintext password.
    (hash.starts_with('$') || hash == "!" || hash == "*") && !hash.contains([':', '\n'])
}

/// Whether `key` is one non-empty authorized_keys line.
pub(crate) fn valid_ssh_key(key: &str) -> bool {
    !key.trim().is_empty() && !key.contains(['\n', '\r'])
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

    #[snafu(display("ssh authorized key {key:?} must be one non-empty line"))]
    SshKey { key: String },

    #[snafu(display("{name:?} is not a valid interface name for management"))]
    MgmtIface { name: String },

    #[snafu(display(
        "management interface name {name:?} is reserved for in-band management \
         (the bridge and its vlan links)"
    ))]
    OobNameReserved { name: String },

    #[snafu(display(
        "in-band management vid {vid} is outside 2-4094 \
         (for the untagged default vlan, use native in-band management)"
    ))]
    VlanVid { vid: u16 },

    #[snafu(display("management interface {name:?} has a /0 prefix"))]
    MgmtPrefix { name: String },

    #[snafu(display("at least one user must be configured, or nobody can log in"))]
    NoUsers,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oob(name: &str) -> Option<OobIface> {
        Some(OobIface {
            name: name.into(),
            addressing: Addressing::default(),
        })
    }

    fn inband(vid: u16) -> Option<Inband> {
        Some(Inband::Vlan {
            vid,
            addressing: Addressing::default(),
        })
    }

    fn native() -> Option<Inband> {
        Some(Inband::Native(Addressing::default()))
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
    fn ssh_authorized_keys_must_be_single_lines() {
        let mut config = valid();
        config.ssh_authorized_keys = vec!["ssh-ed25519 AAAA a@b".into()];
        assert!(config.validate().is_ok());
        config.ssh_authorized_keys = vec!["ssh-ed25519 AAAA a@b\nssh-rsa BBBB".into()];
        assert!(config.validate().is_err());
        config.ssh_authorized_keys = vec!["  ".into()];
        assert!(config.validate().is_err());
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
                "oob iface with an invalid name",
                Box::new(|c: &mut SystemConfig| {
                    c.management.oob = oob("this-name-is-too-long");
                }),
            ),
            // The bridge and its vlan namespace are the in-band path,
            // reserved even when no in-band is configured yet.
            (
                "oob iface named as the bridge",
                Box::new(|c: &mut SystemConfig| c.management.oob = oob(BRIDGE_NAME)),
            ),
            (
                "oob iface in the in-band vlan namespace",
                Box::new(|c: &mut SystemConfig| c.management.oob = oob("bridge.100")),
            ),
            (
                "oob static v4 with /0",
                Box::new(|c: &mut SystemConfig| {
                    let mut m = oob("eth0").unwrap();
                    m.addressing.ipv4 = Ipv4Mode::Static {
                        address: "10.0.0.2/0".parse().unwrap(),
                        gateway: None,
                    };
                    c.management.oob = Some(m);
                }),
            ),
            (
                "inband static v6 with /0",
                Box::new(|c: &mut SystemConfig| {
                    c.management.inband = Some(Inband::Vlan {
                        vid: 40,
                        addressing: Addressing {
                            ipv6: Ipv6Mode::Static {
                                address: "2001:db8::2/0".parse().unwrap(),
                            },
                            ..Addressing::default()
                        },
                    });
                }),
            ),
            (
                "inband vid 0",
                Box::new(|c: &mut SystemConfig| c.management.inband = inband(0)),
            ),
            // vid 1 is not areted's to own (the `Inband::Vlan` vid
            // field doc).
            (
                "inband vid 1",
                Box::new(|c: &mut SystemConfig| c.management.inband = inband(1)),
            ),
            (
                "inband vid 4095",
                Box::new(|c: &mut SystemConfig| c.management.inband = inband(4095)),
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

    /// The real shapes: OOB only, tagged in-band, native in-band, and
    /// OOB + in-band together. `interfaces()` is the render order, oob
    /// first, and the in-band interface name is derived from the mode.
    #[test]
    fn accepts_the_management_shapes() {
        for (o, i) in [
            (oob("eth0"), None),
            (None, inband(40)),
            (None, native()),
            (oob("eth0"), inband(40)),
            (oob("eth0"), native()),
        ] {
            let mut config = valid();
            config.management = Management {
                oob: o.clone(),
                inband: i.clone(),
            };
            assert!(
                config.validate().is_ok(),
                "oob={o:?} inband={i:?} should be accepted"
            );
        }

        let tagged = Management {
            oob: oob("eth0"),
            inband: inband(40),
        };
        let names: Vec<String> = tagged
            .interfaces()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, vec!["eth0", "bridge.40"]);

        let untagged = Management {
            oob: None,
            inband: native(),
        };
        let names: Vec<String> = untagged
            .interfaces()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, vec![BRIDGE_NAME]);

        assert!(!tagged.is_empty());
        assert!(Management::default().is_empty());
    }

    /// Pins the strict slot keys on [`Management`]: an unknown slot
    /// key is a parse error, not an empty (= hands-off) management.
    #[test]
    fn management_rejects_unknown_slot_keys() {
        for bad in [
            r#"{"inbnad": {"vlan": {"vid": 40}}}"#,
            r#"{"oob ": {"name": "eth0"}}"#,
        ] {
            assert!(
                serde_json::from_str::<Management>(bad).is_err(),
                "{bad} must not parse"
            );
        }
        let ok: Management = serde_json::from_str(r#"{"inband": {"vlan": {"vid": 40}}}"#).unwrap();
        assert!(matches!(ok.inband, Some(Inband::Vlan { vid: 40, .. })));
    }

    /// The ownership pattern: exactly `bridge.<digits>`, nothing else.
    #[test]
    fn inband_namespace_is_bridge_dot_digits() {
        for (ours, vid) in [("bridge.2", 2), ("bridge.40", 40), ("bridge.4094", 4094)] {
            assert_eq!(parse_inband_link_name(ours), Some(vid), "{ours}");
        }
        // Names no config can produce are foreign, not ours to delete:
        // out-of-range vids, non-canonical spellings of valid ones, and
        // everything else.
        for foreign in [
            "bridge",
            "bridge.",
            "bridge.x",
            "bridge.4a",
            "bridge.1",
            "bridge.4095",
            "bridge.9999",
            "bridge.0100",
            "bridge.+100",
            "eth0.100",
            "mgmt",
        ] {
            assert_eq!(parse_inband_link_name(foreign), None, "{foreign}");
        }
        assert_eq!(inband_link_name(40), "bridge.40");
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
