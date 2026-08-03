//! System configuration: the daemon and the OS around it.
//!
//! Distinct from the dataplane section (the switching hardware) and the
//! bootstrap section (settings consumed once at startup — see
//! [`bootstrap`](super::bootstrap)). Every field here acts at runtime:
//! read live from the published snapshot (`users`), or reconciled onto
//! the OS by the system apply (`hostname`).

use serde::{Deserialize, Serialize};
use snafu::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserEntry {
    pub username: String,
    pub password_hash: String,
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
    #[serde(default)]
    pub users: Vec<UserEntry>,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            hostname: default_hostname(),
            domain: String::new(),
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

fn valid_hostname(hostname: &str) -> bool {
    valid_label(hostname)
}

/// Whether `domain` is a usable DNS domain: empty (none), or dot-joined
/// labels within the 253-byte name limit.
fn valid_domain(domain: &str) -> bool {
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
    fn fqdn_joins_hostname_and_domain() {
        let mut config = valid();
        config.hostname = "leaf-01".into();
        config.domain = "example.net".into();
        assert!(config.validate().is_ok());
        assert_eq!(config.fqdn(), "leaf-01.example.net");
    }
}
