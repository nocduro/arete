//! First-boot seed: translate `arete-config.txt` into `config.json`.
//!
//! The Rust replacement for the old `arete-apply-config` shell script.
//! Runs from the `arete-firstboot` service before hostname, networking
//! and dhcpcd, so a config file dropped on the config partition takes
//! effect the same boot. The flow:
//!
//! 1. parse the seed file (tolerantly — it is hand-typed on a laptop);
//! 2. merge it into `config.json`, carrying every unmodelled field
//!    through verbatim;
//! 3. converge `/etc` by calling the daemon's own system apply — the
//!    seed is an early invocation of [`crate::api::system::apply_all`],
//!    not a second implementation of it;
//! 4. render `/etc/dhcpcd.conf` for non-default management addressing
//!    (interim: these keys move into the config model when management
//!    addressing lands there);
//! 5. append SSH keys, rename the seed to `.applied` with secrets
//!    redacted.
//!
//! Failure philosophy: only config.json trouble is fatal (an
//! unparseable file is never overwritten, and no `.applied` rename
//! happens so the seed retries next boot). Everything after the merge
//! degrades to a warning — areted's own boot reapply converges `/etc`
//! from the merged config anyway, so the daemon is the retry.

use std::path::PathBuf;

use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Argon2, PasswordHasher};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha_crypt::{Sha512Params, sha512_simple};
use snafu::prelude::*;

use crate::api::system::SystemFiles;
use crate::config::Config;
use crate::config::system::{valid_domain, valid_hostname};
use crate::persist::{atomic_write, atomic_write_private};

/// The web account PASSWORD= provisions, matching the shipped default
/// config and the login page's suggestion.
const WEB_USER: &str = "admin";

/// Where the seed reads and writes. `root` is `/` in production; tests
/// point it at a scratch directory — the same seam [`SystemFiles`] has.
pub struct SeedPaths {
    root: PathBuf,
}

impl SeedPaths {
    pub fn live() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    pub fn under(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn seed_file(&self) -> PathBuf {
        self.path("mnt/config/arete-config.txt")
    }

    fn applied_file(&self) -> PathBuf {
        self.path("mnt/config/arete-config.txt.applied")
    }

    pub fn log_file(&self) -> PathBuf {
        self.path("mnt/config/arete-firstboot.log")
    }

    fn config_json(&self) -> PathBuf {
        self.path("etc/areted/config.json")
    }

    fn dhcpcd_conf(&self) -> PathBuf {
        self.path("etc/dhcpcd.conf")
    }

    fn ssh_dir(&self) -> PathBuf {
        self.path("root/.ssh")
    }

    fn authorized_keys(&self) -> PathBuf {
        self.path("root/.ssh/authorized_keys")
    }

    /// The MAC the fallback hostname derives from — eth0, matching the
    /// ONIE installer's derivation, whatever MGMT_IFACE says.
    fn eth0_mac(&self) -> PathBuf {
        self.path("sys/class/net/eth0/address")
    }

    fn system_files(&self) -> SystemFiles {
        SystemFiles::under(&self.root)
    }
}

/// A parsed seed file. Every field is optional: absent means "leave
/// the current value alone", never "reset to default".
#[derive(Debug, Default, PartialEq)]
pub struct Seed {
    pub hostname: Option<String>,
    pub domain: Option<String>,
    pub password: Option<String>,
    pub root_password_hash: Option<String>,
    pub ssh_keys: Vec<String>,
    pub mgmt_iface: Option<String>,
    pub mgmt_ip: Option<String>,
    pub mgmt_gateway: Option<String>,
    pub mgmt_ip6: Option<String>,
    pub mgmt_gateway6: Option<String>,
    pub dns: Vec<String>,
}

impl Seed {
    fn wants_dhcpcd_conf(&self) -> bool {
        self.mgmt_ip.is_some()
            || self.mgmt_ip6.is_some()
            || !self.dns.is_empty()
            || self.mgmt_iface.as_deref().is_some_and(|i| i != "eth0")
    }
}

/// Parse the seed text, collecting warnings instead of failing: the
/// file is typed by hand, often on a Windows machine, and one bad line
/// must not discard the good ones.
pub fn parse(text: &str) -> (Seed, Vec<String>) {
    let mut seed = Seed::default();
    let mut warnings = Vec::new();

    // Reassignment of a single-valued key is legal (the installer
    // appends a derived HOSTNAME only when none is present) but worth
    // a note when it happens, since last-wins can surprise.
    fn set(slot: &mut Option<String>, key: &str, value: String, warnings: &mut Vec<String>) {
        if slot.is_some() {
            warnings.push(format!("{key} given more than once; the last value wins"));
        }
        *slot = Some(value);
    }

    for raw in text.lines() {
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            warnings.push(format!("ignoring line without '=': {line:?}"));
            continue;
        };
        let (key, value) = (key.trim().to_uppercase(), value.trim());

        match key.as_str() {
            "HOSTNAME" => {
                let value = value.to_ascii_lowercase();
                if valid_hostname(&value) {
                    set(&mut seed.hostname, &key, value, &mut warnings);
                } else if let Some((label, dom)) = value.split_once('.')
                    && valid_hostname(label)
                    && valid_domain(dom)
                {
                    // An FQDN splits into the two fields the config
                    // model actually has, instead of being rejected.
                    warnings.push(format!(
                        "HOSTNAME {value:?} split into hostname {label:?} and domain {dom:?}"
                    ));
                    set(&mut seed.hostname, &key, label.to_string(), &mut warnings);
                    seed.domain = Some(dom.to_string());
                } else {
                    warnings.push(format!("invalid HOSTNAME {value:?} — keeping current"));
                }
            }
            "DOMAIN" => {
                let value = value.to_ascii_lowercase();
                if valid_domain(&value) {
                    set(&mut seed.domain, &key, value, &mut warnings);
                } else {
                    warnings.push(format!("invalid DOMAIN {value:?} — keeping current"));
                }
            }
            "PASSWORD" => {
                if value.is_empty() {
                    warnings.push("empty PASSWORD ignored".into());
                } else {
                    set(&mut seed.password, &key, value.to_string(), &mut warnings);
                }
            }
            "ROOT_PASSWORD_HASH" => {
                let plausible = (value.starts_with('$') || value == "!" || value == "*")
                    && !value.contains(':');
                if plausible {
                    set(
                        &mut seed.root_password_hash,
                        &key,
                        value.to_string(),
                        &mut warnings,
                    );
                } else {
                    warnings.push(
                        "ROOT_PASSWORD_HASH does not look like a crypt hash — ignored".into(),
                    );
                }
            }
            "SSH_AUTHORIZED_KEY" => seed.ssh_keys.push(value.to_string()),
            "MGMT_IFACE" => {
                if crate::util::valid_ifname(value) {
                    set(&mut seed.mgmt_iface, &key, value.to_string(), &mut warnings);
                } else {
                    warnings.push(format!("invalid MGMT_IFACE {value:?} — using eth0"));
                }
            }
            "MGMT_IP" => {
                if valid_cidr::<std::net::Ipv4Addr>(value, 32) {
                    set(&mut seed.mgmt_ip, &key, value.to_string(), &mut warnings);
                } else {
                    warnings.push(format!(
                        "MGMT_IP {value:?} is not addr/prefix (e.g. 10.0.0.2/24) — using DHCP"
                    ));
                }
            }
            "MGMT_GATEWAY" => {
                if value.parse::<std::net::Ipv4Addr>().is_ok() {
                    set(
                        &mut seed.mgmt_gateway,
                        &key,
                        value.to_string(),
                        &mut warnings,
                    );
                } else {
                    warnings.push(format!("invalid MGMT_GATEWAY {value:?} — ignored"));
                }
            }
            "MGMT_IP6" => {
                if valid_cidr::<std::net::Ipv6Addr>(value, 128) {
                    set(&mut seed.mgmt_ip6, &key, value.to_string(), &mut warnings);
                } else {
                    warnings.push(format!(
                        "MGMT_IP6 {value:?} is not addr/prefix (e.g. 2001:db8::2/64) — using SLAAC"
                    ));
                }
            }
            "MGMT_GATEWAY6" => {
                set(
                    &mut seed.mgmt_gateway6,
                    &key,
                    value.to_string(),
                    &mut warnings,
                );
            }
            "DNS" => {
                if value.parse::<std::net::IpAddr>().is_ok() {
                    seed.dns.push(value.to_string());
                } else {
                    warnings.push(format!("invalid DNS server {value:?} — ignored"));
                }
            }
            _ => warnings.push(format!("unknown key {key:?} — ignored")),
        }
    }
    (seed, warnings)
}

fn valid_cidr<A: std::str::FromStr>(s: &str, max_prefix: u8) -> bool {
    let Some((addr, prefix)) = s.split_once('/') else {
        return false;
    };
    addr.parse::<A>().is_ok()
        && prefix
            .parse::<u8>()
            .is_ok_and(|p| p >= 1 && p <= max_prefix)
}

/// `arete-<last 6 MAC hex digits>` from eth0 — the same derivation the
/// ONIE installer uses, so every path that produces a default hostname
/// produces the same distinct-per-switch one.
fn mac_hostname(paths: &SeedPaths) -> Option<String> {
    let mac = std::fs::read_to_string(paths.eth0_mac()).ok()?;
    let hex: String = mac.trim().chars().filter(|c| *c != ':').collect();
    (hex.len() == 12 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("arete-{}", hex[6..].to_ascii_lowercase()))
}

// The gen_users pattern, one level deeper: only what the seed touches
// is modelled, everything else rides through the flattened maps so
// this tool can't drop config it doesn't know about. Scalar fields
// are edited through the map (not typed Options) so an absent key
// stays absent instead of becoming an explicit null.
#[derive(Serialize, Deserialize, Default)]
struct RawConfig {
    #[serde(default)]
    system: RawSystem,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

#[derive(Serialize, Deserialize, Default)]
struct RawSystem {
    #[serde(default)]
    users: Vec<RawUser>,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

#[derive(Serialize, Deserialize)]
struct RawUser {
    username: String,
    password_hash: String,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

/// Render `/etc/dhcpcd.conf` for a non-default management setup, or
/// None when the shipped baseline already says everything the seed
/// does. Mirrors the shipped file's option set.
///
/// Interim: once management addressing lives in `config.json`, these
/// keys merge there instead and the render moves behind the system
/// apply, next to the hostname ops.
pub fn render_dhcpcd_conf(seed: &Seed) -> Option<String> {
    if !seed.wants_dhcpcd_conf() {
        return None;
    }
    let iface = seed.mgmt_iface.as_deref().unwrap_or("eth0");
    let mut out = String::new();
    out.push_str(
        "# Generated by areted-seed-config — replaced on the next config\n\
         # apply. Fail-safe default is DHCP + SLAAC on eth0.\n\n\
         # Only the management interface; never the switch ports.\n",
    );
    out.push_str(&format!("allowinterfaces {iface}\n\n"));
    out.push_str(
        "hostname\n\
         slaac hwaddr\n\
         noipv4ll\n\
         duid\n\
         persistent\n\
         option rapid_commit\n\
         option interface_mtu\n\
         require dhcp_server_identifier\n\
         option domain_name_servers, domain_name, domain_search\n\
         option classless_static_routes\n",
    );
    if !seed.dns.is_empty() {
        out.push_str("\n# Static DNS wins over lease/RA-provided servers.\n");
        out.push_str(&format!(
            "static domain_name_servers={}\n",
            seed.dns.join(" ")
        ));
    }
    if seed.mgmt_ip.is_some() || seed.mgmt_ip6.is_some() {
        out.push_str(&format!("\ninterface {iface}\n"));
        if let Some(ip) = &seed.mgmt_ip {
            out.push_str(&format!("static ip_address={ip}\n"));
            if let Some(gw) = &seed.mgmt_gateway {
                out.push_str(&format!("static routers={gw}\n"));
            }
        }
        if let Some(ip6) = &seed.mgmt_ip6 {
            // dhcpcd keeps processing RAs alongside the static
            // address, so RDNSS and the v6 default route still arrive.
            out.push_str(&format!("static ip6_address={ip6}\n"));
        }
    }
    Some(out)
}

/// Redact secret-bearing lines for the `.applied` audit copy.
fn redact(text: &str) -> String {
    text.lines()
        .map(|raw| {
            let line = raw.trim_end_matches('\r');
            let key = line.split_once('=').map(|(k, _)| k.trim());
            match key {
                Some(k @ ("PASSWORD" | "ROOT_PASSWORD_HASH")) => {
                    format!("# {k} applied (redacted)\n")
                }
                _ => format!("{line}\n"),
            }
        })
        .collect()
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// No seed file present; nothing to do.
    NoSeedFile,
    Applied,
}

/// Run the whole seed flow. Returns the log lines (also useful to the
/// tests); the binary prints them and appends them to the log file.
pub fn run(paths: &SeedPaths) -> Result<(Outcome, Vec<String>), SeedError> {
    let seed_path = paths.seed_file();
    let text = match std::fs::read_to_string(&seed_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((Outcome::NoSeedFile, Vec::new()));
        }
        Err(source) => {
            return Err(SeedError::ReadSeed {
                source,
                path: seed_path,
            });
        }
    };

    let (seed, warnings) = parse(&text);
    let mut log: Vec<String> = warnings
        .into_iter()
        .map(|w| format!("warning: {w}"))
        .collect();

    // --- Merge into config.json --------------------------------------
    // Fatal zone: an unreadable or unparseable config.json is never
    // overwritten, and the seed file is left in place to retry after
    // the operator fixes it.
    let json_path = paths.config_json();
    let data = std::fs::read_to_string(&json_path).context(ReadConfigSnafu {
        path: json_path.clone(),
    })?;
    let mut raw: RawConfig = serde_json::from_str(&data).context(UnparseableConfigSnafu {
        path: json_path.clone(),
    })?;

    let current_hostname = raw
        .system
        .rest
        .get("hostname")
        .and_then(Value::as_str)
        .unwrap_or("arete")
        .to_string();

    if let Some(hostname) = &seed.hostname {
        raw.system.rest.insert("hostname".into(), json!(hostname));
        log.push(format!("hostname set to {hostname}"));
    } else if current_hostname == "arete" {
        // Factory name and no HOSTNAME in the seed: derive the
        // per-switch default. An operator-chosen name is never
        // second-guessed.
        if let Some(derived) = mac_hostname(paths) {
            raw.system.rest.insert("hostname".into(), json!(derived));
            log.push(format!("hostname derived from eth0 MAC: {derived}"));
        } else {
            log.push("warning: no HOSTNAME and no readable eth0 MAC — hostname stays arete".into());
        }
    }

    if let Some(domain) = &seed.domain {
        raw.system.rest.insert("domain".into(), json!(domain));
        log.push(format!("domain set to {domain}"));
    }

    if let Some(password) = &seed.password {
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| SeedError::Hash {
                message: e.to_string(),
            })?
            .to_string();
        match raw.system.users.iter_mut().find(|u| u.username == WEB_USER) {
            Some(user) => user.password_hash = hash,
            None => raw.system.users.push(RawUser {
                username: WEB_USER.into(),
                password_hash: hash,
                rest: Map::new(),
            }),
        }
        log.push(format!("web password set for {WEB_USER}"));
    }

    // Explicit hash beats PASSWORD for the root half.
    let root_hash = match (&seed.root_password_hash, &seed.password) {
        (Some(hash), _) => Some(hash.clone()),
        (None, Some(password)) => Some(sha512_simple(password, &Sha512Params::default()).map_err(
            |e| SeedError::Hash {
                message: format!("{e:?}"),
            },
        )?),
        (None, None) => None,
    };
    if let Some(hash) = root_hash {
        raw.system
            .rest
            .insert("root_password_hash".into(), json!(hash));
        log.push("root password hash set".into());
    }

    // Round-trip through the daemon's own types: refuse to write a
    // config.json the daemon would refuse to load.
    let merged = serde_json::to_value(&raw).expect("maps and strings always serialize");
    let typed: Config = serde_json::from_value(merged.clone()).context(InvalidMergedSnafu)?;
    typed.system.validate().context(InvalidSystemSnafu)?;

    let pretty = serde_json::to_vec_pretty(&merged).expect("serializable");
    atomic_write_private(&json_path, &pretty).context(WriteConfigSnafu {
        path: json_path.clone(),
    })?;
    log.push("config.json updated".into());

    // --- Warning zone -------------------------------------------------
    // /etc convergence, dhcpcd.conf and SSH keys degrade to warnings:
    // areted's boot reapply converges /etc from the config we just
    // wrote, so the daemon is the retry for this half.

    if typed.bootstrap.manage_system {
        match crate::api::system::apply_all(&paths.system_files(), &typed.system) {
            Ok(()) => log.push("applied hostname/hosts/shadow".into()),
            Err(e) => log.push(format!(
                "warning: system apply failed ({e}); areted will retry at startup"
            )),
        }
    } else {
        log.push("manage_system is off — /etc left alone".into());
    }

    if let Some(conf) = render_dhcpcd_conf(&seed) {
        match atomic_write(&paths.dhcpcd_conf(), conf.as_bytes(), 0o644) {
            Ok(()) => log.push(format!(
                "dhcpcd config written for {}",
                seed.mgmt_iface.as_deref().unwrap_or("eth0")
            )),
            Err(e) => log.push(format!("warning: writing dhcpcd.conf failed: {e}")),
        }
    }
    if seed.mgmt_gateway6.is_some() {
        log.push(
            "warning: MGMT_GATEWAY6 is set but the IPv6 default route comes from RA; the value is ignored"
                .into(),
        );
    }

    if !seed.ssh_keys.is_empty() {
        match apply_ssh_keys(paths, &seed.ssh_keys) {
            Ok(added) => log.push(format!("ssh authorized keys: {added} added")),
            Err(e) => log.push(format!("warning: ssh keys failed: {e}")),
        }
    }

    // --- Mark applied -------------------------------------------------
    // Rename, not delete: an audit trail with secrets redacted. On
    // failure the seed re-applies next boot — every step above is
    // idempotent, so that is safe, just noisy.
    let applied = redact(&text);
    if let Err(e) = std::fs::write(paths.applied_file(), applied)
        .and_then(|()| std::fs::remove_file(&seed_path))
    {
        log.push(format!(
            "warning: could not write .applied marker ({e}) — config will re-apply next boot"
        ));
    }

    Ok((Outcome::Applied, log))
}

fn apply_ssh_keys(paths: &SeedPaths, keys: &[String]) -> std::io::Result<usize> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(paths.ssh_dir())?;
    let existing = std::fs::read_to_string(paths.authorized_keys()).unwrap_or_default();
    let mut added = 0;
    let mut out = existing.clone();
    for key in keys {
        if !existing.lines().any(|l| l.trim() == key.as_str()) {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(key);
            out.push('\n');
            added += 1;
        }
    }
    if added > 0 {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(paths.authorized_keys())?;
        file.write_all(out.as_bytes())?;
    }
    Ok(added)
}

#[derive(Debug, Snafu)]
pub enum SeedError {
    #[snafu(display("failed to read {}: {source}", path.display()))]
    ReadSeed {
        source: std::io::Error,
        path: PathBuf,
    },

    #[snafu(display("failed to read {}: {source}", path.display()))]
    ReadConfig {
        source: std::io::Error,
        path: PathBuf,
    },

    #[snafu(display(
        "{} is not valid JSON ({source}); refusing to overwrite it — fix the file, the seed will retry next boot",
        path.display()
    ))]
    UnparseableConfig {
        source: serde_json::Error,
        path: PathBuf,
    },

    #[snafu(display("merged config would not load ({source}); config.json left untouched"))]
    InvalidMerged { source: serde_json::Error },

    #[snafu(display("merged config is invalid ({source}); config.json left untouched"))]
    InvalidSystem {
        source: crate::config::system::SystemError,
    },

    #[snafu(display("password hashing failed: {message}"))]
    Hash { message: String },

    #[snafu(display("failed to write {}: {source}", path.display()))]
    WriteConfig {
        source: std::io::Error,
        path: PathBuf,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_hand_typed_rough_edges() {
        let (seed, warnings) = parse(
            "# comment\r\n\
             \r\n\
             HOSTNAME = Leaf-01\r\n\
             PASSWORD=hunter2\n\
             SSH_AUTHORIZED_KEY=ssh-ed25519 AAAA a@b\n\
             SSH_AUTHORIZED_KEY=ssh-ed25519 BBBB c@d\n\
             DNS=10.0.0.53\n\
             DNS=2001:db8::53\n\
             SPEED=fast\n\
             not a key value line\n",
        );
        assert_eq!(seed.hostname.as_deref(), Some("leaf-01"));
        assert_eq!(seed.password.as_deref(), Some("hunter2"));
        assert_eq!(seed.ssh_keys.len(), 2);
        assert_eq!(seed.dns, vec!["10.0.0.53", "2001:db8::53"]);
        // Unknown key and junk line warn without derailing the rest.
        assert_eq!(warnings.len(), 2, "{warnings:?}");
    }

    /// An FQDN in HOSTNAME maps onto the model's two fields instead of
    /// being rejected — the operator said what they meant.
    #[test]
    fn fqdn_hostname_splits_into_hostname_and_domain() {
        let (seed, warnings) = parse("HOSTNAME=leaf-01.example.net\n");
        assert_eq!(seed.hostname.as_deref(), Some("leaf-01"));
        assert_eq!(seed.domain.as_deref(), Some("example.net"));
        assert_eq!(warnings.len(), 1);

        // An explicit DOMAIN later still wins.
        let (seed, _) = parse("HOSTNAME=leaf-01.example.net\nDOMAIN=other.net\n");
        assert_eq!(seed.domain.as_deref(), Some("other.net"));
    }

    #[test]
    fn rejects_invalid_values_but_keeps_going() {
        let (seed, warnings) = parse(
            "HOSTNAME=bad_host\n\
             MGMT_IP=not-an-ip\n\
             MGMT_IP=10.0.0.2/24\n\
             MGMT_IFACE=this-name-is-way-too-long\n\
             DNS=not-an-ip\n",
        );
        assert_eq!(seed.hostname, None);
        assert_eq!(seed.mgmt_ip.as_deref(), Some("10.0.0.2/24"));
        assert_eq!(seed.mgmt_iface, None);
        assert!(seed.dns.is_empty());
        assert_eq!(warnings.len(), 4, "{warnings:?}");
    }

    #[test]
    fn repeated_scalar_key_warns_and_last_wins() {
        let (seed, warnings) = parse("HOSTNAME=one\nHOSTNAME=two\n");
        assert_eq!(seed.hostname.as_deref(), Some("two"));
        assert!(warnings.iter().any(|w| w.contains("more than once")));
    }

    #[test]
    fn default_seed_renders_no_dhcpcd_conf() {
        let (seed, _) = parse("HOSTNAME=leaf-01\nPASSWORD=x\n");
        assert_eq!(render_dhcpcd_conf(&seed), None);
        let (seed, _) = parse("MGMT_IFACE=eth0\n");
        assert_eq!(
            render_dhcpcd_conf(&seed),
            None,
            "explicit default is still default"
        );
    }

    #[test]
    fn static_setup_renders_the_full_dhcpcd_conf() {
        let (seed, _) = parse(
            "MGMT_IFACE=eth1\n\
             MGMT_IP=10.0.0.2/24\n\
             MGMT_GATEWAY=10.0.0.1\n\
             MGMT_IP6=2001:db8::2/64\n\
             DNS=10.0.0.53\n\
             DNS=10.0.0.54\n",
        );
        let conf = render_dhcpcd_conf(&seed).unwrap();
        assert!(conf.contains("allowinterfaces eth1\n"), "{conf}");
        assert!(conf.contains("static domain_name_servers=10.0.0.53 10.0.0.54\n"));
        assert!(conf.contains("interface eth1\n"));
        assert!(conf.contains("static ip_address=10.0.0.2/24\n"));
        assert!(conf.contains("static routers=10.0.0.1\n"));
        assert!(conf.contains("static ip6_address=2001:db8::2/64\n"));
        assert!(conf.contains("persistent\n"));
        assert!(!conf.contains("swp"), "must never name switch ports");
    }

    #[test]
    fn redaction_hides_secrets_and_keeps_the_rest() {
        let redacted = redact("HOSTNAME=leaf-01\nPASSWORD=hunter2\nROOT_PASSWORD_HASH=$6$x\n");
        assert!(redacted.contains("HOSTNAME=leaf-01\n"));
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("$6$"));
        assert!(redacted.contains("# PASSWORD applied (redacted)\n"));
        assert!(redacted.contains("# ROOT_PASSWORD_HASH applied (redacted)\n"));
    }

    // --- End to end against a scratch root ---------------------------

    fn scratch(tag: &str) -> SeedPaths {
        let root = std::env::temp_dir().join(format!("areted-seed-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in [
            "mnt/config",
            "etc/areted",
            "proc/sys/kernel",
            "sys/class/net/eth0",
        ] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(
            root.join("sys/class/net/eth0/address"),
            "aa:bb:cc:dd:ee:ff\n",
        )
        .unwrap();
        std::fs::write(root.join("etc/shadow"), "root:!::0:::::\n").unwrap();
        SeedPaths::under(root)
    }

    fn base_config_json() -> &'static str {
        r#"{
            "bootstrap": { "manage_system": true, "future_knob": 7 },
            "system": {
                "hostname": "arete",
                "users": [{ "username": "admin", "password_hash": "old" }]
            },
            "dataplane": { "ports": [] }
        }"#
    }

    fn cleanup(paths: &SeedPaths) {
        let _ = std::fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn no_seed_file_is_a_quiet_noop() {
        let paths = scratch("noop");
        std::fs::write(paths.config_json(), base_config_json()).unwrap();
        let (outcome, log) = run(&paths).unwrap();
        assert_eq!(outcome, Outcome::NoSeedFile);
        assert!(log.is_empty());
        cleanup(&paths);
    }

    /// The full flow: config.json merged (foreign fields intact), /etc
    /// converged through the daemon's own apply, secrets redacted in
    /// the audit copy, original seed gone.
    #[test]
    fn seed_applies_end_to_end() {
        let paths = scratch("e2e");
        std::fs::write(paths.config_json(), base_config_json()).unwrap();
        std::fs::write(
            paths.seed_file(),
            "HOSTNAME=leaf-01\r\n\
             DOMAIN=example.net\r\n\
             PASSWORD=hunter2\r\n\
             SSH_AUTHORIZED_KEY=ssh-ed25519 AAAA a@b\r\n",
        )
        .unwrap();

        let (outcome, log) = run(&paths).unwrap();
        assert_eq!(outcome, Outcome::Applied, "{log:?}");

        let written = std::fs::read_to_string(paths.config_json()).unwrap();
        let json: serde_json::Value = serde_json::from_str(&written).unwrap();
        assert_eq!(json["system"]["hostname"], "leaf-01");
        assert_eq!(json["system"]["domain"], "example.net");
        assert!(
            json["system"]["users"][0]["password_hash"]
                .as_str()
                .unwrap()
                .starts_with("$argon2"),
        );
        assert!(
            json["system"]["root_password_hash"]
                .as_str()
                .unwrap()
                .starts_with("$6$"),
            "PASSWORD must set the root hash too"
        );
        assert_eq!(
            json["bootstrap"]["future_knob"], 7,
            "unmodelled fields must ride through"
        );

        // /etc converged by the real system apply.
        assert_eq!(
            std::fs::read_to_string(paths.path("etc/hostname")).unwrap(),
            "leaf-01\n"
        );
        assert!(
            std::fs::read_to_string(paths.path("etc/shadow"))
                .unwrap()
                .starts_with("root:$6$"),
        );
        assert!(
            std::fs::read_to_string(paths.path("etc/hosts"))
                .unwrap()
                .contains("leaf-01.example.net leaf-01"),
        );

        // Keys landed; audit copy redacted; original gone.
        assert!(
            std::fs::read_to_string(paths.authorized_keys())
                .unwrap()
                .contains("ssh-ed25519 AAAA a@b"),
        );
        let applied = std::fs::read_to_string(paths.applied_file()).unwrap();
        assert!(!applied.contains("hunter2"));
        assert!(applied.contains("HOSTNAME=leaf-01"));
        assert!(!paths.seed_file().exists());

        cleanup(&paths);
    }

    /// No HOSTNAME and a factory-default config derives the per-switch
    /// name from the MAC; an operator-set name is never second-guessed.
    #[test]
    fn mac_hostname_fallback_only_from_factory_default() {
        let paths = scratch("mac");
        std::fs::write(paths.config_json(), base_config_json()).unwrap();
        std::fs::write(paths.seed_file(), "PASSWORD=x\n").unwrap();
        let (_, log) = run(&paths).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(paths.config_json()).unwrap()).unwrap();
        assert_eq!(json["system"]["hostname"], "arete-ddeeff", "{log:?}");

        // Second run: hostname is no longer "arete", so it stays.
        std::fs::write(paths.seed_file(), "PASSWORD=y\n").unwrap();
        run(&paths).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(paths.config_json()).unwrap()).unwrap();
        assert_eq!(json["system"]["hostname"], "arete-ddeeff");

        cleanup(&paths);
    }

    /// The fatal zone: an unparseable config.json aborts everything —
    /// nothing written, seed file left in place to retry next boot.
    #[test]
    fn unparseable_config_json_refuses_to_proceed() {
        let paths = scratch("bad-json");
        std::fs::write(paths.config_json(), "{ not json").unwrap();
        std::fs::write(paths.seed_file(), "HOSTNAME=leaf-01\n").unwrap();

        let err = run(&paths).unwrap_err();
        assert!(
            matches!(err, SeedError::UnparseableConfig { .. }),
            "got {err}"
        );
        assert_eq!(
            std::fs::read_to_string(paths.config_json()).unwrap(),
            "{ not json"
        );
        assert!(paths.seed_file().exists(), "seed must remain for retry");
        assert!(!paths.applied_file().exists());

        cleanup(&paths);
    }

    /// manage_system off: config.json is still seeded (that's the
    /// point of the file), but /etc is not touched.
    #[test]
    fn manage_system_off_seeds_config_but_leaves_etc_alone() {
        let paths = scratch("unmanaged");
        std::fs::write(
            paths.config_json(),
            r#"{ "system": { "users": [{ "username": "admin", "password_hash": "x" }] } }"#,
        )
        .unwrap();
        std::fs::write(paths.seed_file(), "HOSTNAME=leaf-01\n").unwrap();

        let (_, log) = run(&paths).unwrap();

        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(paths.config_json()).unwrap()).unwrap();
        assert_eq!(json["system"]["hostname"], "leaf-01");
        assert!(!paths.path("etc/hostname").exists());
        assert!(
            log.iter().any(|l| l.contains("manage_system is off")),
            "{log:?}"
        );

        cleanup(&paths);
    }

    #[test]
    fn ssh_keys_append_without_duplicating() {
        let paths = scratch("ssh");
        std::fs::write(paths.config_json(), base_config_json()).unwrap();
        std::fs::create_dir_all(paths.ssh_dir()).unwrap();
        std::fs::write(paths.authorized_keys(), "ssh-ed25519 AAAA a@b\n").unwrap();
        std::fs::write(
            paths.seed_file(),
            "SSH_AUTHORIZED_KEY=ssh-ed25519 AAAA a@b\n\
             SSH_AUTHORIZED_KEY=ssh-ed25519 BBBB c@d\n",
        )
        .unwrap();

        run(&paths).unwrap();

        let keys = std::fs::read_to_string(paths.authorized_keys()).unwrap();
        assert_eq!(keys.matches("AAAA").count(), 1, "no duplicate");
        assert!(keys.contains("BBBB"));

        cleanup(&paths);
    }
}
