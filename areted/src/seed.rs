//! Boot-time config: `config.json` on the config partition, applied to
//! `/etc` every boot.
//!
//! Runs from the `arete-config` service before hostname, networking,
//! dhcpcd and sshd. The root filesystem is a fresh overlay each boot, so
//! `/etc` is rebuilt from `config.json` every time. The flow:
//!
//! 0. after a rollback, put back the `config.json` this build saved
//!    before it activated the newer one (the config copy rules in
//!    [`crate::upgrade`]);
//! 1. copy the image's default `config.json` to the config partition if
//!    it has none;
//! 2. if `arete-config.txt` is there, parse it tolerantly, merge it into
//!    `config.json` (SSH keys included, every unmodelled field carried
//!    through verbatim), and rename it to `.applied` with secrets
//!    redacted;
//! 3. converge `/etc` and root's authorized_keys with the daemon's own
//!    system apply.
//!
//! Failure philosophy: a seed that cannot be merged (config.json
//! unparseable, invalid, or from a newer build; a refused key) is never
//! half-applied. config.json is not touched and the seed stays in place
//! to retry next boot. Either way step 3 still runs on config.json as
//! it stands: the root filesystem resets every boot, so skipping it
//! would leave the image's defaults (root password `arete`, no ssh
//! keys). When config.json itself cannot be used, step 3 applies what
//! it can read so root can still log in (see [`apply_system`]). The
//! other failures after the merge are warnings: areted's own boot
//! reapply converges `/etc` from the merged config anyway.
//!
//! The MGMT_IFACE veto: a refused MGMT_IFACE refuses the *whole*
//! management block. The other MGMT_* keys were written for the
//! refused interface; planting them on a fallback port is its own way
//! to strand the box.

use std::path::PathBuf;

use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Argon2, PasswordHasher};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha_crypt::{Sha512Params, sha512_simple};
use snafu::prelude::*;

use std::net::{IpAddr, Ipv4Addr};

use ipnet::{Ipv4Net, Ipv6Net};

use crate::config::system::{
    Addressing, Inband, Ipv4Mode, Ipv6Mode, OobIface, SystemConfig, valid_domain, valid_hostname,
    valid_root_hash, valid_ssh_key,
};
use crate::config::{BRIDGE_NAME, CONFIG_VERSION, Config, file_version};
use crate::converge::system::SystemFiles;
use crate::persist::atomic_write_private;
use crate::upgrade::slot;
use crate::upgrade::stage::UpgradePaths;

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
        self.path("mnt/config/arete-config.log")
    }

    fn config_json(&self) -> PathBuf {
        self.path("mnt/config/areted/config.json")
    }

    fn config_dir(&self) -> PathBuf {
        self.path("mnt/config/areted")
    }

    /// The image's factory config, copied to the config partition on
    /// first boot.
    fn default_config_json(&self) -> PathBuf {
        self.path("etc/areted/config.json")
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
    /// MGMT_IFACE was given but refused (a `bridge.<vid>` value, or not
    /// an interface name). The seed then leaves management entirely
    /// alone — the MGMT_IFACE veto, module doc.
    pub mgmt_iface_rejected: bool,
    pub mgmt_ip: Option<SeedV4>,
    pub mgmt_gateway: Option<Ipv4Addr>,
    pub mgmt_ip6: Option<SeedV6>,
    pub mgmt_gateway6: Option<String>,
    pub dns: Vec<IpAddr>,
}

/// MGMT_IP: `dhcp` written out, or a static address. An explicit
/// `dhcp` means a recovery seed can say "go back to DHCP" without
/// knowing what an absent key would do.
#[derive(Debug, PartialEq)]
pub enum SeedV4 {
    Dhcp,
    Static(Ipv4Net),
}

/// MGMT_IP6: `slaac` written out, or a static address.
#[derive(Debug, PartialEq)]
pub enum SeedV6 {
    Slaac,
    Static(Ipv6Net),
}

/// Which management slot the seed writes — MGMT_IFACE's value picks it:
/// a physical name is the OOB port, `bridge` is native in-band, and
/// `bridge.<vid>` is tagged in-band.
#[derive(Debug, PartialEq)]
enum MgmtEntry {
    Oob(OobIface),
    Inband(Inband),
}

impl MgmtEntry {
    /// The interface dhcpcd will manage, for the log line.
    fn link_name(&self) -> String {
        match self {
            MgmtEntry::Oob(oob) => oob.name.clone(),
            MgmtEntry::Inband(inband) => inband.link_name(),
        }
    }
}

impl Seed {
    /// Whether any management key was given at all. A rejected
    /// MGMT_IFACE vetoes the lot — see [`Seed::mgmt_iface_rejected`].
    fn wants_management(&self) -> bool {
        !self.mgmt_iface_rejected
            && (self.mgmt_iface.is_some()
                || self.mgmt_ip.is_some()
                || self.mgmt_gateway.is_some()
                || self.mgmt_ip6.is_some()
                || !self.dns.is_empty())
    }

    /// Overlay this seed's addressing keys onto the slot's current
    /// addressing: a key that is absent keeps its current value — the
    /// contract in [`Seed`]'s doc — so a one-line recovery seed
    /// (`DNS=…`, `MGMT_GATEWAY=…`) can never silently reset a static
    /// address back to DHCP.
    fn merged_addressing(&self, prev: &Addressing, warnings: &mut Vec<String>) -> Addressing {
        let ipv4 = match (&self.mgmt_ip, self.mgmt_gateway) {
            // A new static address takes exactly this seed's gateway:
            // carrying a previous gateway across a readdress would
            // pair it with a subnet it may not be on.
            (Some(SeedV4::Static(address)), gateway) => Ipv4Mode::Static {
                address: *address,
                gateway,
            },
            (Some(SeedV4::Dhcp), gateway) => {
                if gateway.is_some() {
                    warnings.push(
                        "MGMT_GATEWAY with MGMT_IP=dhcp: the gateway comes from the \
                         lease; the value is ignored"
                            .into(),
                    );
                }
                Ipv4Mode::Dhcp
            }
            (None, Some(gateway)) => match &prev.ipv4 {
                Ipv4Mode::Static { address, .. } => Ipv4Mode::Static {
                    address: *address,
                    gateway: Some(gateway),
                },
                other => {
                    warnings.push(
                        "MGMT_GATEWAY without a static address to attach it to — ignored".into(),
                    );
                    other.clone()
                }
            },
            (None, None) => prev.ipv4.clone(),
        };
        let ipv6 = match self.mgmt_ip6 {
            Some(SeedV6::Static(address)) => Ipv6Mode::Static { address },
            Some(SeedV6::Slaac) => Ipv6Mode::Slaac,
            None => prev.ipv6.clone(),
        };
        let dns = if self.dns.is_empty() {
            prev.dns.clone()
        } else {
            self.dns.clone()
        };
        Addressing { ipv4, ipv6, dns }
    }

    /// The management entry the MGMT_*/DNS keys describe, merged over
    /// the current slots, or None when no key was given (or MGMT_IFACE
    /// was refused) — then config.json's management section is left
    /// exactly alone.
    fn management_entry(
        &self,
        prev_oob: Option<&OobIface>,
        prev_inband: Option<&Inband>,
        warnings: &mut Vec<String>,
    ) -> Option<MgmtEntry> {
        if !self.wants_management() {
            return None;
        }
        let name = match &self.mgmt_iface {
            Some(name) => name.clone(),
            // No MGMT_IFACE: the addressing keys target the slot the
            // box already uses, falling back to the factory OOB port.
            None => prev_oob
                .map(|o| o.name.clone())
                .unwrap_or_else(|| "eth0".into()),
        };
        if name == BRIDGE_NAME {
            let prev = prev_inband
                .map(Inband::addressing)
                .cloned()
                .unwrap_or_default();
            return Some(MgmtEntry::Inband(Inband::Native(
                self.merged_addressing(&prev, warnings),
            )));
        }
        // Anything else is a physical OOB port. Tagged in-band is
        // deliberately not seedable — parse() refuses bridge.* values
        // — so a mistyped vid can never strand an unattended box.
        let prev = prev_oob.map(|o| o.addressing.clone()).unwrap_or_default();
        Some(MgmtEntry::Oob(OobIface {
            name,
            addressing: self.merged_addressing(&prev, warnings),
        }))
    }
}

/// Parse the seed text, collecting warnings instead of failing: the
/// file is typed by hand, often on a Windows machine, and one bad line
/// must not discard the good ones.
pub fn parse(text: &str) -> (Seed, Vec<String>) {
    let mut seed = Seed::default();
    let mut warnings = Vec::new();

    // "UTF-8 with BOM" is a save-dialog default on the Windows machines
    // this file is typed on; without the strip the BOM glues itself to
    // the first key and turns it into an unknown one.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    // Reassignment of a single-valued key is legal (the installer
    // appends a derived HOSTNAME only when none is present) but worth
    // a note when it happens, since last-wins can surprise.
    fn set<T>(slot: &mut Option<T>, key: &str, value: T, warnings: &mut Vec<String>) {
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
                // Lowercased like HOSTNAME: kernel names are lowercase
                // in practice, and `BRIDGE` silently becoming a bogus
                // OOB port named BRIDGE is the alternative.
                let value = value.to_ascii_lowercase();
                // Tagged in-band (bridge.<vid>) can't be seeded for
                // now: a mistyped vid on an in-band-only box would
                // leave it unreachable, and the seed is the one place
                // with nobody watching. Configure it from the running
                // daemon instead. Refusal triggers the MGMT_IFACE
                // veto (module doc).
                let bridge_dot = value
                    .strip_prefix(BRIDGE_NAME)
                    .is_some_and(|rest| rest.starts_with('.'));
                if bridge_dot {
                    seed.mgmt_iface_rejected = true;
                    warnings.push(format!(
                        "MGMT_IFACE {value:?}: tagged in-band can't be seeded — use \
                         MGMT_IFACE=bridge for the untagged default vlan, or configure \
                         the tagged vid from the running daemon — management \
                         addressing left unchanged"
                    ));
                } else if crate::util::valid_ifname(&value) {
                    set(&mut seed.mgmt_iface, &key, value, &mut warnings);
                } else {
                    seed.mgmt_iface_rejected = true;
                    warnings.push(format!(
                        "invalid MGMT_IFACE {value:?} — management addressing left unchanged"
                    ));
                }
            }
            "MGMT_IP" => {
                if value.eq_ignore_ascii_case("dhcp") {
                    set(&mut seed.mgmt_ip, &key, SeedV4::Dhcp, &mut warnings);
                } else if let Ok(net) = value.parse::<Ipv4Net>()
                    && net.prefix_len() >= 1
                {
                    set(&mut seed.mgmt_ip, &key, SeedV4::Static(net), &mut warnings);
                } else {
                    warnings.push(format!(
                        "MGMT_IP {value:?} is not dhcp or addr/prefix (e.g. 10.0.0.2/24) — using DHCP"
                    ));
                }
            }
            "MGMT_GATEWAY" => {
                if let Ok(gw) = value.parse::<Ipv4Addr>() {
                    set(&mut seed.mgmt_gateway, &key, gw, &mut warnings);
                } else {
                    warnings.push(format!("invalid MGMT_GATEWAY {value:?} — ignored"));
                }
            }
            "MGMT_IP6" => {
                if value.eq_ignore_ascii_case("slaac") {
                    set(&mut seed.mgmt_ip6, &key, SeedV6::Slaac, &mut warnings);
                } else if let Ok(net) = value.parse::<Ipv6Net>()
                    && net.prefix_len() >= 1
                {
                    set(&mut seed.mgmt_ip6, &key, SeedV6::Static(net), &mut warnings);
                } else {
                    warnings.push(format!(
                        "MGMT_IP6 {value:?} is not slaac or addr/prefix (e.g. 2001:db8::2/64) — using SLAAC"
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
                if let Ok(server) = value.parse::<IpAddr>() {
                    seed.dns.push(server);
                } else {
                    warnings.push(format!("invalid DNS server {value:?} — ignored"));
                }
            }
            _ => warnings.push(format!("unknown key {key:?} — ignored")),
        }
    }
    (seed, warnings)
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

// Like gen_users's `Config`: only what the seed touches is modelled,
// everything else rides through the flattened maps so this tool can't
// drop config it doesn't know about. Scalar fields are edited through
// the map (not typed Options) so an absent key stays absent instead
// of becoming an explicit null.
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

/// Redact secret-bearing lines for the `.applied` audit copy. The key
/// is uppercased exactly the way [`parse`] does it: anything parse
/// would treat as a password must be redacted, or `password=` lands
/// applied *and* in cleartext on the config partition.
fn redact(text: &str) -> String {
    text.lines()
        .map(|raw| {
            let line = raw.trim_end_matches('\r');
            let key = line.split_once('=').map(|(k, _)| k.trim().to_uppercase());
            match key.as_deref() {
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
    /// The seed could not be merged; it stays in place for the next boot.
    Deferred,
}

/// Copy the image's default config.json to the config partition if it
/// has none yet. Returns true when it copied.
pub fn ensure_config(paths: &SeedPaths) -> Result<bool, SeedError> {
    use std::os::unix::fs::DirBuilderExt;
    let json_path = paths.config_json();
    if json_path.exists() {
        return Ok(false);
    }
    let default_path = paths.default_config_json();
    let data = std::fs::read(&default_path).context(ReadConfigSnafu {
        path: default_path.clone(),
    })?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(paths.config_dir())
        .context(WriteConfigSnafu {
            path: json_path.clone(),
        })?;
    atomic_write_private(&json_path, &data).context(WriteConfigSnafu {
        path: json_path.clone(),
    })?;
    Ok(true)
}

/// Run the boot flow from the module doc: default config, seed, system
/// apply. Returns the seed outcome and the log lines.
pub fn boot(paths: &SeedPaths) -> Result<(Outcome, Vec<String>), SeedError> {
    let mut log: Vec<String> = restore_rollback_config(paths).into_iter().collect();
    if ensure_config(paths)? {
        log.push("config.json copied from the image default".into());
    }
    let outcome = match run(paths) {
        Ok((outcome, seed_log)) => {
            log.extend(seed_log);
            outcome
        }
        Err(e) => {
            log.push(format!(
                "error: arete-config.txt not applied, left for the next boot: {e}"
            ));
            Outcome::Deferred
        }
    };
    log.extend(apply_system(paths));
    Ok((outcome, log))
}

/// Apply config.json's system section to `/etc` and root's ssh keys,
/// and return the log lines. A failed apply is a warning.
///
/// When config.json cannot be loaded (not JSON, invalid, or from a
/// newer build), applies its system section alone if that parses and
/// validates, and otherwise only its hostname, root password hash and
/// ssh keys. config.json is never written here.
pub fn apply_system(paths: &SeedPaths) -> Vec<String> {
    let json_path = paths.config_json();
    let mut log = Vec::new();
    let (manage_system, system) = match Config::load(&json_path) {
        Ok(Some(config)) => (config.bootstrap.manage_system, config.system),
        Ok(None) => {
            log.push("no config.json; /etc left at the image's defaults".into());
            return log;
        }
        Err(e) => {
            log.push(format!("warning: config.json cannot be used ({e})"));
            let raw = std::fs::read_to_string(&json_path)
                .ok()
                .and_then(|data| serde_json::from_str::<Value>(&data).ok());
            let Some(raw) = raw else {
                log.push(
                    "warning: config.json is not JSON; /etc left at the image's defaults".into(),
                );
                return log;
            };
            let manage_system = raw
                .pointer("/bootstrap/manage_system")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let section = serde_json::from_value::<SystemConfig>(raw["system"].clone())
                .ok()
                .filter(|system| system.validate().is_ok());
            match section {
                Some(system) => {
                    log.push("warning: applying its system section alone".into());
                    (manage_system, system)
                }
                None => {
                    log.push(
                        "warning: applying only its hostname, root password hash and ssh keys"
                            .into(),
                    );
                    (manage_system, root_access_of(&raw))
                }
            }
        }
    };
    if !manage_system {
        log.push("manage_system is off — /etc left alone".into());
        return log;
    }
    // No netlink here, deliberately: this only converges files (an
    // unobserved kernel plans nothing vlan-shaped; the inband module
    // doc). areted's boot reapply owns the vlans.
    log.push(match system.apply(&paths.system_files(), None) {
        Ok(()) => "applied hostname/hosts/shadow/ssh keys".into(),
        Err(e) => format!("warning: system apply failed ({e}); areted will retry at startup"),
    });
    log
}

/// After a rollback: when config.json is from a newer build and this
/// build saved its own copy before activating that one, put the copy
/// back, keep the newer file aside, and rename the copy so it is used
/// once. A trial boot restores nothing. Returns the log line; on any
/// doubt it changes nothing.
fn restore_rollback_config(paths: &SeedPaths) -> Option<String> {
    let json_path = paths.config_json();
    let newer = std::fs::read(&json_path).ok()?;
    let found = file_version(std::str::from_utf8(&newer).ok()?).ok()?;
    if found <= CONFIG_VERSION {
        return None;
    }
    let release = std::fs::read_to_string(paths.path("etc/arete-release")).ok()?;
    let build = release
        .lines()
        .find_map(|line| line.strip_prefix("ARETE_BUILD_ID="))?;
    let upgrade = UpgradePaths::under(&paths.root);
    let snapshot = upgrade.config_snapshot(build);
    let saved = std::fs::read(&snapshot).ok()?;
    Config::load(&snapshot).ok()??;
    let cmdline = std::fs::read_to_string(upgrade.cmdline()).ok()?;
    if slot::booted(&cmdline)?.trial {
        return Some(format!(
            "warning: config.json is version {found}, from a newer build; this is a trial \
             boot, so the copy this build ({build}) saved is not restored"
        ));
    }
    let aside = upgrade
        .upgrade_dir()
        .join(format!("config-from-newer-v{found}.json"));
    atomic_write_private(&aside, &newer).ok()?;
    atomic_write_private(&json_path, &saved).ok()?;
    let used = upgrade
        .upgrade_dir()
        .join(format!("config-{build}.restored.json"));
    let renamed = std::fs::rename(&snapshot, &used);
    Some(format!(
        "warning: config.json is version {found}, from a newer build: restored the copy \
         this build ({build}) saved before activating it; the newer file is kept at {}{}",
        aside.display(),
        match renamed {
            Ok(()) => String::new(),
            Err(e) => format!(" (could not rename the copy: {e})"),
        }
    ))
}

/// Return a system section holding only the hostname, root password
/// hash and ssh keys read from a raw config, each skipped if it is not
/// safe to write. With no management interfaces, its apply leaves the
/// image's networking alone.
fn root_access_of(raw: &Value) -> SystemConfig {
    let text = |pointer: &str| raw.pointer(pointer).and_then(Value::as_str);
    let mut system = SystemConfig::default();
    if let Some(hostname) = text("/system/hostname").filter(|h| valid_hostname(h)) {
        system.hostname = hostname.into();
    }
    system.root_password_hash = text("/system/root_password_hash")
        .filter(|h| valid_root_hash(h))
        .map(Into::into);
    system.ssh_authorized_keys = raw
        .pointer("/system/ssh_authorized_keys")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|key| valid_ssh_key(key))
        .map(Into::into)
        .collect();
    system
}

/// Merge `arete-config.txt` into config.json and mark it applied.
/// Returns the log lines (also useful to the tests).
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
    // the operator fixes it. A config.json from a newer build is left
    // to that build: this one cannot validate the merge.
    let json_path = paths.config_json();
    let data = std::fs::read_to_string(&json_path).context(ReadConfigSnafu {
        path: json_path.clone(),
    })?;
    if let Ok(found) = file_version(&data) {
        ensure!(found <= CONFIG_VERSION, ConfigTooNewSnafu { found });
    }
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

    if !seed.ssh_keys.is_empty() {
        let keys = raw
            .system
            .rest
            .entry("ssh_authorized_keys".to_string())
            .or_insert_with(|| json!([]));
        if !keys.is_array() {
            log.push("warning: ssh_authorized_keys was not a list — replaced".into());
            *keys = json!([]);
        }
        let list = keys.as_array_mut().expect("just made an array");
        let mut added = 0;
        for key in &seed.ssh_keys {
            if !list.iter().any(|k| k.as_str() == Some(key.as_str())) {
                list.push(json!(key));
                added += 1;
            }
        }
        log.push(format!("ssh authorized keys: {added} added"));
    }

    if seed.wants_management() {
        // MGMT_IFACE's value picks the slot, and the seed owns only
        // that slot: a recovery seed supersedes the addressing on the
        // path it names — regaining that path IS the recovery — while
        // the other slot rides along untouched. Within the slot, keys
        // the seed doesn't set keep their current values.
        let mgmt = raw
            .system
            .rest
            .entry("management".to_string())
            .or_insert_with(|| json!({}));
        if !mgmt.is_object() {
            // Not the object shape the daemon writes (early configs
            // carried an array here). No compatibility: replaced, and
            // said out loud.
            log.push("warning: management was not in the current shape — replaced".into());
            *mgmt = json!({});
        }
        let prev_oob: Option<OobIface> = mgmt
            .get("oob")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let prev_inband: Option<Inband> = mgmt
            .get("inband")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let mut warnings = Vec::new();
        let entry = seed.management_entry(prev_oob.as_ref(), prev_inband.as_ref(), &mut warnings);
        log.extend(warnings.into_iter().map(|w| format!("warning: {w}")));
        if let Some(entry) = entry {
            let link = entry.link_name();
            match &entry {
                MgmtEntry::Oob(oob) => {
                    mgmt["oob"] =
                        serde_json::to_value(oob).expect("maps and strings always serialize");
                }
                MgmtEntry::Inband(inband) => {
                    mgmt["inband"] =
                        serde_json::to_value(inband).expect("maps and strings always serialize");
                }
            }
            log.push(format!("management addressing set for {link}"));
        }
    }

    // Round-trip through the daemon's own types: refuse to write a
    // config.json the daemon would refuse to load — including the
    // cross-section rules (management on a switch port, in-band
    // without a managed dataplane). The daemon's boot reapply checks
    // them before applying anything, so a seed that skipped them would
    // write a config that stops the whole box from converging.
    let merged = serde_json::to_value(&raw).expect("maps and strings always serialize");
    let typed: Config = serde_json::from_value(merged.clone()).context(InvalidMergedSnafu)?;
    typed.system.validate().context(InvalidSystemSnafu)?;
    typed.validate_cross().context(InvalidCrossSnafu)?;

    let pretty = serde_json::to_vec_pretty(&merged).expect("serializable");
    atomic_write_private(&json_path, &pretty).context(WriteConfigSnafu {
        path: json_path.clone(),
    })?;
    log.push("config.json updated".into());

    if seed.mgmt_gateway6.is_some() {
        log.push(
            "warning: MGMT_GATEWAY6 is set but the IPv6 default route comes from RA; the value is ignored"
                .into(),
        );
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

    #[snafu(display(
        "config.json is version {found}, from a newer build than this one ({CONFIG_VERSION})"
    ))]
    ConfigTooNew { found: u32 },

    #[snafu(display("merged config is invalid ({source}); config.json left untouched"))]
    InvalidSystem {
        source: crate::config::system::SystemError,
    },

    #[snafu(display("merged config is invalid ({source}); config.json left untouched"))]
    InvalidCross { source: crate::config::CrossError },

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
        assert_eq!(
            seed.dns,
            vec![
                "10.0.0.53".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse::<IpAddr>().unwrap()
            ]
        );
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
        assert_eq!(
            seed.mgmt_ip,
            Some(SeedV4::Static("10.0.0.2/24".parse().unwrap()))
        );
        assert_eq!(seed.mgmt_iface, None);
        assert!(
            seed.mgmt_iface_rejected,
            "a refused MGMT_IFACE must veto the management block"
        );
        assert!(seed.dns.is_empty());
        assert_eq!(warnings.len(), 4, "{warnings:?}");

        // The MGMT_IFACE veto (module doc) in action: no entry is
        // produced at all.
        assert_eq!(seed.management_entry(None, None, &mut Vec::new()), None);
    }

    /// A UTF-8 BOM (the Windows save-dialog default) must not glue
    /// itself to the first key and turn it into an unknown one.
    #[test]
    fn bom_does_not_eat_the_first_key() {
        let (seed, warnings) = parse("\u{feff}HOSTNAME=leaf-01\n");
        assert_eq!(seed.hostname.as_deref(), Some("leaf-01"));
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn repeated_scalar_key_warns_and_last_wins() {
        let (seed, warnings) = parse("HOSTNAME=one\nHOSTNAME=two\n");
        assert_eq!(seed.hostname.as_deref(), Some("two"));
        assert!(warnings.iter().any(|w| w.contains("more than once")));
    }

    /// No MGMT_*/DNS keys means config.json's management section is
    /// left alone — including its shipped default entry.
    #[test]
    fn no_mgmt_keys_produce_no_management_entry() {
        let (seed, _) = parse("HOSTNAME=leaf-01\nPASSWORD=x\n");
        assert_eq!(seed.management_entry(None, None, &mut Vec::new()), None);
    }

    #[test]
    fn mgmt_keys_build_the_oob_entry() {
        let (seed, _) = parse(
            "MGMT_IFACE=eth1\n\
             MGMT_IP=10.0.0.2/24\n\
             MGMT_GATEWAY=10.0.0.1\n\
             MGMT_IP6=2001:db8::2/64\n\
             DNS=10.0.0.53\n\
             DNS=10.0.0.54\n",
        );
        let Some(MgmtEntry::Oob(entry)) = seed.management_entry(None, None, &mut Vec::new()) else {
            panic!("expected an oob entry");
        };
        assert_eq!(entry.name, "eth1");
        assert_eq!(
            entry.addressing.ipv4,
            Ipv4Mode::Static {
                address: "10.0.0.2/24".parse().unwrap(),
                gateway: Some("10.0.0.1".parse().unwrap()),
            }
        );
        assert_eq!(
            entry.addressing.ipv6,
            Ipv6Mode::Static {
                address: "2001:db8::2/64".parse().unwrap(),
            }
        );
        assert_eq!(entry.addressing.dns.len(), 2);

        // A lone DHCP-mode key still claims the interface.
        let (seed, _) = parse("DNS=10.0.0.53\n");
        let Some(MgmtEntry::Oob(entry)) = seed.management_entry(None, None, &mut Vec::new()) else {
            panic!("expected an oob entry");
        };
        assert_eq!(entry.name, "eth0");
        assert_eq!(entry.addressing.ipv4, Ipv4Mode::Dhcp);
    }

    /// The "absent means leave the current value alone" contract, per
    /// key: a one-line recovery seed overlays exactly that one key on
    /// the slot's current addressing instead of resetting the rest.
    #[test]
    fn absent_keys_keep_the_slots_current_addressing() {
        let prev = OobIface {
            name: "eth1".into(),
            addressing: Addressing {
                ipv4: Ipv4Mode::Static {
                    address: "192.168.0.240/24".parse().unwrap(),
                    gateway: Some("192.168.0.1".parse().unwrap()),
                },
                ipv6: Ipv6Mode::None,
                dns: vec!["10.0.0.53".parse().unwrap()],
            },
        };

        // DNS-only seed: the static address, its gateway, and the v6
        // opt-out all survive; only DNS changes. No MGMT_IFACE, so the
        // entry targets the existing slot's interface, not eth0.
        let (seed, _) = parse("DNS=10.0.0.99\n");
        let Some(MgmtEntry::Oob(entry)) = seed.management_entry(Some(&prev), None, &mut Vec::new())
        else {
            panic!("expected an oob entry");
        };
        assert_eq!(entry.name, "eth1");
        assert_eq!(entry.addressing.ipv4, prev.addressing.ipv4);
        assert_eq!(entry.addressing.ipv6, Ipv6Mode::None);
        assert_eq!(
            entry.addressing.dns,
            vec!["10.0.0.99".parse::<IpAddr>().unwrap()]
        );

        // Gateway-only seed: attaches to the existing static address.
        let (seed, _) = parse("MGMT_GATEWAY=192.168.0.254\n");
        let Some(MgmtEntry::Oob(entry)) = seed.management_entry(Some(&prev), None, &mut Vec::new())
        else {
            panic!("expected an oob entry");
        };
        assert_eq!(
            entry.addressing.ipv4,
            Ipv4Mode::Static {
                address: "192.168.0.240/24".parse().unwrap(),
                gateway: Some("192.168.0.254".parse().unwrap()),
            }
        );

        // A gateway with nothing to attach to warns and changes nothing.
        let (seed, _) = parse("MGMT_GATEWAY=10.0.0.1\n");
        let mut warnings = Vec::new();
        let Some(MgmtEntry::Oob(entry)) = seed.management_entry(None, None, &mut warnings) else {
            panic!("expected an oob entry");
        };
        assert_eq!(entry.addressing.ipv4, Ipv4Mode::Dhcp);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("without a static address")),
            "{warnings:?}"
        );

        // A gateway alongside MGMT_IP=dhcp is contradictory — warned,
        // not silently dropped.
        let (seed, _) = parse("MGMT_IP=dhcp\nMGMT_GATEWAY=10.0.0.1\n");
        let mut warnings = Vec::new();
        seed.management_entry(Some(&prev), None, &mut warnings);
        assert!(
            warnings.iter().any(|w| w.contains("comes from the lease")),
            "{warnings:?}"
        );
    }

    /// MGMT_IFACE's value picks the slot: `bridge` is native in-band,
    /// `bridge.<vid>` is tagged in-band, and an explicit MGMT_IP=dhcp
    /// claims the interface without a static address.
    #[test]
    fn mgmt_iface_value_selects_the_inband_slot() {
        let (seed, _) = parse("MGMT_IFACE=bridge\nMGMT_IP=dhcp\n");
        let Some(MgmtEntry::Inband(Inband::Native(addressing))) =
            seed.management_entry(None, None, &mut Vec::new())
        else {
            panic!("expected native in-band");
        };
        assert_eq!(addressing.ipv4, Ipv4Mode::Dhcp);

        // MGMT_IP6=slaac is the explicit spelling of the default, and
        // the value is case-insensitive like every other seed value —
        // `BRIDGE` must not become a bogus OOB port named BRIDGE.
        let (seed, _) = parse("MGMT_IFACE=BRIDGE\nMGMT_IP6=slaac\n");
        let Some(MgmtEntry::Inband(Inband::Native(addressing))) =
            seed.management_entry(None, None, &mut Vec::new())
        else {
            panic!("expected native in-band");
        };
        assert_eq!(addressing.ipv6, Ipv6Mode::Slaac);

        // Tagged in-band can't be seeded, valid vid or not: every
        // bridge.* value — whatever its case — is refused, and the
        // refusal triggers the MGMT_IFACE veto (module doc).
        for tagged in [
            "bridge.100",
            "bridge.99999",
            "bridge.1",
            "bridge.0100",
            "Bridge.40",
        ] {
            let (seed, warnings) = parse(&format!("MGMT_IFACE={tagged}\nMGMT_IP=10.40.0.5/24\n"));
            assert_eq!(seed.mgmt_iface, None, "{tagged}");
            assert!(seed.mgmt_iface_rejected, "{tagged}");
            assert_eq!(
                seed.management_entry(None, None, &mut Vec::new()),
                None,
                "{tagged}: the refused vlan's addressing must not land anywhere"
            );
            assert_eq!(warnings.len(), 1, "{tagged}: {warnings:?}");
            assert!(
                warnings[0].contains("can't be seeded"),
                "{tagged}: {warnings:?}"
            );
        }
    }

    #[test]
    fn redaction_hides_secrets_and_keeps_the_rest() {
        let redacted = redact("HOSTNAME=leaf-01\nPASSWORD=hunter2\nROOT_PASSWORD_HASH=$6$x\n");
        assert!(redacted.contains("HOSTNAME=leaf-01\n"));
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("$6$"));
        assert!(redacted.contains("# PASSWORD applied (redacted)\n"));
        assert!(redacted.contains("# ROOT_PASSWORD_HASH applied (redacted)\n"));

        // parse() uppercases keys, so `password=` IS applied — redact
        // must treat the key the same way or the plaintext lands in
        // the audit copy on the config partition.
        let redacted = redact("password=hunter2\nRoot_Password_Hash=$6$x\n");
        assert!(!redacted.contains("hunter2"), "{redacted}");
        assert!(!redacted.contains("$6$"), "{redacted}");
    }

    // --- End to end against a scratch root ---------------------------

    fn scratch(tag: &str) -> SeedPaths {
        let root = std::env::temp_dir().join(format!("areted-seed-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in [
            "mnt/config/areted",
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

    #[test]
    fn ensure_config_copies_the_default_once() {
        let paths = scratch("ensure");
        std::fs::remove_dir_all(paths.config_dir()).unwrap();
        std::fs::write(paths.default_config_json(), base_config_json()).unwrap();

        assert!(ensure_config(&paths).unwrap());
        assert_eq!(
            std::fs::read_to_string(paths.config_json()).unwrap(),
            base_config_json()
        );

        std::fs::write(paths.config_json(), "{}").unwrap();
        assert!(!ensure_config(&paths).unwrap());
        assert_eq!(std::fs::read_to_string(paths.config_json()).unwrap(), "{}");
        cleanup(&paths);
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

    /// The read-only root's case: no seed, an /etc reset to the image,
    /// and config.json on the config partition holding the real state.
    #[test]
    fn boot_rebuilds_etc_from_config_json_without_a_seed() {
        let paths = scratch("reboot");
        let mut config: Value = serde_json::from_str(base_config_json()).unwrap();
        config["system"]["hostname"] = json!("leaf-07");
        config["system"]["ssh_authorized_keys"] = json!(["ssh-ed25519 AAAA a@b"]);
        std::fs::write(paths.config_json(), config.to_string()).unwrap();

        let (outcome, _) = boot(&paths).unwrap();

        assert_eq!(outcome, Outcome::NoSeedFile);
        assert_eq!(
            std::fs::read_to_string(paths.path("etc/hostname")).unwrap(),
            "leaf-07\n"
        );
        assert_eq!(
            std::fs::read_to_string(paths.path("root/.ssh/authorized_keys")).unwrap(),
            "ssh-ed25519 AAAA a@b\n"
        );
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
             MGMT_IP=192.168.0.240/24\r\n\
             MGMT_GATEWAY=192.168.0.1\r\n\
             SSH_AUTHORIZED_KEY=ssh-ed25519 AAAA a@b\r\n",
        )
        .unwrap();

        let (outcome, log) = boot(&paths).unwrap();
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

        // The management entry landed in config.json, and the system
        // apply rendered dhcpcd.conf from it (reload skipped: no
        // dhcpcd pidfile in the scratch root).
        assert_eq!(json["system"]["management"]["oob"]["name"], "eth0");
        assert_eq!(
            json["system"]["management"]["oob"]["ipv4"]["static"]["address"],
            "192.168.0.240/24"
        );
        let dhcpcd = std::fs::read_to_string(paths.path("etc/dhcpcd.conf")).unwrap();
        assert!(
            dhcpcd.contains("static ip_address=192.168.0.240/24\n"),
            "{dhcpcd}"
        );
        assert!(dhcpcd.contains("allowinterfaces eth0\n"));

        // Keys landed; audit copy redacted; original gone.
        assert!(
            std::fs::read_to_string(paths.path("root/.ssh/authorized_keys"))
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
        let (_, log) = boot(&paths).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(paths.config_json()).unwrap()).unwrap();
        assert_eq!(json["system"]["hostname"], "arete-ddeeff", "{log:?}");

        // Second run: hostname is no longer "arete", so it stays.
        std::fs::write(paths.seed_file(), "PASSWORD=y\n").unwrap();
        boot(&paths).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(paths.config_json()).unwrap()).unwrap();
        assert_eq!(json["system"]["hostname"], "arete-ddeeff");

        cleanup(&paths);
    }

    /// The rollback this build planned for: it saved its config.json
    /// before activating a newer build, which then wrote a newer one.
    /// The saved copy comes back, and the newer file is kept aside.
    #[test]
    fn rollback_restores_the_config_this_build_saved() {
        let paths = rollback_scratch("rollback", "arete.slot=a arete.trial=0");
        let (saved, newer) = rollback_configs(&paths);

        let (_, log) = boot(&paths).unwrap();

        assert!(
            log.iter().any(|l| l.contains("restored the copy")),
            "{log:?}"
        );
        assert_eq!(
            std::fs::read_to_string(paths.config_json()).unwrap(),
            saved.to_string()
        );
        let aside = paths.path(&format!(
            "mnt/config/upgrade/config-from-newer-v{}.json",
            CONFIG_VERSION + 1
        ));
        assert_eq!(std::fs::read_to_string(aside).unwrap(), newer.to_string());
        assert_eq!(
            std::fs::read_to_string(paths.path("etc/hostname")).unwrap(),
            "leaf-saved\n"
        );
        let upgrade = paths.path("mnt/config/upgrade");
        assert!(!upgrade.join("config-20261129-old.json").exists());
        assert_eq!(
            std::fs::read_to_string(upgrade.join("config-20261129-old.restored.json")).unwrap(),
            saved.to_string()
        );
        cleanup(&paths);
    }

    /// A trial boot of an older build must not rewrite the active
    /// build's newer config.json.
    #[test]
    fn a_trial_boot_restores_nothing() {
        let paths = rollback_scratch("rollback-trial", "arete.slot=b arete.trial=1");
        let (_, newer) = rollback_configs(&paths);

        let (_, log) = boot(&paths).unwrap();

        assert!(log.iter().any(|l| l.contains("trial boot")), "{log:?}");
        assert_eq!(
            std::fs::read_to_string(paths.config_json()).unwrap(),
            newer.to_string()
        );
        assert!(paths.path("mnt/config/upgrade/config-20261129-old.json").exists());
        cleanup(&paths);
    }

    /// A scratch root running build 20261129-old with `cmdline`.
    fn rollback_scratch(tag: &str, cmdline: &str) -> SeedPaths {
        let paths = scratch(tag);
        std::fs::create_dir_all(paths.path("mnt/config/upgrade")).unwrap();
        std::fs::write(paths.path("proc/cmdline"), format!("{cmdline}\n")).unwrap();
        std::fs::write(
            paths.path("etc/arete-release"),
            "ARETE_BUILD_ID=20261129-old\n",
        )
        .unwrap();
        paths
    }

    /// Write the copy build 20261129-old saved and a newer config.json
    /// over it; return both.
    fn rollback_configs(paths: &SeedPaths) -> (Value, Value) {
        let mut saved: Value = serde_json::from_str(base_config_json()).unwrap();
        saved["system"]["hostname"] = json!("leaf-saved");
        std::fs::write(
            paths.path("mnt/config/upgrade/config-20261129-old.json"),
            saved.to_string(),
        )
        .unwrap();
        let mut newer = saved.clone();
        newer["config_version"] = json!(CONFIG_VERSION + 1);
        newer["system"]["hostname"] = json!("leaf-newer");
        std::fs::write(paths.config_json(), newer.to_string()).unwrap();
        (saved, newer)
    }

    /// After a rollback an older image boots with a config.json that a
    /// newer build wrote. Root keeps its password and keys, the file is
    /// left exactly as it was, and the seed waits for the newer image.
    #[test]
    fn config_from_a_newer_build_keeps_root_access_and_is_left_alone() {
        let paths = scratch("newer");
        let mut config: Value = serde_json::from_str(base_config_json()).unwrap();
        config["config_version"] = json!(crate::config::CONFIG_VERSION + 1);
        config["system"]["hostname"] = json!("leaf-07");
        config["system"]["root_password_hash"] = json!("$6$salt$hash");
        config["system"]["ssh_authorized_keys"] = json!(["ssh-ed25519 AAAA a@b"]);
        config["system"]["management"] = json!({ "field_from_the_future": true });
        let written = config.to_string();
        std::fs::write(paths.config_json(), &written).unwrap();
        std::fs::write(paths.seed_file(), "HOSTNAME=from-seed\n").unwrap();

        let (outcome, log) = boot(&paths).unwrap();

        assert_eq!(outcome, Outcome::Deferred, "{log:?}");
        assert!(
            paths.seed_file().exists(),
            "seed must wait for the newer image"
        );
        assert_eq!(
            std::fs::read_to_string(paths.config_json()).unwrap(),
            written
        );
        assert_eq!(
            std::fs::read_to_string(paths.path("etc/hostname")).unwrap(),
            "leaf-07\n"
        );
        assert!(
            std::fs::read_to_string(paths.path("etc/shadow"))
                .unwrap()
                .starts_with("root:$6$salt$hash:"),
        );
        assert_eq!(
            std::fs::read_to_string(paths.path("root/.ssh/authorized_keys")).unwrap(),
            "ssh-ed25519 AAAA a@b\n"
        );
        assert!(
            !paths.path("etc/dhcpcd.conf").exists(),
            "an unreadable management section must leave the image's networking"
        );
        cleanup(&paths);
    }

    /// The root-access fallback keeps a locked root locked, and skips a
    /// key line that validate would refuse.
    #[test]
    fn fallback_keeps_a_locked_root() {
        let paths = scratch("locked");
        std::fs::write(paths.path("etc/shadow"), "root:$6$image$default::0:::::\n").unwrap();
        let mut config: Value = serde_json::from_str(base_config_json()).unwrap();
        config["config_version"] = json!(crate::config::CONFIG_VERSION + 1);
        config["system"]["root_password_hash"] = json!("!");
        config["system"]["ssh_authorized_keys"] =
            json!(["ssh-ed25519 AAAA a@b", "ssh-ed25519 BBBB c@d\rssh-rsa CCCC"]);
        config["system"]["management"] = json!({ "field_from_the_future": true });
        std::fs::write(paths.config_json(), config.to_string()).unwrap();

        let (_, log) = boot(&paths).unwrap();

        assert!(
            std::fs::read_to_string(paths.path("etc/shadow"))
                .unwrap()
                .starts_with("root:!:"),
            "{log:?}"
        );
        assert_eq!(
            std::fs::read_to_string(paths.path("root/.ssh/authorized_keys")).unwrap(),
            "ssh-ed25519 AAAA a@b\n"
        );
        cleanup(&paths);
    }

    /// A config.json whose other sections fail still has its system
    /// section applied, management included.
    #[test]
    fn invalid_config_still_applies_a_good_system_section() {
        let paths = scratch("bad-bootstrap");
        let mut config: Value = serde_json::from_str(factory_config_json()).unwrap();
        config["bootstrap"]["https_port"] = json!(80);
        config["bootstrap"]["http_port"] = json!(80);
        config["system"]["hostname"] = json!("leaf-08");
        std::fs::write(paths.config_json(), config.to_string()).unwrap();

        let (_, log) = boot(&paths).unwrap();

        assert!(
            log.iter().any(|l| l.starts_with("warning: config.json")),
            "{log:?}"
        );
        assert_eq!(
            std::fs::read_to_string(paths.path("etc/hostname")).unwrap(),
            "leaf-08\n"
        );
        assert!(paths.path("etc/dhcpcd.conf").exists(), "{log:?}");
        cleanup(&paths);
    }

    /// An unparseable config.json is never overwritten and the seed is
    /// left in place to retry next boot. /etc stays at the image's
    /// defaults, and the boot carries on.
    #[test]
    fn unparseable_config_json_refuses_to_proceed() {
        let paths = scratch("bad-json");
        std::fs::write(paths.config_json(), "{ not json").unwrap();
        std::fs::write(paths.seed_file(), "HOSTNAME=leaf-01\n").unwrap();

        let (outcome, log) = boot(&paths).unwrap();
        assert_eq!(outcome, Outcome::Deferred, "{log:?}");
        assert!(!paths.path("etc/hostname").exists(), "{log:?}");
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

        let (_, log) = boot(&paths).unwrap();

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

    /// A config in the daemon's own shape: object-form management with
    /// the factory OOB entry, dataplane managed — the state of a box
    /// installed from the current image.
    fn factory_config_json() -> &'static str {
        r#"{
            "bootstrap": { "manage_system": true, "manage_dataplane": true },
            "system": {
                "hostname": "arete",
                "management": { "oob": { "name": "eth0", "ipv4": "dhcp", "ipv6": "slaac", "dns": [] } },
                "users": [{ "username": "admin", "password_hash": "old" }]
            },
            "dataplane": {}
        }"#
    }

    /// The lockout the seed used to allow: MGMT_IFACE naming a switch
    /// port passes the system section's own validation (only the cross
    /// rules know about swp*), and the daemon's boot reapply would
    /// refuse the whole config forever. Fatal zone: nothing written,
    /// seed left for retry.
    #[test]
    fn mgmt_iface_on_a_switch_port_is_fatal() {
        let paths = scratch("cross-swp");
        std::fs::write(paths.config_json(), factory_config_json()).unwrap();
        std::fs::write(paths.seed_file(), "MGMT_IFACE=swp1\nMGMT_IP=dhcp\n").unwrap();

        let (outcome, log) = boot(&paths).unwrap();
        assert_eq!(outcome, Outcome::Deferred, "{log:?}");
        assert!(log.iter().any(|l| l.contains("switch port")), "{log:?}");
        assert_eq!(
            std::fs::read_to_string(paths.config_json()).unwrap(),
            factory_config_json(),
            "config.json must be untouched"
        );
        assert!(
            !std::fs::read_to_string(paths.path("etc/dhcpcd.conf"))
                .unwrap()
                .contains("swp1"),
            "the existing config is applied, not the refused seed"
        );
        assert!(paths.seed_file().exists(), "seed must remain for retry");

        cleanup(&paths);
    }

    /// Same rule for in-band on a box that doesn't manage the
    /// dataplane: the bridge would never exist and the boot reapply
    /// would refuse everything. base_config_json has no
    /// manage_dataplane, so this pins the other cross rule.
    #[test]
    fn inband_seed_without_managed_dataplane_is_fatal() {
        let paths = scratch("cross-inband");
        std::fs::write(paths.config_json(), base_config_json()).unwrap();
        std::fs::write(paths.seed_file(), "MGMT_IFACE=bridge\n").unwrap();

        let (outcome, log) = boot(&paths).unwrap();
        assert_eq!(outcome, Outcome::Deferred, "{log:?}");
        assert!(paths.seed_file().exists());

        cleanup(&paths);
    }

    /// Seeding native in-band keeps the factory OOB slot: the whole
    /// point of the slot model is that claiming one path never costs
    /// the other — an unattended in-band seed keeps eth0 as fallback.
    #[test]
    fn native_inband_seed_keeps_the_oob_slot() {
        let paths = scratch("native-keeps-oob");
        std::fs::write(paths.config_json(), factory_config_json()).unwrap();
        std::fs::write(paths.seed_file(), "MGMT_IFACE=bridge\nMGMT_IP=dhcp\n").unwrap();

        let (_, log) = boot(&paths).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(paths.config_json()).unwrap()).unwrap();
        assert_eq!(
            json["system"]["management"]["oob"]["name"], "eth0",
            "{log:?}"
        );
        assert!(json["system"]["management"]["inband"]["native"].is_object());

        let dhcpcd = std::fs::read_to_string(paths.path("etc/dhcpcd.conf")).unwrap();
        assert!(dhcpcd.contains("allowinterfaces eth0 bridge\n"), "{dhcpcd}");

        cleanup(&paths);
    }

    /// A recovery seed that sets one key must leave every other key of
    /// the slot alone — the exact scenario is a DNS fix on a box with
    /// a static management address and no DHCP server: resetting the
    /// address to DHCP would strand it.
    #[test]
    fn partial_reseed_keeps_the_static_address() {
        let paths = scratch("partial-reseed");
        std::fs::write(paths.config_json(), factory_config_json()).unwrap();
        std::fs::write(
            paths.seed_file(),
            "MGMT_IP=192.168.0.240/24\nMGMT_GATEWAY=192.168.0.1\n",
        )
        .unwrap();
        boot(&paths).unwrap();

        // Second seed: DNS only.
        std::fs::write(paths.seed_file(), "DNS=10.0.0.53\n").unwrap();
        boot(&paths).unwrap();

        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(paths.config_json()).unwrap()).unwrap();
        let oob = &json["system"]["management"]["oob"];
        assert_eq!(oob["ipv4"]["static"]["address"], "192.168.0.240/24");
        assert_eq!(oob["ipv4"]["static"]["gateway"], "192.168.0.1");
        assert_eq!(oob["dns"][0], "10.0.0.53");

        // Third seed: gateway only — the "my default route is wrong"
        // recovery file, which used to be a silent no-op.
        std::fs::write(paths.seed_file(), "MGMT_GATEWAY=192.168.0.254\n").unwrap();
        boot(&paths).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(paths.config_json()).unwrap()).unwrap();
        let oob = &json["system"]["management"]["oob"];
        assert_eq!(oob["ipv4"]["static"]["gateway"], "192.168.0.254");
        assert_eq!(oob["ipv4"]["static"]["address"], "192.168.0.240/24");

        cleanup(&paths);
    }

    /// The MGMT_IFACE veto (module doc): a refused MGMT_IFACE leaves
    /// management exactly as it was, even when other MGMT_* keys came
    /// along.
    #[test]
    fn rejected_mgmt_iface_leaves_management_untouched() {
        let paths = scratch("rejected-iface");
        std::fs::write(paths.config_json(), factory_config_json()).unwrap();
        std::fs::write(
            paths.seed_file(),
            "MGMT_IFACE=bridge.40\nMGMT_IP=10.40.0.5/24\nMGMT_GATEWAY=10.40.0.1\n",
        )
        .unwrap();

        let (_, log) = boot(&paths).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(paths.config_json()).unwrap()).unwrap();
        let oob = &json["system"]["management"]["oob"];
        assert_eq!(oob["name"], "eth0");
        assert_eq!(
            oob["ipv4"], "dhcp",
            "the vlan's static must not land on eth0"
        );
        assert!(log.iter().any(|l| l.contains("can't be seeded")), "{log:?}");

        cleanup(&paths);
    }

    #[test]
    fn ssh_keys_merge_into_config_without_duplicating() {
        let paths = scratch("ssh");
        let mut config: Value = serde_json::from_str(base_config_json()).unwrap();
        config["system"]["ssh_authorized_keys"] = json!(["ssh-ed25519 AAAA a@b"]);
        std::fs::write(paths.config_json(), config.to_string()).unwrap();
        std::fs::write(
            paths.seed_file(),
            "SSH_AUTHORIZED_KEY=ssh-ed25519 AAAA a@b\n\
             SSH_AUTHORIZED_KEY=ssh-ed25519 BBBB c@d\n",
        )
        .unwrap();

        boot(&paths).unwrap();

        let json: Value =
            serde_json::from_str(&std::fs::read_to_string(paths.config_json()).unwrap()).unwrap();
        assert_eq!(
            json["system"]["ssh_authorized_keys"],
            json!(["ssh-ed25519 AAAA a@b", "ssh-ed25519 BBBB c@d"])
        );
        let keys = std::fs::read_to_string(paths.path("root/.ssh/authorized_keys")).unwrap();
        assert_eq!(keys, "ssh-ed25519 AAAA a@b\nssh-ed25519 BBBB c@d\n");

        cleanup(&paths);
    }
}
