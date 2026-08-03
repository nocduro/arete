//! System configuration apply: driving the OS to match the system section.
//!
//! The dataplane's counterpart for everything outside the switching
//! hardware. Same shape as [`bridge`](super::bridge): read observed state,
//! [`plan`] a list of ops against it with no I/O, then execute them in
//! order. Keeping the decision layer pure is what makes it testable
//! without writing to a real `/etc`.
//!
//! Every path is taken from a [`SystemFiles`] root rather than hardcoded,
//! so the tests exercise the same code production does against a scratch
//! directory — the seam `arete-apply-config`'s `ARETE_ROOT` was supposed
//! to provide and never had tests for.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use itertools::Itertools;
use snafu::prelude::*;

use crate::config::system::{Ipv4Mode, Ipv6Mode, SystemConfig};
use crate::persist::atomic_write;

/// Mode for the files this module writes. All of them are read by
/// non-root programs (resolvers, the `hostname` service), so unlike
/// `config.json` they must not be owner-only.
const PUBLIC_MODE: u32 = 0o644;

/// Where the system apply reads and writes.
///
/// `root` is `/` in production. Tests point it at a scratch directory,
/// which is also why the running hostname is written through
/// `/proc/sys/kernel/hostname` rather than `sethostname(2)`: it makes the
/// live change just another path under the root, so a test can assert it
/// happened instead of skipping it.
#[derive(Debug, Clone)]
pub struct SystemFiles {
    root: PathBuf,
}

impl SystemFiles {
    /// The real filesystem.
    pub fn live() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    /// A scratch root, for tests.
    pub fn under(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn hostname(&self) -> PathBuf {
        self.path("etc/hostname")
    }

    fn hosts(&self) -> PathBuf {
        self.path("etc/hosts")
    }

    fn shadow(&self) -> PathBuf {
        self.path("etc/shadow")
    }

    fn dhcpcd_conf(&self) -> PathBuf {
        self.path("etc/dhcpcd.conf")
    }

    /// Whether dhcpcd is running, by pidfile (verified location for
    /// dhcpcd 10 on the switch). Absent means "don't reload" — at seed
    /// time and in tests dhcpcd isn't up yet, and it reads the rendered
    /// file itself when its service starts.
    fn dhcpcd_running(&self) -> bool {
        self.path("run/dhcpcd/pid").exists()
    }

    /// The running kernel's hostname. Writing this is `sethostname(2)`
    /// by another name, and needs no FFI.
    fn live_hostname(&self) -> PathBuf {
        self.path("proc/sys/kernel/hostname")
    }
}

/// Observed OS state, in the same shape the desired config renders to, so
/// [`plan`] is a set of string comparisons rather than a parse.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SystemState {
    /// First line of `/etc/hostname`, trimmed. Empty if absent.
    pub hostname: String,
    /// The running kernel's hostname, trimmed. Empty if unreadable.
    pub live_hostname: String,
    /// Verbatim `/etc/hosts`. Empty if absent.
    pub hosts: String,
    /// Root's password field from `/etc/shadow`. None if the file or
    /// the root line is absent.
    pub root_hash: Option<String>,
    /// Verbatim `/etc/dhcpcd.conf`. Empty if absent.
    pub dhcpcd_conf: String,
}

/// A single change to the OS. Each variant is one observable fact, not
/// necessarily one syscall: `SetHostname` writes the file *and* the
/// running kernel because those are two copies of the same fact and a
/// plan that could apply one without the other would be a plan that can
/// leave the box inconsistent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemOp {
    SetHostname(String),
    WriteHosts(String),
    SetRootPassword(String),
    WriteDhcpcdConf(String),
    ReloadDhcpcd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    /// First: later ops (dhcpcd's DHCP option 12 in particular) want
    /// the new name already in place.
    Hostname = 0,
    /// Independent of everything else; ordered only to be deterministic.
    RootPassword = 1,
    // 2 is reserved for CreateVlanLink: dhcpcd must find the interface
    // when the in-band management work lands.
    /// The file lands before the reload that reads it.
    DhcpcdConf = 3,
    ReloadDhcpcd = 4,
    // 5 is reserved for DeleteVlanLink: dhcpcd releases addressing
    // (the reload) before the link it sat on goes away.
}

impl SystemOp {
    fn phase(&self) -> Phase {
        match self {
            SystemOp::SetHostname(_) | SystemOp::WriteHosts(_) => Phase::Hostname,
            SystemOp::SetRootPassword(_) => Phase::RootPassword,
            SystemOp::WriteDhcpcdConf(_) => Phase::DhcpcdConf,
            SystemOp::ReloadDhcpcd => Phase::ReloadDhcpcd,
        }
    }

    #[cfg(test)]
    fn label(&self) -> &'static str {
        match self {
            SystemOp::SetHostname(_) => "set_hostname",
            SystemOp::WriteHosts(_) => "write_hosts",
            SystemOp::SetRootPassword(_) => "set_root_password",
            SystemOp::WriteDhcpcdConf(_) => "write_dhcpcd_conf",
            SystemOp::ReloadDhcpcd => "reload_dhcpcd",
        }
    }
}

impl std::fmt::Display for SystemOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SystemOp::SetHostname(name) => write!(f, "hostname={name}"),
            SystemOp::WriteHosts(_) => write!(f, "rewrite /etc/hosts"),
            // Never the hash itself: this line lands in the log.
            SystemOp::SetRootPassword(_) => write!(f, "set root password"),
            SystemOp::WriteDhcpcdConf(_) => write!(f, "rewrite /etc/dhcpcd.conf"),
            SystemOp::ReloadDhcpcd => write!(f, "reload dhcpcd"),
        }
    }
}

/// Render `/etc/hosts`.
///
/// The FQDN comes before the short name on each line because that is the
/// order `hostname -f` reads: it takes the first alias, so reversing them
/// would make the fully-qualified name unresolvable locally. The short
/// name is omitted when it *is* the FQDN rather than written twice.
pub fn render_hosts(system: &SystemConfig) -> String {
    let fqdn = system.fqdn();
    let names = if fqdn == system.hostname {
        fqdn
    } else {
        format!("{fqdn} {}", system.hostname)
    };
    format!(
        "# Generated by areted from config.json — edits are overwritten.\n\
         127.0.0.1\tlocalhost {names}\n\
         ::1\t\tlocalhost {names}\n"
    )
}

/// Render `/etc/dhcpcd.conf` from the management section, or None when
/// it is empty — empty means hands-off, and the file (seeded or
/// shipped) is left exactly alone.
///
/// The baseline option block matches the shipped fail-safe config;
/// bench-verified on the SN2410 (dhcpcd 10): a static address replaces
/// a DHCP or earlier static one on reload, superseded addresses are
/// removed, transitions settle in 6-7s (5s of ARP probing).
pub fn render_dhcpcd_conf(system: &SystemConfig) -> Option<String> {
    let mgmt = &system.management;
    if mgmt.is_empty() {
        return None;
    }

    let mut out = String::from(
        "# Generated by areted from config.json — edits are overwritten.\n\
         \n\
         # Only the management interfaces, as a positive list — dhcpcd\n\
         # must never touch the switch ports (swp*).\n",
    );
    let names: Vec<&str> = mgmt.iter().map(|m| m.name.as_str()).collect();
    out.push_str(&format!("allowinterfaces {}\n", names.join(" ")));
    out.push_str(
        "\n\
         hostname\n\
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

    for m in mgmt {
        // A block is only emitted when the interface deviates from the
        // global default (DHCP + SLAAC, DNS from lease/RA).
        let mut block = String::new();
        match &m.ipv4 {
            Ipv4Mode::Dhcp => {}
            Ipv4Mode::Static { address, gateway } => {
                block.push_str(&format!("static ip_address={address}\n"));
                if let Some(gw) = gateway {
                    block.push_str(&format!("static routers={gw}\n"));
                }
            }
            Ipv4Mode::None => block.push_str("noipv4\n"),
        }
        match &m.ipv6 {
            Ipv6Mode::Slaac => {}
            // RAs keep being processed alongside the static address:
            // the v6 default route and RDNSS still arrive that way.
            Ipv6Mode::Static { address } => {
                block.push_str(&format!("static ip6_address={address}\n"));
            }
            Ipv6Mode::None => block.push_str("noipv6\n"),
        }
        if !m.dns.is_empty() {
            let servers: Vec<String> = m.dns.iter().map(ToString::to_string).collect();
            block.push_str("# Static DNS wins over lease/RA-provided servers.\n");
            block.push_str(&format!(
                "static domain_name_servers={}\n",
                servers.join(" ")
            ));
        }
        if !block.is_empty() {
            out.push_str(&format!("\ninterface {}\n", m.name));
            out.push_str(&block);
        }
    }
    Some(out)
}

/// The ops needed to move `actual` to `desired`. Pure and infallible: no
/// I/O, so it is callable from a test with no filesystem and no root.
pub fn plan(desired: &SystemConfig, actual: &SystemState) -> Vec<SystemOp> {
    let mut ops = Vec::new();

    // Both copies are compared, so an out-of-band `hostname leaf-99`
    // (which changes only the running kernel) is corrected on the next
    // reconcile instead of persisting until the next reboot.
    if desired.hostname != actual.hostname || desired.hostname != actual.live_hostname {
        ops.push(SystemOp::SetHostname(desired.hostname.clone()));
    }

    let hosts = render_hosts(desired);
    if hosts != actual.hosts {
        ops.push(SystemOp::WriteHosts(hosts));
    }

    // None means "leave root's entry entirely alone", not "no
    // password": absence must never plan a write, or a config that
    // simply omits the field would lock root out.
    if let Some(hash) = &desired.root_password_hash
        && actual.root_hash.as_deref() != Some(hash)
    {
        ops.push(SystemOp::SetRootPassword(hash.clone()));
    }

    // The write and the reload travel together: an unchanged render
    // plans neither, so a converged boot never bounces dhcpcd (each
    // reload is a full ~6s interface reconfiguration).
    if let Some(rendered) = render_dhcpcd_conf(desired)
        && rendered != actual.dhcpcd_conf
    {
        ops.push(SystemOp::WriteDhcpcdConf(rendered));
        ops.push(SystemOp::ReloadDhcpcd);
    }

    ops.sort_by_key(|op| op.phase());
    ops
}

/// Read the OS state [`plan`] diffs against.
///
/// A missing file reads as empty rather than failing: a fresh box has no
/// `/etc/hosts` yet, and "absent" and "wrong" both want the same op.
pub fn read_current(files: &SystemFiles) -> Result<SystemState, SystemApplyError> {
    Ok(SystemState {
        hostname: read_trimmed(&files.hostname())?,
        live_hostname: read_trimmed(&files.live_hostname())?,
        hosts: read_optional(&files.hosts())?,
        root_hash: root_hash_of(&read_optional(&files.shadow())?),
        dhcpcd_conf: read_optional(&files.dhcpcd_conf())?,
    })
}

/// Root's password field from shadow file contents, or None if there
/// is no root line.
fn root_hash_of(shadow: &str) -> Option<String> {
    let rest = shadow.lines().find_map(|l| l.strip_prefix("root:"))?;
    Some(rest.split(':').next().unwrap_or("").to_string())
}

fn read_optional(path: &Path) -> Result<String, SystemApplyError> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(source) => Err(SystemApplyError::Read {
            source,
            path: path.to_owned(),
        }),
    }
}

fn read_trimmed(path: &Path) -> Result<String, SystemApplyError> {
    Ok(read_optional(path)?
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string())
}

fn execute_op(files: &SystemFiles, op: &SystemOp) -> Result<(), SystemApplyError> {
    match op {
        SystemOp::SetHostname(name) => {
            write_file(&files.hostname(), format!("{name}\n").as_bytes())?;
            // procfs rejects a rename onto it, so this one cannot go
            // through the atomic path — and does not need to: the write is
            // a single sysctl store, not a file that can be torn.
            let path = files.live_hostname();
            std::fs::write(&path, name.as_bytes()).context(WriteSnafu { path })
        }
        SystemOp::WriteHosts(contents) => write_file(&files.hosts(), contents.as_bytes()),
        SystemOp::SetRootPassword(hash) => set_root_password(files, hash),
        SystemOp::WriteDhcpcdConf(contents) => {
            write_file(&files.dhcpcd_conf(), contents.as_bytes())
        }
        SystemOp::ReloadDhcpcd => reload_dhcpcd(files),
    }
}

/// Tell the running dhcpcd to re-read its config and rebind — the
/// bench-verified mechanism (`dhcpcd -n`, a short-lived control client;
/// areted never parents dhcpcd). Not running is fine: at boot and at
/// seed time dhcpcd reads the freshly rendered file when its service
/// starts, so there is nothing to reload.
fn reload_dhcpcd(files: &SystemFiles) -> Result<(), SystemApplyError> {
    if !files.dhcpcd_running() {
        tracing::info!("dhcpcd not running; it will read the rendered config at startup");
        return Ok(());
    }
    let status = std::process::Command::new("dhcpcd")
        .arg("-n")
        .status()
        .map_err(|source| SystemApplyError::DhcpcdExec { source })?;
    ensure!(
        status.success(),
        DhcpcdReloadSnafu {
            status: status.code().unwrap_or(-1)
        }
    );
    Ok(())
}

/// Replace root's password field in the shadow file, leaving every
/// other line — and every other field of root's line — untouched.
///
/// Unlike the other writes, a missing file or a missing root line is an
/// error, not something to create: fabricating an /etc/shadow would
/// mean inventing entries for every system account, and a box in that
/// state needs an operator, not a guess.
fn set_root_password(files: &SystemFiles, hash: &str) -> Result<(), SystemApplyError> {
    let path = files.shadow();
    let read_err = |source| SystemApplyError::Read {
        source,
        path: path.clone(),
    };
    let current = std::fs::read_to_string(&path).map_err(read_err)?;

    let mut found = false;
    let rewritten: String = current
        .lines()
        .map(|line| match line.strip_prefix("root:") {
            Some(rest) => {
                found = true;
                let aging = rest.split_once(':').map_or("", |(_, aging)| aging);
                format!("root:{hash}:{aging}\n")
            }
            None => format!("{line}\n"),
        })
        .collect();
    ensure!(found, NoRootEntrySnafu { path: path.clone() });

    // The write must not change what it doesn't own: shadow is not
    // 0644-world-readable like the other files here, and its group
    // (shadow on Alpine) came from the package, not from us — so both
    // mode and ownership are carried over from the existing file.
    let meta = std::fs::metadata(&path).map_err(read_err)?;
    let write_err = |source| SystemApplyError::Write {
        source,
        path: path.clone(),
    };
    atomic_write(
        &path,
        rewritten.as_bytes(),
        meta.permissions().mode() & 0o7777,
    )
    .map_err(write_err)?;
    std::os::unix::fs::chown(&path, Some(meta.uid()), Some(meta.gid())).map_err(write_err)
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), SystemApplyError> {
    atomic_write(path, bytes, PUBLIC_MODE).context(WriteSnafu {
        path: path.to_owned(),
    })
}

/// Drive the OS to `desired`.
///
/// Forward-only, like the port reconcile: an op that fails aborts the
/// rest and the unwind happens one layer up in
/// [`ConfigStore`](crate::config::ConfigStore), which is the only place
/// that knows the previous config.
pub fn reconcile(
    files: &SystemFiles,
    desired: &SystemConfig,
    actual: &SystemState,
) -> Result<(), SystemApplyError> {
    let ops = plan(desired, actual);
    if ops.is_empty() {
        return Ok(());
    }
    tracing::info!(
        "system: {}",
        ops.iter().map(ToString::to_string).join(" → ")
    );
    for op in &ops {
        execute_op(files, op)?;
    }
    Ok(())
}

/// Drive the OS to `desired`, reading current state first.
pub fn apply_all(files: &SystemFiles, desired: &SystemConfig) -> Result<(), SystemApplyError> {
    let actual = read_current(files)?;
    reconcile(files, desired, &actual)
}

#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum SystemApplyError {
    #[snafu(display("failed to read {}: {source}", path.display()))]
    Read {
        source: std::io::Error,
        path: PathBuf,
    },

    #[snafu(display("failed to write {}: {source}", path.display()))]
    Write {
        source: std::io::Error,
        path: PathBuf,
    },

    #[snafu(display("{} has no root entry to set a password on", path.display()))]
    NoRootEntry { path: PathBuf },

    #[snafu(display("failed to run dhcpcd -n: {source}"))]
    DhcpcdExec { source: std::io::Error },

    #[snafu(display("dhcpcd -n exited with status {status}"))]
    DhcpcdReload { status: i32 },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::system::{ManagementIface, UserEntry};

    fn config(hostname: &str, domain: &str) -> SystemConfig {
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

    fn op_labels(ops: &[SystemOp]) -> Vec<&'static str> {
        ops.iter().map(SystemOp::label).collect()
    }

    /// A scratch root with the directories the apply writes into, so the
    /// live-hostname write lands somewhere assertable instead of being
    /// skipped in tests.
    fn scratch(tag: &str) -> SystemFiles {
        let root =
            std::env::temp_dir().join(format!("areted-sysapply-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
        SystemFiles::under(root)
    }

    fn cleanup(files: &SystemFiles) {
        let _ = std::fs::remove_dir_all(&files.root);
    }

    /// An OS already matching the config must produce no ops at all. This
    /// is the boot path: areted reapplies on startup, and a box whose
    /// /etc already agrees must not be rewritten (and, once dhcpcd is in
    /// the plan, must not be bounced).
    #[test]
    fn converged_state_plans_nothing() {
        let desired = config("leaf-01", "example.net");
        let actual = SystemState {
            hostname: "leaf-01".into(),
            live_hostname: "leaf-01".into(),
            hosts: render_hosts(&desired),
            root_hash: None,
            dhcpcd_conf: String::new(),
        };
        assert!(plan(&desired, &actual).is_empty());
    }

    #[test]
    fn fresh_box_plans_everything() {
        let desired = config("leaf-01", "example.net");
        let ops = plan(&desired, &SystemState::default());
        assert_eq!(op_labels(&ops), vec!["set_hostname", "write_hosts"]);
    }

    /// The reason `live_hostname` is in `SystemState` at all: `hostname
    /// leaf-99` on the console changes only the running kernel, leaving
    /// /etc/hostname correct. Diffing the file alone would call that
    /// converged and leave the box answering to the wrong name until it
    /// rebooted.
    #[test]
    fn out_of_band_live_hostname_is_corrected() {
        let desired = config("leaf-01", "");
        let actual = SystemState {
            hostname: "leaf-01".into(),
            live_hostname: "leaf-99".into(),
            hosts: render_hosts(&desired),
            root_hash: None,
            dhcpcd_conf: String::new(),
        };
        assert_eq!(
            plan(&desired, &actual),
            vec![SystemOp::SetHostname("leaf-01".into())]
        );
    }

    /// A hand-edited /etc/hosts is reverted without touching the
    /// hostname: the two are separate ops precisely so drift in one does
    /// not drag the other through a rewrite.
    #[test]
    fn hosts_drift_alone_plans_only_the_hosts_write() {
        let desired = config("leaf-01", "");
        let actual = SystemState {
            hostname: "leaf-01".into(),
            live_hostname: "leaf-01".into(),
            hosts: "127.0.0.1 something-else\n".into(),
            root_hash: None,
            dhcpcd_conf: String::new(),
        };
        assert_eq!(op_labels(&plan(&desired, &actual)), vec!["write_hosts"]);
    }

    /// `hostname -f` takes the first alias on the matching line, so the
    /// FQDN has to precede the short name.
    #[test]
    fn hosts_puts_the_fqdn_before_the_short_name() {
        let rendered = render_hosts(&config("leaf-01", "example.net"));
        assert!(
            rendered.contains("127.0.0.1\tlocalhost leaf-01.example.net leaf-01\n"),
            "got {rendered}"
        );
        assert!(rendered.contains("::1\t\tlocalhost leaf-01.example.net leaf-01\n"));
    }

    /// With no domain the FQDN *is* the hostname, and writing it twice
    /// would be noise in a file operators read.
    #[test]
    fn hosts_does_not_repeat_a_bare_hostname() {
        let rendered = render_hosts(&config("arete", ""));
        assert!(
            rendered.contains("127.0.0.1\tlocalhost arete\n"),
            "got {rendered}"
        );
        assert!(!rendered.contains("arete arete"));
    }

    /// The whole loop against a real filesystem: apply, then re-read and
    /// confirm the plan is empty — the property that makes the boot-time
    /// reapply a no-op on a converged box.
    #[test]
    fn apply_then_reread_converges() {
        let files = scratch("converge");
        let desired = config("leaf-01", "example.net");

        apply_all(&files, &desired).unwrap();

        assert_eq!(
            std::fs::read_to_string(files.hostname()).unwrap(),
            "leaf-01\n"
        );
        assert_eq!(
            std::fs::read_to_string(files.live_hostname()).unwrap(),
            "leaf-01"
        );
        assert_eq!(
            std::fs::read_to_string(files.hosts()).unwrap(),
            render_hosts(&desired)
        );

        let actual = read_current(&files).unwrap();
        assert!(
            plan(&desired, &actual).is_empty(),
            "second apply must be a no-op"
        );

        cleanup(&files);
    }

    /// /etc/hostname and /etc/hosts are read by non-root programs, so a
    /// 0600 write would break them. `atomic_write_private`'s mode is
    /// correct for config.json and wrong here.
    #[test]
    fn written_files_are_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let files = scratch("modes");

        apply_all(&files, &config("leaf-01", "")).unwrap();

        for path in [files.hostname(), files.hosts()] {
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o644, "{} has mode {mode:o}", path.display());
        }

        cleanup(&files);
    }

    /// Reading state must not require the files to exist — a fresh box
    /// has no /etc/hosts, and failing there would make the first apply
    /// impossible.
    #[test]
    fn read_current_tolerates_missing_files() {
        let root =
            std::env::temp_dir().join(format!("areted-sysapply-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let files = SystemFiles::under(&root);

        assert_eq!(read_current(&files).unwrap(), SystemState::default());

        std::fs::remove_dir_all(&root).unwrap();
    }

    /// /etc/hostname may carry a trailing newline (we write one) and
    /// nothing else on later lines; the comparison has to see the label,
    /// not the bytes, or every plan would contain a spurious rewrite.
    #[test]
    fn hostname_is_read_as_a_trimmed_first_line() {
        let files = scratch("trim");
        std::fs::write(files.hostname(), "leaf-01\n# a comment\n").unwrap();
        std::fs::write(files.live_hostname(), "leaf-01\n").unwrap();

        let actual = read_current(&files).unwrap();
        assert_eq!(actual.hostname, "leaf-01");
        assert_eq!(actual.live_hostname, "leaf-01");

        cleanup(&files);
    }

    const SHADOW_FIXTURE: &str = "root:!::0:::::\n\
                                  bin:!::0:::::\n\
                                  operator:$6$other$hash:19000:0:99999:7:::\n";

    /// None is "leave root alone", not "no password" — a config that
    /// omits the field must never plan a shadow write, whatever the
    /// box's current hash is.
    #[test]
    fn absent_root_hash_never_plans_a_shadow_write() {
        let desired = config("leaf-01", "");
        let actual = SystemState {
            hostname: "leaf-01".into(),
            live_hostname: "leaf-01".into(),
            hosts: render_hosts(&desired),
            root_hash: Some("$6$whatever$is-there".into()),
            dhcpcd_conf: String::new(),
        };
        assert!(plan(&desired, &actual).is_empty());
    }

    #[test]
    fn root_password_planned_only_when_the_hash_differs() {
        let mut desired = config("leaf-01", "");
        desired.root_password_hash = Some("$6$new$hash".into());
        let converged = SystemState {
            hostname: "leaf-01".into(),
            live_hostname: "leaf-01".into(),
            hosts: render_hosts(&desired),
            root_hash: Some("$6$new$hash".into()),
            dhcpcd_conf: String::new(),
        };
        assert!(plan(&desired, &converged).is_empty());

        let stale = SystemState {
            root_hash: Some("$6$old$hash".into()),
            ..converged
        };
        assert_eq!(
            op_labels(&plan(&desired, &stale)),
            vec!["set_root_password"]
        );
    }

    /// Phase order: the hostname ops come first (dhcpcd's option 12
    /// wants the new name in place); the password is independent but
    /// must sort deterministically.
    #[test]
    fn root_password_sorts_after_the_hostname_ops() {
        let mut desired = config("leaf-01", "");
        desired.root_password_hash = Some("$6$new$hash".into());
        let ops = plan(&desired, &SystemState::default());
        assert_eq!(
            op_labels(&ops),
            vec!["set_hostname", "write_hosts", "set_root_password"]
        );
    }

    /// The write touches exactly one field of one line: other accounts,
    /// root's aging fields, and the file's own mode all survive — this
    /// file belongs to the OS, areted only owns root's second field.
    #[test]
    fn set_root_password_rewrites_only_roots_hash_field() {
        let files = scratch("shadow");
        std::fs::write(files.shadow(), SHADOW_FIXTURE).unwrap();
        std::fs::set_permissions(files.shadow(), std::fs::Permissions::from_mode(0o640)).unwrap();

        let mut desired = config("leaf-01", "");
        desired.root_password_hash = Some("$6$new$hash".into());
        apply_all(&files, &desired).unwrap();

        let shadow = std::fs::read_to_string(files.shadow()).unwrap();
        assert_eq!(
            shadow,
            "root:$6$new$hash::0:::::\n\
             bin:!::0:::::\n\
             operator:$6$other$hash:19000:0:99999:7:::\n"
        );
        let mode = std::fs::metadata(files.shadow())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640, "shadow must keep its own mode");

        // And the loop closes: a re-read plans nothing.
        let actual = read_current(&files).unwrap();
        assert!(plan(&desired, &actual).is_empty());

        cleanup(&files);
    }

    /// A shadow file without a root entry is broken in a way areted
    /// must not paper over by inventing one — error, naming the file.
    #[test]
    fn shadow_without_root_entry_is_an_error() {
        let files = scratch("shadow-no-root");
        std::fs::write(files.shadow(), "bin:!::0:::::\n").unwrap();

        let mut desired = config("leaf-01", "");
        desired.root_password_hash = Some("$6$new$hash".into());
        let err = apply_all(&files, &desired).unwrap_err();

        assert!(
            matches!(err, SystemApplyError::NoRootEntry { .. }),
            "got {err}"
        );
        cleanup(&files);
    }

    fn mgmt(name: &str, ipv4: Ipv4Mode, ipv6: Ipv6Mode, dns: &[&str]) -> ManagementIface {
        ManagementIface {
            name: name.into(),
            ipv4,
            ipv6,
            dns: dns.iter().map(|d| d.parse().unwrap()).collect(),
        }
    }

    /// Empty management is hands-off: no render, and no ops even when
    /// the observed file says something else entirely — whatever the
    /// seed or the shipped baseline put there is not areted's to touch
    /// until the operator opts in.
    #[test]
    fn empty_management_never_touches_dhcpcd_conf() {
        let desired = config("leaf-01", "");
        assert_eq!(render_dhcpcd_conf(&desired), None);

        let actual = SystemState {
            hostname: "leaf-01".into(),
            live_hostname: "leaf-01".into(),
            hosts: render_hosts(&desired),
            root_hash: None,
            dhcpcd_conf: "# hand-written, not areted's business\n".into(),
        };
        assert!(plan(&desired, &actual).is_empty());
    }

    /// The full render, pinned byte-for-byte: this string IS the
    /// contract with dhcpcd, and the bench results (address replaces,
    /// superseded removed, 6-7s settle) were measured against exactly
    /// this option set.
    #[test]
    fn golden_render_static_everything_plus_a_default_iface() {
        let mut desired = config("leaf-01", "");
        desired.management = vec![
            mgmt(
                "eth0",
                Ipv4Mode::Static {
                    address: "10.0.0.2/24".parse().unwrap(),
                    gateway: Some("10.0.0.1".parse().unwrap()),
                },
                Ipv6Mode::Static {
                    address: "2001:db8::2/64".parse().unwrap(),
                },
                &["10.0.0.53", "2001:db8::53"],
            ),
            mgmt("eth1", Ipv4Mode::Dhcp, Ipv6Mode::Slaac, &[]),
        ];

        let expected = "\
# Generated by areted from config.json — edits are overwritten.

# Only the management interfaces, as a positive list — dhcpcd
# must never touch the switch ports (swp*).
allowinterfaces eth0 eth1

hostname
slaac hwaddr
noipv4ll
duid
persistent
option rapid_commit
option interface_mtu
require dhcp_server_identifier
option domain_name_servers, domain_name, domain_search
option classless_static_routes

interface eth0
static ip_address=10.0.0.2/24
static routers=10.0.0.1
static ip6_address=2001:db8::2/64
# Static DNS wins over lease/RA-provided servers.
static domain_name_servers=10.0.0.53 2001:db8::53
";
        assert_eq!(render_dhcpcd_conf(&desired).unwrap(), expected);
    }

    /// The shipped baseline IS the render of the shipped default config
    /// (management: eth0, DHCP + SLAAC), byte for byte — so the first
    /// boot of a fresh image plans no dhcpcd ops and never bounces the
    /// daemon. If this fails, one of the two files changed without the
    /// other: rootfs/overlay/etc/dhcpcd.conf is the render target, not
    /// an independent config.
    #[test]
    fn shipped_dhcpcd_conf_matches_the_default_render() {
        let mut desired = config("arete", "");
        desired.management = vec![mgmt("eth0", Ipv4Mode::Dhcp, Ipv6Mode::Slaac, &[])];
        assert_eq!(
            render_dhcpcd_conf(&desired).unwrap(),
            include_str!("../../../rootfs/overlay/etc/dhcpcd.conf")
        );
    }

    /// An all-default interface renders no block — the global options
    /// already say DHCP + SLAAC — and the disabled modes render their
    /// per-interface opt-outs.
    #[test]
    fn render_covers_the_mode_matrix() {
        let mut desired = config("leaf-01", "");
        desired.management = vec![mgmt("eth0", Ipv4Mode::Dhcp, Ipv6Mode::Slaac, &[])];
        let conf = render_dhcpcd_conf(&desired).unwrap();
        assert!(
            !conf.contains("interface eth0"),
            "default iface needs no block:\n{conf}"
        );

        desired.management = vec![mgmt("eth0", Ipv4Mode::None, Ipv6Mode::None, &[])];
        let conf = render_dhcpcd_conf(&desired).unwrap();
        assert!(conf.contains("interface eth0\nnoipv4\nnoipv6\n"), "{conf}");

        // Static v4 without a gateway renders no routers line.
        desired.management = vec![mgmt(
            "eth0",
            Ipv4Mode::Static {
                address: "10.0.0.2/24".parse().unwrap(),
                gateway: None,
            },
            Ipv6Mode::Slaac,
            &[],
        )];
        let conf = render_dhcpcd_conf(&desired).unwrap();
        assert!(conf.contains("static ip_address=10.0.0.2/24\n"));
        assert!(!conf.contains("static routers"), "{conf}");
    }

    /// The write and the reload plan together, once, after everything
    /// else — and not at all when the rendered text matches what is on
    /// disk, so a converged boot never bounces dhcpcd.
    #[test]
    fn dhcpcd_ops_plan_only_on_a_changed_render() {
        let mut desired = config("leaf-01", "");
        desired.root_password_hash = Some("$6$new$hash".into());
        desired.management = vec![mgmt("eth0", Ipv4Mode::Dhcp, Ipv6Mode::Slaac, &[])];

        let ops = plan(&desired, &SystemState::default());
        assert_eq!(
            op_labels(&ops),
            vec![
                "set_hostname",
                "write_hosts",
                "set_root_password",
                "write_dhcpcd_conf",
                "reload_dhcpcd"
            ]
        );

        let converged = SystemState {
            hostname: "leaf-01".into(),
            live_hostname: "leaf-01".into(),
            hosts: render_hosts(&desired),
            root_hash: Some("$6$new$hash".into()),
            dhcpcd_conf: render_dhcpcd_conf(&desired).unwrap(),
        };
        assert!(plan(&desired, &converged).is_empty());
    }

    /// The apply against a scratch root: the conf lands world-readable
    /// and the reload is skipped when dhcpcd isn't running (no pidfile)
    /// — the seed-time and boot-time case, where dhcpcd reads the file
    /// itself at service start.
    #[test]
    fn dhcpcd_conf_applies_and_reload_skips_without_a_daemon() {
        let files = scratch("dhcpcd");
        let mut desired = config("leaf-01", "");
        desired.management = vec![mgmt("eth0", Ipv4Mode::Dhcp, Ipv6Mode::Slaac, &[])];

        apply_all(&files, &desired).unwrap();

        assert_eq!(
            std::fs::read_to_string(files.dhcpcd_conf()).unwrap(),
            render_dhcpcd_conf(&desired).unwrap()
        );
        let mode = std::fs::metadata(files.dhcpcd_conf())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);

        let actual = read_current(&files).unwrap();
        assert!(
            plan(&desired, &actual).is_empty(),
            "second apply must be a no-op"
        );

        cleanup(&files);
    }

    /// A failing op returns an error naming the path, and does not
    /// continue: the unwind belongs to the store, which needs to know the
    /// apply stopped.
    #[test]
    fn a_failed_write_names_the_path() {
        let files = SystemFiles::under("/nonexistent-areted-test-root");
        let err = apply_all(&files, &config("leaf-01", "")).unwrap_err();
        assert!(
            matches!(err, SystemApplyError::Write { .. }),
            "expected a write error, got {err}"
        );
        assert!(err.to_string().contains("etc/hostname"), "got {err}");
    }
}
