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
//! directory.
//!
//! This module owns the op vocabulary, the plan, and the execute loop.
//! The /etc renders live in [`render`]; the in-band management link
//! has a doctrine of its own and lives in [`inband`].

pub mod inband;
pub mod render;

#[cfg(test)]
mod fixtures;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use itertools::Itertools;
use netlink_arena::Netlink;
use netlink_arena::error::Error as NetlinkError;
use netlink_arena::rtnetlink::bridge_vlan::{AddBridgeVlans, DelBridgeVlans};
use netlink_arena::rtnetlink::link::{DeleteLink, NewLink};
use netlink_arena::types::BridgeVlanEntry;
use snafu::prelude::*;

use crate::config::system::SystemConfig;
use crate::persist::atomic_write;

pub use inband::{LinkState, ObservedBridge, ObservedVlan};
pub use render::{render_authorized_keys, render_dhcpcd_conf, render_hosts};

use inband::{plan_inband, read_links, resolve_link, resolve_vlan_link, vlan_link_up};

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

    fn ssh_dir(&self) -> PathBuf {
        self.path("root/.ssh")
    }

    fn authorized_keys(&self) -> PathBuf {
        self.path("root/.ssh/authorized_keys")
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
    /// Verbatim `/root/.ssh/authorized_keys`. Empty if absent.
    pub authorized_keys: String,
    /// Verbatim `/etc/dhcpcd.conf`. Empty if absent.
    pub dhcpcd_conf: String,
    /// The netlink half, observed by [`read_current`] when it has a
    /// handle. `None` means the kernel was not observed at all, and
    /// [`plan`] must not touch vlans (see the [`inband`] module doc).
    pub links: Option<LinkState>,
}

/// A single change to the OS. Each variant is one observable fact, not
/// necessarily one syscall: `SetHostname` writes the file *and* the
/// running kernel — two copies of one fact, applied together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemOp {
    SetHostname(String),
    WriteHosts(String),
    SetRootPassword(String),
    WriteAuthorizedKeys(String),
    /// The bridge device itself joins `vid` (a `self` entry) — without
    /// it, tagged frames are never passed up to the vlan link the next
    /// op creates.
    AddBridgeVid {
        bridge: String,
        vid: u16,
    },
    /// Make the link named `name` a vlan of (`parent`, `vid`), up.
    /// Replaces a same-named link that doesn't match, and brings the
    /// result up — several netlink calls, one observable fact, like
    /// `SetHostname`'s two writes.
    CreateVlanLink {
        name: String,
        parent: String,
        vid: u16,
    },
    /// Bring an existing, otherwise-converged vlan link admin-up. The
    /// kernel only auto-ups a vlan on its parent's down→up transition,
    /// so a link created under an already-up bridge (or downed by
    /// hand) stays down until someone says otherwise.
    SetLinkUp {
        name: String,
    },
    WriteDhcpcdConf(String),
    ReloadDhcpcd,
    DeleteVlanLink {
        name: String,
    },
    /// The counterpart of `AddBridgeVid`, for a vid no configured vlan
    /// uses anymore.
    DeleteBridgeVid {
        bridge: String,
        vid: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    /// First: later ops (dhcpcd's DHCP option 12 in particular) want
    /// the new name already in place.
    Hostname = 0,
    /// Root's password and ssh keys. Independent of everything else;
    /// ordered only to be deterministic.
    RootAccess = 1,
    /// The file lands before the vlan ops: a conf naming a link that
    /// doesn't exist yet is harmless, and a failed vlan op must not
    /// block the conf ("no hostages", config/mod.rs). Only the
    /// *reload* has to wait for the links.
    DhcpcdConf = 2,
    /// New vlan links exist before the dhcpcd reload goes looking for
    /// them.
    VlanCreate = 3,
    ReloadDhcpcd = 4,
    /// Stale vlan links go away only after the reload has been issued
    /// — courtesy order, not a correctness need: dhcpcd handles a
    /// disappearing interface.
    VlanDelete = 5,
}

impl SystemOp {
    fn phase(&self) -> Phase {
        match self {
            SystemOp::SetHostname(_) | SystemOp::WriteHosts(_) => Phase::Hostname,
            SystemOp::SetRootPassword(_) | SystemOp::WriteAuthorizedKeys(_) => Phase::RootAccess,
            SystemOp::AddBridgeVid { .. }
            | SystemOp::CreateVlanLink { .. }
            | SystemOp::SetLinkUp { .. } => Phase::VlanCreate,
            SystemOp::WriteDhcpcdConf(_) => Phase::DhcpcdConf,
            SystemOp::ReloadDhcpcd => Phase::ReloadDhcpcd,
            SystemOp::DeleteVlanLink { .. } | SystemOp::DeleteBridgeVid { .. } => Phase::VlanDelete,
        }
    }

    #[cfg(test)]
    fn label(&self) -> &'static str {
        match self {
            SystemOp::SetHostname(_) => "set_hostname",
            SystemOp::WriteHosts(_) => "write_hosts",
            SystemOp::SetRootPassword(_) => "set_root_password",
            SystemOp::WriteAuthorizedKeys(_) => "write_authorized_keys",
            SystemOp::AddBridgeVid { .. } => "add_bridge_vid",
            SystemOp::CreateVlanLink { .. } => "create_vlan_link",
            SystemOp::SetLinkUp { .. } => "set_link_up",
            SystemOp::WriteDhcpcdConf(_) => "write_dhcpcd_conf",
            SystemOp::ReloadDhcpcd => "reload_dhcpcd",
            SystemOp::DeleteVlanLink { .. } => "delete_vlan_link",
            SystemOp::DeleteBridgeVid { .. } => "delete_bridge_vid",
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
            SystemOp::WriteAuthorizedKeys(_) => write!(f, "rewrite root's authorized_keys"),
            SystemOp::AddBridgeVid { bridge, vid } => write!(f, "{bridge} joins vid {vid}"),
            SystemOp::CreateVlanLink { name, parent, vid } => {
                write!(f, "create {name} (vlan {vid} on {parent})")
            }
            SystemOp::SetLinkUp { name } => write!(f, "bring {name} up"),
            SystemOp::WriteDhcpcdConf(_) => write!(f, "rewrite /etc/dhcpcd.conf"),
            SystemOp::ReloadDhcpcd => write!(f, "reload dhcpcd"),
            SystemOp::DeleteVlanLink { name } => write!(f, "delete vlan link {name}"),
            SystemOp::DeleteBridgeVid { bridge, vid } => write!(f, "{bridge} leaves vid {vid}"),
        }
    }
}

/// The ops needed to move `actual` to `desired`. Pure and infallible: no
/// I/O, so it is callable from a test with no filesystem and no root.
pub fn plan(desired: &SystemConfig, actual: &SystemState) -> Vec<SystemOp> {
    let mut ops = Vec::new();

    if desired.hostname != actual.hostname || desired.hostname != actual.live_hostname {
        ops.push(SystemOp::SetHostname(desired.hostname.clone()));
    }

    let hosts = render_hosts(desired);
    if hosts != actual.hosts {
        ops.push(SystemOp::WriteHosts(hosts));
    }

    // None means "leave root's entry entirely alone", not "no password"
    if let Some(hash) = &desired.root_password_hash
        && actual.root_hash.as_deref() != Some(hash)
    {
        ops.push(SystemOp::SetRootPassword(hash.clone()));
    }

    if !desired.ssh_authorized_keys.is_empty() {
        let keys = render_authorized_keys(desired);
        if keys != actual.authorized_keys {
            ops.push(SystemOp::WriteAuthorizedKeys(keys));
        }
    }

    if let Some(rendered) = render_dhcpcd_conf(desired)
        && rendered != actual.dhcpcd_conf
    {
        ops.push(SystemOp::WriteDhcpcdConf(rendered));
        ops.push(SystemOp::ReloadDhcpcd);
    }

    plan_inband(desired, actual, &mut ops);

    ops.sort_by_key(|op| op.phase());
    ops
}

/// Read the OS state [`plan`] diffs against.
///
/// A missing file reads as empty rather than failing: a fresh box has no
/// `/etc/hosts` yet, and "absent" and "wrong" both want the same op.
/// Without a handle the kernel goes unobserved (`links: None`) and the
/// plan leaves vlans alone entirely. A handle whose dumps *fail* is
/// treated the same way, loudly: the semantics for an unobserved kernel
/// are already defined and safe, and a transient netlink error must not
/// take the file half (hostname, shadow, the conf) down with it.
pub fn read_current(
    files: &SystemFiles,
    netlink: Option<&mut Netlink>,
) -> Result<SystemState, SystemApplyError> {
    let links = netlink.and_then(|m| match read_links(m) {
        Ok(links) => Some(links),
        Err(e) => {
            tracing::warn!("kernel unobserved ({e}); vlan reconcile skipped this pass");
            None
        }
    });
    Ok(SystemState {
        hostname: read_trimmed(&files.hostname())?,
        live_hostname: read_trimmed(&files.live_hostname())?,
        hosts: read_optional(&files.hosts())?,
        root_hash: root_hash_of(&read_optional(&files.shadow())?),
        authorized_keys: read_optional(&files.authorized_keys())?,
        dhcpcd_conf: read_optional(&files.dhcpcd_conf())?,
        links,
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

fn execute_op(
    files: &SystemFiles,
    netlink: &mut Option<&mut Netlink>,
    op: &SystemOp,
) -> Result<(), SystemApplyError> {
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
        SystemOp::WriteAuthorizedKeys(keys) => write_authorized_keys(files, keys),
        SystemOp::AddBridgeVid { bridge, vid } => {
            let netlink = need_netlink(netlink, op)?;
            let index = resolve_link(netlink, bridge)?.context(InterfaceNotFoundSnafu {
                name: bridge.clone(),
            })?;
            netlink
                .apply(&AddBridgeVlans {
                    index,
                    vlans: &[BridgeVlanEntry::trunk_tagged(*vid)],
                    on_self: true,
                })
                .context(NetlinkSnafu { op: op.to_string() })
        }
        SystemOp::CreateVlanLink { name, parent, vid } => {
            let netlink = need_netlink(netlink, op)?;
            // Parent first: if it is gone, fail before deleting anything.
            let parent_index = resolve_link(netlink, parent)?.context(InterfaceNotFoundSnafu {
                name: parent.clone(),
            })?;
            // A same-named vlan link that got here is wrong (the plan
            // skips this op when it matches), and a vlan's vid/parent
            // can't change in place — replace it. Vlan-kind only: a
            // name collision with any other kind of link is not ours to
            // delete, and is left for create_vlan to report as EEXIST.
            if let Some(stale) = resolve_vlan_link(netlink, name)? {
                netlink
                    .apply(&DeleteLink { index: stale })
                    .context(NetlinkSnafu { op: op.to_string() })?;
            }
            netlink
                .apply(&NewLink::new(name).vlan(parent_index, *vid))
                .context(NetlinkSnafu { op: op.to_string() })?;
            vlan_link_up(netlink, name, op)
        }
        SystemOp::SetLinkUp { name } => {
            let netlink = need_netlink(netlink, op)?;
            vlan_link_up(netlink, name, op)
        }
        SystemOp::WriteDhcpcdConf(contents) => {
            write_file(&files.dhcpcd_conf(), contents.as_bytes())
        }
        SystemOp::ReloadDhcpcd => reload_dhcpcd(files),
        SystemOp::DeleteVlanLink { name } => {
            let netlink = need_netlink(netlink, op)?;
            match resolve_vlan_link(netlink, name)? {
                Some(index) => netlink
                    .apply(&DeleteLink { index })
                    .context(NetlinkSnafu { op: op.to_string() }),
                // Already gone is the desired state, not a failure.
                None => Ok(()),
            }
        }
        SystemOp::DeleteBridgeVid { bridge, vid } => {
            let netlink = need_netlink(netlink, op)?;
            let index = resolve_link(netlink, bridge)?.context(InterfaceNotFoundSnafu {
                name: bridge.clone(),
            })?;
            netlink
                .apply(&DelBridgeVlans {
                    index,
                    vids: &[*vid],
                    on_self: true,
                })
                .context(NetlinkSnafu { op: op.to_string() })
        }
    }
}

/// The handle, or an error naming `op`. The vlan ops need the kernel;
/// through [`SystemConfig::apply`] an unobserved kernel plans no vlan
/// ops, so this only guards a future caller pairing an observed state
/// with no handle.
fn need_netlink<'a>(
    netlink: &'a mut Option<&mut Netlink>,
    op: &SystemOp,
) -> Result<&'a mut Netlink, SystemApplyError> {
    netlink
        .as_deref_mut()
        .context(NoNetlinkSnafu { op: op.to_string() })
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

/// Write root's authorized_keys, owner-only as sshd requires.
fn write_authorized_keys(files: &SystemFiles, keys: &str) -> Result<(), SystemApplyError> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = files.ssh_dir();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .context(WriteSnafu { path: dir })?;
    let path = files.authorized_keys();
    atomic_write(&path, keys.as_bytes(), 0o600).context(WriteSnafu { path })
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), SystemApplyError> {
    atomic_write(path, bytes, PUBLIC_MODE).context(WriteSnafu {
        path: path.to_owned(),
    })
}

impl SystemConfig {
    /// Drive the OS to this desired state: observe, [`plan`], execute
    /// in phase order — the system counterpart of
    /// [`DataplaneConfig::apply`](crate::config::dataplane::DataplaneConfig::apply),
    /// implemented here beside its machinery.
    ///
    /// The one handle both observes and executes, so a plan can never
    /// act on state it didn't see. `None` (file-only tests, the seed)
    /// leaves the kernel unobserved and vlans alone (see the [`inband`]
    /// module doc); the boot reapply, which always has a socket,
    /// creates any configured in-band link.
    ///
    /// A failed op is collected and the rest still run ("no hostages",
    /// config/mod.rs); the unwind for the collected failures lives in
    /// [`ConfigStore`](crate::config::ConfigStore).
    pub fn apply(
        &self,
        files: &SystemFiles,
        mut netlink: Option<&mut Netlink>,
    ) -> Result<(), SystemApplyError> {
        let actual = read_current(files, netlink.as_deref_mut())?;
        let ops = plan(self, &actual);
        if ops.is_empty() {
            return Ok(());
        }
        tracing::info!("system: {}", ops.iter().join(" → "));
        let mut errors: Vec<SystemApplyError> = Vec::new();
        for op in &ops {
            if let Err(e) = execute_op(files, &mut netlink, op) {
                tracing::warn!(%op, err = %e, "system op failed");
                errors.push(e);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(SystemApplyError::Ops { errors })
        }
    }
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

    #[snafu(display("netlink: failed to {op}: {source}"))]
    Netlink { op: String, source: NetlinkError },

    #[snafu(display("cannot {op}: no netlink connection"))]
    NoNetlink { op: String },

    #[snafu(display("Interface `{name}` not found"))]
    InterfaceNotFound { name: String },

    /// The apply's collected per-op failures — the system counterpart
    /// of [`DataplaneError::PortReconcile`](crate::config::dataplane::DataplaneError).
    #[snafu(display(
        "failed to execute {} system ops: {}",
        errors.len(),
        errors.iter().join("; ")
    ))]
    Ops { errors: Vec<SystemApplyError> },
}

#[cfg(test)]
mod tests {
    use super::*;

    use fixtures::*;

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
            authorized_keys: String::new(),
            dhcpcd_conf: String::new(),
            links: None,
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
            authorized_keys: String::new(),
            dhcpcd_conf: String::new(),
            links: None,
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
            authorized_keys: String::new(),
            dhcpcd_conf: String::new(),
            links: None,
        };
        assert_eq!(op_labels(&plan(&desired, &actual)), vec!["write_hosts"]);
    }

    /// The whole loop against a real filesystem: apply, then re-read and
    /// confirm the plan is empty — the property that makes the boot-time
    /// reapply a no-op on a converged box.
    #[test]
    fn apply_then_reread_converges() {
        let files = scratch("converge");
        let desired = config("leaf-01", "example.net");

        desired.apply(&files, None).unwrap();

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

        let actual = read_current(&files, None).unwrap();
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

        config("leaf-01", "").apply(&files, None).unwrap();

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

        assert_eq!(read_current(&files, None).unwrap(), SystemState::default());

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

        let actual = read_current(&files, None).unwrap();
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
            authorized_keys: String::new(),
            dhcpcd_conf: String::new(),
            links: None,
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
            authorized_keys: String::new(),
            dhcpcd_conf: String::new(),
            links: None,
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

    #[test]
    fn authorized_keys_written_owner_only_and_converge() {
        let files = scratch("sshkeys");
        let mut desired = config("leaf-01", "");
        desired.ssh_authorized_keys =
            vec!["ssh-ed25519 AAAA a@b".into(), "ssh-ed25519 BBBB c@d".into()];
        desired.apply(&files, None).unwrap();

        let keys = std::fs::read_to_string(files.authorized_keys()).unwrap();
        assert_eq!(keys, "ssh-ed25519 AAAA a@b\nssh-ed25519 BBBB c@d\n");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&files.authorized_keys()), 0o600);
        assert_eq!(mode(&files.ssh_dir()), 0o700);

        let actual = read_current(&files, None).unwrap();
        assert!(plan(&desired, &actual).is_empty());
        cleanup(&files);
    }

    #[test]
    fn no_configured_keys_leaves_authorized_keys_alone() {
        let desired = config("leaf-01", "");
        let actual = SystemState {
            hostname: "leaf-01".into(),
            live_hostname: "leaf-01".into(),
            hosts: render_hosts(&desired),
            root_hash: None,
            authorized_keys: "ssh-ed25519 HAND added@box\n".into(),
            dhcpcd_conf: String::new(),
            links: None,
        };
        assert!(plan(&desired, &actual).is_empty());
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
        desired.apply(&files, None).unwrap();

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
        let actual = read_current(&files, None).unwrap();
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
        let err = desired.apply(&files, None).unwrap_err();

        let SystemApplyError::Ops { errors } = &err else {
            panic!("expected collected op errors, got {err}");
        };
        assert!(
            matches!(errors[..], [SystemApplyError::NoRootEntry { .. }]),
            "got {err}"
        );
        cleanup(&files);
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
            authorized_keys: String::new(),
            dhcpcd_conf: "# hand-written, not areted's business\n".into(),
            links: None,
        };
        assert!(plan(&desired, &actual).is_empty());
    }

    /// The write and the reload plan together, once, after everything
    /// else — and not at all when the rendered text matches what is on
    /// disk, so a converged boot never bounces dhcpcd.
    #[test]
    fn dhcpcd_ops_plan_only_on_a_changed_render() {
        let mut desired = config("leaf-01", "");
        desired.root_password_hash = Some("$6$new$hash".into());
        desired.management.oob = oob_dhcp("eth0");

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
            authorized_keys: String::new(),
            dhcpcd_conf: render_dhcpcd_conf(&desired).unwrap(),
            links: None,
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
        desired.management.oob = oob_dhcp("eth0");

        desired.apply(&files, None).unwrap();

        assert_eq!(
            std::fs::read_to_string(files.dhcpcd_conf()).unwrap(),
            render_dhcpcd_conf(&desired).unwrap()
        );
        let mode = std::fs::metadata(files.dhcpcd_conf())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);

        let actual = read_current(&files, None).unwrap();
        assert!(
            plan(&desired, &actual).is_empty(),
            "second apply must be a no-op"
        );

        cleanup(&files);
    }

    /// Pins the no-hostages rule: against an unwritable root every
    /// planned op fails, and every failure comes back, each naming its
    /// path.
    #[test]
    fn a_failed_op_does_not_stop_the_rest() {
        let files = SystemFiles::under("/nonexistent-areted-test-root");
        let err = config("leaf-01", "").apply(&files, None).unwrap_err();
        let SystemApplyError::Ops { errors } = &err else {
            panic!("expected collected op errors, got {err}");
        };
        assert_eq!(errors.len(), 2, "set_hostname and write_hosts: {err}");
        assert!(
            errors
                .iter()
                .all(|e| matches!(e, SystemApplyError::Write { .. })),
            "got {err}"
        );
        assert!(err.to_string().contains("etc/hostname"), "got {err}");
        assert!(err.to_string().contains("etc/hosts"), "got {err}");
    }

    /// No hostages across op order: a failed live-hostname write must
    /// not stop the later hosts write from converging.
    #[test]
    fn later_ops_converge_past_an_earlier_failure() {
        let files = scratch("keep-going");
        let live = files.live_hostname();
        let proc_dir = live.parent().unwrap();
        std::fs::set_permissions(proc_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        let desired = config("leaf-01", "example.net");
        let err = desired.apply(&files, None).unwrap_err();

        let SystemApplyError::Ops { errors } = &err else {
            panic!("expected collected op errors, got {err}");
        };
        assert_eq!(errors.len(), 1, "only set_hostname fails: {err}");
        assert_eq!(
            std::fs::read_to_string(files.hosts()).unwrap(),
            render_hosts(&desired),
            "the hosts write must run despite the earlier failure"
        );

        std::fs::set_permissions(proc_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        cleanup(&files);
    }
}
