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
//!
//! **Per-instance supervised dhcpcd.** Out-of-band (`oob`) and in-band
//! (`inband`) management each have their own config file
//! (`/etc/dhcpcd/<instance>.conf`) and their own `supervise-daemon`-backed
//! OpenRC service (`dhcpcd-oob`, `dhcpcd-inband`). Each service records
//! the config it started with at `/run/dhcpcd/applied/<instance>.conf`
//! and runs a single-interface `dhcpcd` on that one link. Changes to one
//! instance never touch the other, a failed start/restart/stop leaves
//! the applied copy disagreeing with desired so the next reconcile
//! retries, and areted never touches dhcpcd's control socket (avoiding
//! the privsep race).

pub mod inband;
pub mod render;

#[cfg(test)]
mod fixtures;

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use itertools::Itertools;
use netlink_arena::Netlink;
use netlink_arena::error::Error as NetlinkError;
use netlink_arena::rtnetlink::bridge_vlan::{AddBridgeVlans, DelBridgeVlans};
use netlink_arena::rtnetlink::link::{DeleteLink, NewLink};
use netlink_arena::types::BridgeVlanEntry;
use snafu::prelude::*;

use crate::config::BRIDGE_NAME;
use crate::config::system::{Inband, SystemConfig, inband_link_name};
use crate::converge::ipv6::{self, Ipv6Error, LinkIpv6};
use crate::persist::atomic_write;

pub use inband::{LinkState, ObservedBridge, ObservedVlan};
pub use render::{
    DhcpcdInstance, allowed_interface, render_authorized_keys, render_dhcpcd, render_hosts,
};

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
    /// Whether this apply starts/restarts/stops live OpenRC `dhcpcd-*`
    /// services. True in the live daemon; false during boot-time seeding
    /// (`areted-boot-config`, before the `dhcpcd` boot service starts)
    /// and in scratch-root tests unless opted in.
    manage_services: bool,
}

impl SystemFiles {
    /// The real filesystem, managing live `dhcpcd-*` services.
    pub fn live() -> Self {
        Self {
            root: PathBuf::from("/"),
            manage_services: true,
        }
    }

    /// A scratch or boot-time root: writes files and sysctls, does not
    /// invoke OpenRC services.
    pub fn under(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            manage_services: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_services(mut self) -> Self {
        self.manage_services = true;
        self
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

    fn dhcpcd_dir(&self) -> PathBuf {
        self.path("etc/dhcpcd")
    }

    pub(crate) fn dhcpcd_conf(&self, instance: DhcpcdInstance) -> PathBuf {
        self.path(&format!("etc/dhcpcd/{}.conf", instance.name()))
    }

    fn dhcpcd_applied(&self, instance: DhcpcdInstance) -> PathBuf {
        self.path(&format!("run/dhcpcd/applied/{}.conf", instance.name()))
    }

    fn dhcpcd_service_started(&self, instance: DhcpcdInstance) -> PathBuf {
        self.path(&format!("run/openrc/started/{}", instance.service_name()))
    }

    fn ssh_dir(&self) -> PathBuf {
        self.path("root/.ssh")
    }

    fn authorized_keys(&self) -> PathBuf {
        self.path("root/.ssh/authorized_keys")
    }

    /// The running kernel's hostname. Writing this is `sethostname(2)`
    /// by another name, and needs no FFI.
    fn live_hostname(&self) -> PathBuf {
        self.path("proc/sys/kernel/hostname")
    }
}

/// Observed dhcpcd state for one instance (`oob` or `inband`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DhcpcdState {
    /// Verbatim `/etc/dhcpcd/<instance>.conf`, or `None` if absent.
    pub conf: Option<String>,
    /// Whether `dhcpcd-<instance>` is currently started in OpenRC.
    pub service_started: bool,
    /// Verbatim `/run/dhcpcd/applied/<instance>.conf` while the service
    /// is started, or `None` if absent/stopped.
    pub applied_conf: Option<String>,
}

/// Observed OS state, in the same shape the desired config renders to, so
/// [`plan`] is a set of value comparisons rather than a parse.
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
    /// Whether live OpenRC `dhcpcd-*` services should be reconciled.
    pub manage_services: bool,
    pub oob: DhcpcdState,
    pub inband: DhcpcdState,
    /// Observed IPv6 sysctl state per link (`/proc/sys/net/ipv6/conf`).
    pub link_ipv6: BTreeMap<String, LinkIpv6>,
    /// The netlink half, observed by [`read_current`] when it has a
    /// handle. `None` means the kernel was not observed at all, and
    /// [`plan`] must not touch vlans (see the [`inband`] module doc).
    pub links: Option<LinkState>,
}

impl SystemState {
    fn dhcpcd(&self, instance: DhcpcdInstance) -> &DhcpcdState {
        match instance {
            DhcpcdInstance::Oob => &self.oob,
            DhcpcdInstance::Inband => &self.inband,
        }
    }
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
    /// Configure IPv6 sysctls on `name` (`accept_ra=0, autoconf=0,
    /// disable_ipv6=0` when enabled; `disable_ipv6=1` when disabled).
    SetLinkIpv6 {
        name: String,
        enabled: bool,
    },
    WriteDhcpcdConf {
        instance: DhcpcdInstance,
        contents: String,
    },
    RemoveDhcpcdConf(DhcpcdInstance),
    StartDhcpcd(DhcpcdInstance),
    RestartDhcpcd(DhcpcdInstance),
    StopDhcpcd(DhcpcdInstance),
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
    /// dhcpcd config files land before link ops: a conf naming a link
    /// that doesn't exist yet is harmless, and a failed link op must not
    /// block the conf ("no hostages", config/mod.rs).
    DhcpcdConf = 2,
    /// New vlan links exist before their IPv6 sysctls and dhcpcd start.
    VlanCreate = 3,
    /// Turn IPv6 on (with kernel RA/autoconf off) before dhcpcd starts
    /// on the link.
    Ipv6Enable = 4,
    /// Start, restart, or stop `dhcpcd-oob` and `dhcpcd-inband`
    /// independently.
    DhcpcdApply = 5,
    /// Disable IPv6 and tear down stale vlan links and vids only after
    /// dhcpcd has stopped on them.
    LinkTeardown = 6,
}

impl SystemOp {
    fn phase(&self) -> Phase {
        match self {
            SystemOp::SetHostname(_) | SystemOp::WriteHosts(_) => Phase::Hostname,
            SystemOp::SetRootPassword(_) | SystemOp::WriteAuthorizedKeys(_) => Phase::RootAccess,
            SystemOp::WriteDhcpcdConf { .. } | SystemOp::RemoveDhcpcdConf(_) => Phase::DhcpcdConf,
            SystemOp::AddBridgeVid { .. }
            | SystemOp::CreateVlanLink { .. }
            | SystemOp::SetLinkUp { .. } => Phase::VlanCreate,
            SystemOp::SetLinkIpv6 { enabled: true, .. } => Phase::Ipv6Enable,
            SystemOp::StartDhcpcd(_) | SystemOp::RestartDhcpcd(_) | SystemOp::StopDhcpcd(_) => {
                Phase::DhcpcdApply
            }
            SystemOp::SetLinkIpv6 { enabled: false, .. }
            | SystemOp::DeleteVlanLink { .. }
            | SystemOp::DeleteBridgeVid { .. } => Phase::LinkTeardown,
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
            SystemOp::SetLinkIpv6 { .. } => "set_link_ipv6",
            SystemOp::WriteDhcpcdConf { .. } => "write_dhcpcd_conf",
            SystemOp::RemoveDhcpcdConf(_) => "remove_dhcpcd_conf",
            SystemOp::StartDhcpcd(_) => "start_dhcpcd",
            SystemOp::RestartDhcpcd(_) => "restart_dhcpcd",
            SystemOp::StopDhcpcd(_) => "stop_dhcpcd",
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
            SystemOp::SetLinkIpv6 { name, enabled } => {
                write!(f, "set ipv6={enabled} on {name}")
            }
            SystemOp::WriteDhcpcdConf { instance, .. } => {
                write!(f, "rewrite /etc/dhcpcd/{instance}.conf")
            }
            SystemOp::RemoveDhcpcdConf(instance) => {
                write!(f, "remove /etc/dhcpcd/{instance}.conf")
            }
            SystemOp::StartDhcpcd(instance) => write!(f, "start {}", instance.service_name()),
            SystemOp::RestartDhcpcd(instance) => write!(f, "restart {}", instance.service_name()),
            SystemOp::StopDhcpcd(instance) => write!(f, "stop {}", instance.service_name()),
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

    plan_management(desired, actual, &mut ops);

    ops.sort_by_key(|op| op.phase());
    ops
}

/// Plan management addressing: `/etc/dhcpcd/{oob,inband}.conf`, in-band
/// VLAN links, link IPv6 sysctls, and live `dhcpcd-*` services. Empty
/// management is hands-off across all four.
fn plan_management(desired: &SystemConfig, actual: &SystemState, ops: &mut Vec<SystemOp>) {
    if desired.management.is_empty() {
        return;
    }

    let created_vlan = plan_inband(desired, actual, ops);
    let bridge_exists = actual
        .links
        .as_ref()
        .is_some_and(|l| l.bridges.iter().any(|b| b.name == BRIDGE_NAME));

    // Plan IPv6 sysctl convergence for one observed link; returns
    // whether IPv6 is transitioning from disabled to enabled.
    let mut plan_ipv6 = |name: &str, want: bool| -> bool {
        let Some(&obs) = actual.link_ipv6.get(name) else {
            return false;
        };
        if obs.matches(want) {
            return false;
        }
        ops.push(SystemOp::SetLinkIpv6 {
            name: name.to_string(),
            enabled: want,
        });
        want && !obs.enabled
    };

    // OOB link IPv6: match configured mode on the current OOB link, and
    // turn IPv6 off on any former OOB link that left management.
    let oob_ipv6_re_enabled = desired
        .management
        .oob
        .as_ref()
        .is_some_and(|oob| plan_ipv6(&oob.name, oob.addressing.has_ipv6()));
    if let Some(prev) = actual
        .oob
        .applied_conf
        .as_deref()
        .or(actual.oob.conf.as_deref())
        .and_then(allowed_interface)
        && desired.management.oob.as_ref().map(|o| o.name.as_str()) != Some(prev.as_str())
    {
        plan_ipv6(&prev, false);
    }

    // Bridge and in-band VLAN IPv6 (only when the bridge is observed).
    let mut inband_ipv6_re_enabled = false;
    if bridge_exists {
        inband_ipv6_re_enabled |= plan_ipv6(BRIDGE_NAME, desired.management.bridge_wants_ipv6());
        if let Some(Inband::Vlan { vid, addressing }) = &desired.management.inband {
            let name = inband_link_name(*vid);
            let want = addressing.has_ipv6();
            if created_vlan {
                // Newly created links start with default.disable_ipv6=1
                // (or 0 in a bare netns); always converge their IPv6.
                ops.push(SystemOp::SetLinkIpv6 {
                    name,
                    enabled: want,
                });
            } else {
                inband_ipv6_re_enabled |= plan_ipv6(&name, want);
            }
        }
    }

    // Per-instance dhcpcd config files and live services.
    for instance in DhcpcdInstance::ALL {
        let desired_conf = render_dhcpcd(desired, instance);
        let observed = actual.dhcpcd(instance);

        if desired_conf != observed.conf {
            match &desired_conf {
                Some(contents) => ops.push(SystemOp::WriteDhcpcdConf {
                    instance,
                    contents: contents.clone(),
                }),
                None => ops.push(SystemOp::RemoveDhcpcdConf(instance)),
            }
        }

        if !actual.manage_services {
            continue;
        }

        let link_ready = match instance {
            DhcpcdInstance::Oob => true,
            DhcpcdInstance::Inband => bridge_exists,
        };
        let force_restart = match instance {
            DhcpcdInstance::Oob => oob_ipv6_re_enabled,
            DhcpcdInstance::Inband => inband_ipv6_re_enabled || created_vlan,
        };

        match (&desired_conf, observed.service_started) {
            (Some(_), false) if link_ready => ops.push(SystemOp::StartDhcpcd(instance)),
            (Some(want), true)
                if link_ready
                    && (observed.applied_conf.as_deref() != Some(want.as_str())
                        || force_restart) =>
            {
                ops.push(SystemOp::RestartDhcpcd(instance));
            }
            (None, true) => ops.push(SystemOp::StopDhcpcd(instance)),
            _ => {}
        }
    }
}

/// Which root holds `/proc/sys/net/ipv6/conf`: the live netns `/` when a
/// netlink handle is present (production daemon and netns integration
/// tests), otherwise `files.root` (boot seeding at `/` and scratch-root
/// unit tests).
fn ipv6_proc_root(files: &SystemFiles, has_netlink: bool) -> &Path {
    if has_netlink {
        Path::new("/")
    } else {
        files.root.as_path()
    }
}

/// Read the OS state [`plan`] diffs against.
///
/// A missing file reads as empty/absent rather than failing: a fresh box
/// has no `/etc/hosts` yet, and "absent" and "wrong" both want the same
/// op. Without a handle the kernel goes unobserved (`links: None`) and
/// the plan leaves vlans alone entirely. A handle whose dumps *fail* is
/// treated the same way, loudly: the semantics for an unobserved kernel
/// are already defined and safe, and a transient netlink error must not
/// take the file half (hostname, shadow, the confs) down with it.
pub fn read_current(
    files: &SystemFiles,
    netlink: Option<&mut Netlink>,
) -> Result<SystemState, SystemApplyError> {
    let has_netlink = netlink.is_some();
    let links = netlink.and_then(|m| match read_links(m) {
        Ok(links) => Some(links),
        Err(e) => {
            tracing::warn!("kernel unobserved ({e}); vlan reconcile skipped this pass");
            None
        }
    });
    let link_ipv6 = ipv6::read_all(ipv6_proc_root(files, has_netlink)).context(Ipv6Snafu)?;
    Ok(SystemState {
        hostname: read_trimmed(&files.hostname())?,
        live_hostname: read_trimmed(&files.live_hostname())?,
        hosts: read_optional(&files.hosts())?,
        root_hash: root_hash_of(&read_optional(&files.shadow())?),
        authorized_keys: read_optional(&files.authorized_keys())?,
        manage_services: files.manage_services,
        oob: read_dhcpcd(files, DhcpcdInstance::Oob)?,
        inband: read_dhcpcd(files, DhcpcdInstance::Inband)?,
        link_ipv6,
        links,
    })
}

fn read_dhcpcd(
    files: &SystemFiles,
    instance: DhcpcdInstance,
) -> Result<DhcpcdState, SystemApplyError> {
    let conf = read_maybe(&files.dhcpcd_conf(instance))?;
    let service_started = files.dhcpcd_service_started(instance).exists();
    let applied_conf = if service_started {
        read_maybe(&files.dhcpcd_applied(instance))?
    } else {
        None
    };
    Ok(DhcpcdState {
        conf,
        service_started,
        applied_conf,
    })
}

/// Root's password field from shadow file contents, or None if there
/// is no root line.
fn root_hash_of(shadow: &str) -> Option<String> {
    let rest = shadow.lines().find_map(|l| l.strip_prefix("root:"))?;
    Some(rest.split(':').next().unwrap_or("").to_string())
}

fn read_maybe(path: &Path) -> Result<Option<String>, SystemApplyError> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(SystemApplyError::Read {
            source,
            path: path.to_owned(),
        }),
    }
}

fn read_optional(path: &Path) -> Result<String, SystemApplyError> {
    Ok(read_maybe(path)?.unwrap_or_default())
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
        SystemOp::SetLinkIpv6 { name, enabled } => {
            ipv6::configure_link(ipv6_proc_root(files, netlink.is_some()), name, *enabled)
                .context(Ipv6Snafu)
        }
        SystemOp::WriteDhcpcdConf { instance, contents } => {
            let dir = files.dhcpcd_dir();
            std::fs::create_dir_all(&dir).context(WriteSnafu { path: dir })?;
            write_file(&files.dhcpcd_conf(*instance), contents.as_bytes())
        }
        SystemOp::RemoveDhcpcdConf(instance) => {
            let path = files.dhcpcd_conf(*instance);
            match std::fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(source) => Err(SystemApplyError::Write { source, path }),
            }
        }
        SystemOp::StartDhcpcd(instance) => run_rc_service(instance.service_name(), "start"),
        SystemOp::RestartDhcpcd(instance) => run_rc_service(instance.service_name(), "restart"),
        SystemOp::StopDhcpcd(instance) => run_rc_service(instance.service_name(), "stop"),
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

/// Run `rc-service --nodeps <service> <action>`.
fn run_rc_service(service: &str, action: &str) -> Result<(), SystemApplyError> {
    let command = format!("rc-service --nodeps {service} {action}");
    let status = std::process::Command::new("rc-service")
        .args(["--nodeps", service, action])
        .status()
        .context(DhcpcdExecSnafu { command: &command })?;
    ensure!(
        status.success(),
        DhcpcdStatusSnafu {
            command,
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

    #[snafu(display("failed to run {command}: {source}"))]
    DhcpcdExec {
        command: String,
        source: std::io::Error,
    },

    #[snafu(display("{command} exited with status {status}"))]
    DhcpcdStatus { command: String, status: i32 },

    #[snafu(display("{source}"))]
    Ipv6 { source: Ipv6Error },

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

    use crate::config::system::{Ipv4Mode, Ipv6Mode};
    use fixtures::*;

    fn converged_base(desired: &SystemConfig) -> SystemState {
        SystemState {
            hostname: desired.hostname.clone(),
            live_hostname: desired.hostname.clone(),
            hosts: render_hosts(desired),
            ..SystemState::default()
        }
    }

    fn running_dhcpcd(conf: String) -> DhcpcdState {
        DhcpcdState {
            conf: Some(conf.clone()),
            service_started: true,
            applied_conf: Some(conf),
        }
    }

    /// An OS already matching the config must produce no ops at all.
    #[test]
    fn converged_state_plans_nothing() {
        let desired = config("leaf-01", "example.net");
        let actual = converged_base(&desired);
        assert!(plan(&desired, &actual).is_empty());
    }

    #[test]
    fn fresh_box_plans_everything() {
        let desired = config("leaf-01", "example.net");
        let ops = plan(&desired, &SystemState::default());
        assert_eq!(op_labels(&ops), vec!["set_hostname", "write_hosts"]);
    }

    /// Out-of-band `hostname leaf-99` changes only the live kernel;
    /// diffing the file alone would miss it.
    #[test]
    fn out_of_band_live_hostname_is_corrected() {
        let desired = config("leaf-01", "");
        let mut actual = converged_base(&desired);
        actual.live_hostname = "leaf-99".into();
        assert_eq!(
            plan(&desired, &actual),
            vec![SystemOp::SetHostname("leaf-01".into())]
        );
    }

    #[test]
    fn hosts_drift_alone_plans_only_the_hosts_write() {
        let desired = config("leaf-01", "");
        let mut actual = converged_base(&desired);
        actual.hosts = "127.0.0.1 something-else\n".into();
        assert_eq!(op_labels(&plan(&desired, &actual)), vec!["write_hosts"]);
    }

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

    #[test]
    fn absent_root_hash_never_plans_a_shadow_write() {
        let desired = config("leaf-01", "");
        let mut actual = converged_base(&desired);
        actual.root_hash = Some("$6$whatever$is-there".into());
        assert!(plan(&desired, &actual).is_empty());
    }

    #[test]
    fn root_password_planned_only_when_the_hash_differs() {
        let mut desired = config("leaf-01", "");
        desired.root_password_hash = Some("$6$new$hash".into());
        let mut converged = converged_base(&desired);
        converged.root_hash = Some("$6$new$hash".into());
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
        let mut actual = converged_base(&desired);
        actual.authorized_keys = "ssh-ed25519 HAND added@box\n".into();
        assert!(plan(&desired, &actual).is_empty());
    }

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

        let actual = read_current(&files, None).unwrap();
        assert!(plan(&desired, &actual).is_empty());

        cleanup(&files);
    }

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

    /// Empty management is hands-off: leaves dhcpcd configs, running
    /// services, and bridge IPv6 completely alone.
    #[test]
    fn empty_management_is_hands_off_for_dhcpcd_and_bridge_ipv6() {
        let desired = config("leaf-01", "");
        let mut actual = converged_base(&desired);
        actual.manage_services = true;
        actual.oob = running_dhcpcd("# hand-written\n".into());
        actual.inband = running_dhcpcd("allowinterfaces bridge\n".into());
        actual.link_ipv6.insert(
            BRIDGE_NAME.into(),
            LinkIpv6 {
                enabled: true,
                accept_ra: false,
                autoconf: false,
            },
        );
        actual.links = Some(LinkState {
            vlans: vec![],
            bridges: vec![ObservedBridge {
                name: BRIDGE_NAME.into(),
                self_vids: vec![],
            }],
        });

        assert!(plan(&desired, &actual).is_empty());
    }

    /// Adding or changing in-band management never touches `dhcpcd-oob`
    /// when OOB is already converged.
    #[test]
    fn adding_inband_leaves_converged_oob_untouched() {
        let mut desired = config("leaf-01", "");
        desired.management.oob = oob_dhcp("eth0");
        desired.management.inband = native();

        let oob_conf = render_dhcpcd(&desired, DhcpcdInstance::Oob).unwrap();
        let mut actual = converged_base(&desired);
        actual.manage_services = true;
        actual.oob = running_dhcpcd(oob_conf);
        actual.links = Some(LinkState {
            vlans: vec![],
            bridges: vec![ObservedBridge {
                name: BRIDGE_NAME.into(),
                self_vids: vec![],
            }],
        });
        actual.link_ipv6.insert(
            BRIDGE_NAME.into(),
            LinkIpv6 {
                enabled: false,
                accept_ra: false,
                autoconf: false,
            },
        );

        let ops = plan(&desired, &actual);
        assert_eq!(
            ops,
            vec![
                SystemOp::WriteDhcpcdConf {
                    instance: DhcpcdInstance::Inband,
                    contents: render_dhcpcd(&desired, DhcpcdInstance::Inband).unwrap(),
                },
                SystemOp::SetLinkIpv6 {
                    name: BRIDGE_NAME.into(),
                    enabled: true,
                },
                SystemOp::StartDhcpcd(DhcpcdInstance::Inband),
            ]
        );
    }

    /// A failed start/restart leaves the applied conf disagreeing with
    /// desired even though `/etc/dhcpcd/<instance>.conf` already landed,
    /// so the next reconcile retries the service op without rewriting
    /// the file.
    #[test]
    fn failed_restart_is_retried_on_next_plan() {
        let mut desired = config("leaf-01", "");
        desired.management.oob = oob_dhcp("eth0");
        let want = render_dhcpcd(&desired, DhcpcdInstance::Oob).unwrap();

        let mut actual = converged_base(&desired);
        actual.manage_services = true;
        actual.oob = DhcpcdState {
            conf: Some(want),
            service_started: true,
            applied_conf: Some("# stale applied conf\n".into()),
        };

        assert_eq!(
            plan(&desired, &actual),
            vec![SystemOp::RestartDhcpcd(DhcpcdInstance::Oob)]
        );
    }

    /// Disabling both IPv4 and IPv6 removes the dhcpcd config, stops its
    /// service, and disables IPv6 on the link.
    #[test]
    fn disabling_both_protocols_stops_dhcpcd_and_turns_ipv6_off() {
        let mut desired = config("leaf-01", "");
        desired.management.oob = oob("eth0", addressing(Ipv4Mode::None, Ipv6Mode::None, &[]));

        let mut actual = converged_base(&desired);
        actual.manage_services = true;
        actual.oob = running_dhcpcd("allowinterfaces eth0\n".into());
        actual.link_ipv6.insert(
            "eth0".into(),
            LinkIpv6 {
                enabled: true,
                accept_ra: false,
                autoconf: false,
            },
        );

        assert_eq!(
            plan(&desired, &actual),
            vec![
                SystemOp::RemoveDhcpcdConf(DhcpcdInstance::Oob),
                SystemOp::StopDhcpcd(DhcpcdInstance::Oob),
                SystemOp::SetLinkIpv6 {
                    name: "eth0".into(),
                    enabled: false,
                },
            ]
        );
    }

    /// Custom OobIface.name gets its IPv6 sysctls reconciled (accept_ra
    /// and autoconf turned off) without hardcoding eth0, and removing OOB
    /// disables IPv6 on the former OOB link.
    #[test]
    fn custom_oob_name_reconciles_ipv6_sysctls() {
        let files = scratch("custom-oob-ipv6");
        let dir = files.root.join("proc/sys/net/ipv6/conf/eth1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("disable_ipv6"), "0\n").unwrap();
        std::fs::write(dir.join("accept_ra"), "1\n").unwrap();
        std::fs::write(dir.join("autoconf"), "1\n").unwrap();

        let mut desired = config("leaf-01", "");
        desired.management.oob = oob_dhcp("eth1");
        desired.apply(&files, None).unwrap();

        assert_eq!(
            std::fs::read_to_string(dir.join("disable_ipv6")).unwrap(),
            "0"
        );
        assert_eq!(std::fs::read_to_string(dir.join("accept_ra")).unwrap(), "0");
        assert_eq!(std::fs::read_to_string(dir.join("autoconf")).unwrap(), "0");
        assert!(plan(&desired, &read_current(&files, None).unwrap()).is_empty());

        // Switching to in-band only disables IPv6 on the former OOB eth1.
        let mut inband_only = config("leaf-01", "");
        inband_only.management.inband = native();
        inband_only.apply(&files, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("disable_ipv6")).unwrap(),
            "1"
        );
        assert!(!files.dhcpcd_conf(DhcpcdInstance::Oob).exists());

        cleanup(&files);
    }

    /// `read_current` reads both `/etc/dhcpcd/<instance>.conf` and the
    /// live OpenRC started + applied state for each instance.
    #[test]
    fn read_current_observes_dhcpcd_service_and_applied_conf() {
        let files = scratch("dhcpcd-observe").with_services();
        let mut desired = config("leaf-01", "");
        desired.management.oob = oob_dhcp("eth0");
        let conf = render_dhcpcd(&desired, DhcpcdInstance::Oob).unwrap();

        std::fs::create_dir_all(files.dhcpcd_dir()).unwrap();
        std::fs::write(files.dhcpcd_conf(DhcpcdInstance::Oob), &conf).unwrap();
        std::fs::create_dir_all(files.dhcpcd_applied(DhcpcdInstance::Oob).parent().unwrap())
            .unwrap();
        std::fs::write(files.dhcpcd_applied(DhcpcdInstance::Oob), &conf).unwrap();
        std::fs::create_dir_all(
            files
                .dhcpcd_service_started(DhcpcdInstance::Oob)
                .parent()
                .unwrap(),
        )
        .unwrap();
        std::fs::write(files.dhcpcd_service_started(DhcpcdInstance::Oob), "").unwrap();
        std::fs::write(files.hostname(), "leaf-01\n").unwrap();
        std::fs::write(files.live_hostname(), "leaf-01").unwrap();
        std::fs::write(files.hosts(), render_hosts(&desired)).unwrap();

        let actual = read_current(&files, None).unwrap();
        assert!(actual.oob.service_started);
        assert_eq!(actual.oob.applied_conf.as_deref(), Some(conf.as_str()));
        assert!(plan(&desired, &actual).is_empty());

        cleanup(&files);
    }

    /// Offline / boot-seed apply writes the dhcpcd conf world-readable
    /// and skips live service ops.
    #[test]
    fn dhcpcd_conf_applies_and_skips_services_offline() {
        let files = scratch("dhcpcd");
        let mut desired = config("leaf-01", "");
        desired.management.oob = oob_dhcp("eth0");

        desired.apply(&files, None).unwrap();

        let path = files.dhcpcd_conf(DhcpcdInstance::Oob);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            render_dhcpcd(&desired, DhcpcdInstance::Oob).unwrap()
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);

        let actual = read_current(&files, None).unwrap();
        assert!(
            plan(&desired, &actual).is_empty(),
            "second apply must be a no-op"
        );

        cleanup(&files);
    }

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
