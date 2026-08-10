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
use netlink_arena::error::{ParseError, TransportError};
use netlink_arena::protocol::rtnetlink::link::{IFF_UP, SetLink};
use netlink_arena::types::{BridgeVlanEntry, LinkData};
use netlink_arena::{Bump, SwitchManager};
use snafu::prelude::*;

use crate::config::BRIDGE_NAME;
use crate::config::system::{
    Inband, Ipv4Mode, Ipv6Mode, SystemConfig, inband_link_name, parse_inband_link_name,
};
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
    /// The netlink half, observed by [`read_current`] when it has a
    /// manager. `None` means the kernel was not observed at all (no
    /// netlink connection) and [`plan`] must not touch vlans — deleting
    /// or creating against an unobserved kernel would be acting on a
    /// guess.
    pub links: Option<LinkState>,
}

/// Observed vlan links and bridge VLAN self-membership — the part of
/// [`SystemState`] that comes from the kernel instead of `/etc`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkState {
    /// Every vlan-kind link on the box, whether or not the config
    /// describes it — the delete pass in [`plan`] needs the strays.
    pub vlans: Vec<ObservedVlan>,
    /// Every bridge device, with its own VLAN entries.
    pub bridges: Vec<ObservedBridge>,
}

/// 802.1Q, the only protocol areted's vlan links use. An 802.1ad link
/// with the right name and vid still carries the wrong traffic, so the
/// converged check compares this too.
const VLAN_PROTO_8021Q: u16 = 0x8100;

#[derive(Debug, Clone, PartialEq)]
pub struct ObservedVlan {
    pub name: String,
    /// Parent link name, resolved from the parent index. Empty when it
    /// doesn't resolve, which compares unequal to every configured
    /// parent — an orphaned vlan reads as drift, not as converged.
    pub parent: String,
    pub vid: u16,
    /// Ethertype (802.1Q vs 802.1ad) — see [`VLAN_PROTO_8021Q`].
    pub protocol: u16,
    /// Administrative state. A down link with the right shape is still
    /// drift: dhcpcd can't use it.
    pub up: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ObservedBridge {
    pub name: String,
    /// The bridge device's own membership (`bridge vlan show` against
    /// the bridge itself), sorted by the dump. Flags are kept: a
    /// pvid/untagged self entry delivers frames *untagged* to the
    /// bridge device, which is not the entry the tagged in-band link
    /// needs — vid alone can't tell the two apart.
    pub self_vids: Vec<BridgeVlanEntry>,
}

/// The netlink half of [`read_current`]: one link dump, one bridge
/// VLAN dump.
fn read_links(manager: &mut SwitchManager) -> Result<LinkState, SystemApplyError> {
    let arena = Bump::new();
    let links = manager.dump_links(&arena).context(NetlinkSnafu {
        op: "dump links".to_string(),
    })?;
    let bridge_vlans = manager.dump_bridge_vlans(&arena).context(NetlinkSnafu {
        op: "dump bridge vlans".to_string(),
    })?;

    let mut state = LinkState::default();
    for link in links.interfaces.iter() {
        match &link.link_data {
            Some(LinkData::Vlan(vlan)) => {
                let parent = link
                    .link_index
                    .and_then(|i| links.by_index(i))
                    .map(|p| p.name.to_string())
                    .unwrap_or_default();
                state.vlans.push(ObservedVlan {
                    name: link.name.to_string(),
                    parent,
                    vid: vlan.id,
                    protocol: vlan.protocol,
                    up: link.flags & IFF_UP != 0,
                });
            }
            Some(LinkData::Bridge(_)) => {
                let self_vids = bridge_vlans
                    .by_index(link.index)
                    .map(|e| e.vlans.iter().copied().collect())
                    .unwrap_or_default();
                state.bridges.push(ObservedBridge {
                    name: link.name.to_string(),
                    self_vids,
                });
            }
            _ => {}
        }
    }
    Ok(state)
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
    /// Independent of everything else; ordered only to be deterministic.
    RootPassword = 1,
    /// The file lands before the vlan ops, not after: writing a conf
    /// that names a link that doesn't exist yet is harmless (the seed
    /// does exactly that), but a failed vlan op must not block the
    /// conf from converging — an unrelated OOB addressing change would
    /// be held hostage by, say, a foreign link squatting on the
    /// in-band name. Only the *reload* has to wait for the links.
    DhcpcdConf = 2,
    /// New vlan links exist before the dhcpcd reload goes looking for
    /// them.
    VlanCreate = 3,
    ReloadDhcpcd = 4,
    /// Stale vlan links go away only after the reload has been issued.
    /// That is command order, not effect order: `dhcpcd -n` returns
    /// when the control client exits, and the rebind settles for ~6s
    /// after — deleting the link out from under it is fine, dhcpcd
    /// handles a disappearing interface; the ordering just avoids
    /// doing so gratuitously.
    VlanDelete = 5,
}

impl SystemOp {
    fn phase(&self) -> Phase {
        match self {
            SystemOp::SetHostname(_) | SystemOp::WriteHosts(_) => Phase::Hostname,
            SystemOp::SetRootPassword(_) => Phase::RootPassword,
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
    if system.management.is_empty() {
        return None;
    }
    let ifaces = system.management.interfaces();

    let mut out = String::from(
        "# Generated by areted from config.json — edits are overwritten.\n\
         \n\
         # Only the management interfaces, as a positive list — dhcpcd\n\
         # must never touch the switch ports (swp*).\n",
    );
    out.push_str(&format!(
        "allowinterfaces {}\n",
        ifaces.iter().map(|(name, _)| name).join(" ")
    ));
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

    for (name, a) in &ifaces {
        // A block is only emitted when the interface deviates from the
        // global default (DHCP + SLAAC, DNS from lease/RA).
        let mut block = String::new();
        match &a.ipv4 {
            Ipv4Mode::Dhcp => {}
            Ipv4Mode::Static { address, gateway } => {
                block.push_str(&format!("static ip_address={address}\n"));
                if let Some(gw) = gateway {
                    block.push_str(&format!("static routers={gw}\n"));
                }
            }
            Ipv4Mode::None => block.push_str("noipv4\n"),
        }
        match &a.ipv6 {
            Ipv6Mode::Slaac => {}
            // RAs keep being processed alongside the static address:
            // the v6 default route and RDNSS still arrive that way.
            Ipv6Mode::Static { address } => {
                block.push_str(&format!("static ip6_address={address}\n"));
            }
            Ipv6Mode::None => block.push_str("noipv6\n"),
        }
        if !a.dns.is_empty() {
            block.push_str("# Static DNS wins over lease/RA-provided servers.\n");
            block.push_str(&format!(
                "static domain_name_servers={}\n",
                a.dns.iter().join(" ")
            ));
        }
        if !block.is_empty() {
            out.push_str(&format!("\ninterface {name}\n"));
            out.push_str(&block);
        }
    }
    Some(out)
}

/// The ops needed to move `actual` to `desired`. Pure and infallible: no
/// I/O, so it is callable from a test with no filesystem and no root.
pub fn plan(desired: &SystemConfig, actual: &SystemState) -> Vec<SystemOp> {
    let mut ops = Vec::new();

    // Check both the current hostname, and the persisted hostname are at desired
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

/// The in-band portion of [`plan`]. Ownership is exactly the names
/// areted could have created ([`parse_inband_link_name`]): every such
/// vlan link is areted's — the desired one is created, every other one
/// deleted — plus the bridge's own plain-tagged VLAN entries that no
/// foreign link claims (see the membership pass below). Everything
/// else on the box, including a hand-made `bridge.9999` no config can
/// produce, is never touched. Native in-band creates nothing at all;
/// it only tears stale tagged links down.
///
/// An unobserved kernel (`links: None`) plans nothing: creating or
/// deleting against a guess is not reconciling. An empty management
/// section plans nothing either — both slots `None` is hands-off for
/// the links exactly as it is for dhcpcd.conf, so clearing management
/// can never delete the interface an operator is connected through
/// while leaving the conf pointing at it. And the create half only
/// runs against an observed bridge: every converge runs the dataplane
/// section first so it normally exists, but the no-hostage rule runs
/// this pass even when that apply failed — possibly before the bridge
/// was ever created — and must not die on the missing device.
fn plan_inband(desired: &SystemConfig, actual: &SystemState, ops: &mut Vec<SystemOp>) {
    let Some(links) = &actual.links else { return };
    if desired.management.is_empty() {
        return;
    }

    let ours: Vec<&ObservedVlan> = links
        .vlans
        .iter()
        .filter(|o| parse_inband_link_name(&o.name).is_some())
        .collect();
    let bridge = links.bridges.iter().find(|b| b.name == BRIDGE_NAME);
    let self_vids: &[BridgeVlanEntry] = bridge.map(|b| b.self_vids.as_slice()).unwrap_or(&[]);

    // Native and None both want no tagged link.
    let desired_vid = match &desired.management.inband {
        Some(Inband::Vlan { vid, .. }) => Some(*vid),
        Some(Inband::Native(_)) | None => None,
    };
    let desired_name = desired_vid.map(inband_link_name);

    if let Some(vid) = desired_vid
        && bridge.is_some()
    {
        // Membership must be a *plain* tagged entry: pvid/untagged
        // flags would deliver the frames untagged to the bridge device
        // and starve the vlan link. Re-adding clears the flags, so
        // both "absent" and "flagged" plan the same add. Validation
        // bans vid 1; the belt keeps a hand-edited config from
        // clobbering the default_pvid entry.
        let member = self_vids.iter().any(|e| e.vid == vid && e.flags == 0);
        if vid != 1 && !member {
            ops.push(SystemOp::AddBridgeVid {
                bridge: BRIDGE_NAME.to_string(),
                vid,
            });
        }
        match ours.iter().find(|o| Some(&o.name) == desired_name.as_ref()) {
            // Converged means the right parent, vid, and ethertype —
            // an 802.1ad link with the right name still carries the
            // wrong traffic and is replaced like any other mismatch.
            Some(o)
                if o.parent == BRIDGE_NAME && o.vid == vid && o.protocol == VLAN_PROTO_8021Q =>
            {
                if !o.up {
                    ops.push(SystemOp::SetLinkUp {
                        name: o.name.clone(),
                    });
                }
            }
            _ => ops.push(SystemOp::CreateVlanLink {
                name: inband_link_name(vid),
                parent: BRIDGE_NAME.to_string(),
                vid,
            }),
        }
    }

    // Teardown, links: every link of ours that isn't the desired one
    // (a same-named mismatch is replaced by its create op instead).
    for o in &ours {
        if Some(&o.name) == desired_name.as_ref() {
            continue;
        }
        ops.push(SystemOp::DeleteVlanLink {
            name: o.name.clone(),
        });
    }

    // Teardown, membership: driven by the observed entries themselves,
    // not by the links — an interrupted apply can leave a self-vid
    // whose link never got created, and a pass keyed on links would
    // leak it forever. Plain tagged entries (flags == 0) are the only
    // shape areted ever writes; a flagged entry is a hand-made
    // pvid/untagged SVI and stays. A vid claimed by a foreign vlan
    // link on the bridge is that link's business, not a leak. Never
    // vid 1, the kernel's default_pvid entry.
    for e in self_vids {
        if e.vid == 1 || Some(e.vid) == desired_vid || e.flags != 0 {
            continue;
        }
        let foreign_claim = links.vlans.iter().any(|v| {
            v.parent == BRIDGE_NAME && v.vid == e.vid && parse_inband_link_name(&v.name).is_none()
        });
        if foreign_claim {
            continue;
        }
        ops.push(SystemOp::DeleteBridgeVid {
            bridge: BRIDGE_NAME.to_string(),
            vid: e.vid,
        });
    }
}

/// Read the OS state [`plan`] diffs against.
///
/// A missing file reads as empty rather than failing: a fresh box has no
/// `/etc/hosts` yet, and "absent" and "wrong" both want the same op.
/// Without a manager the kernel goes unobserved (`links: None`) and the
/// plan leaves vlans alone entirely. A manager whose dumps *fail* is
/// treated the same way, loudly: the semantics for an unobserved kernel
/// are already defined and safe, and a transient netlink error must not
/// take the file half (hostname, shadow, the conf) down with it.
pub fn read_current(
    files: &SystemFiles,
    manager: Option<&mut SwitchManager>,
) -> Result<SystemState, SystemApplyError> {
    let links = manager.and_then(|m| match read_links(m) {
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
    manager: &mut Option<&mut SwitchManager>,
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
        SystemOp::AddBridgeVid { bridge, vid } => {
            let manager = need_netlink(manager, op)?;
            let index = resolve_link(manager, bridge)?.context(InterfaceNotFoundSnafu {
                name: bridge.clone(),
            })?;
            manager
                .add_bridge_vlans_self(index, &[BridgeVlanEntry::trunk_tagged(*vid)])
                .context(NetlinkSnafu { op: op.to_string() })
        }
        SystemOp::CreateVlanLink { name, parent, vid } => {
            let manager = need_netlink(manager, op)?;
            // Parent first: if it is gone, fail before deleting anything.
            let parent_index = resolve_link(manager, parent)?.context(InterfaceNotFoundSnafu {
                name: parent.clone(),
            })?;
            // A same-named vlan link that got here is wrong (the plan
            // skips this op when it matches), and a vlan's vid/parent
            // can't change in place — replace it. Vlan-kind only: a
            // name collision with any other kind of link is not ours to
            // delete, and is left for create_vlan to report as EEXIST.
            if let Some(stale) = resolve_vlan_link(manager, name)? {
                manager
                    .delete_link(stale)
                    .context(NetlinkSnafu { op: op.to_string() })?;
            }
            manager
                .create_vlan(name, parent_index, *vid)
                .context(NetlinkSnafu { op: op.to_string() })?;
            vlan_link_up(manager, name, op)
        }
        SystemOp::SetLinkUp { name } => {
            let manager = need_netlink(manager, op)?;
            vlan_link_up(manager, name, op)
        }
        SystemOp::WriteDhcpcdConf(contents) => {
            write_file(&files.dhcpcd_conf(), contents.as_bytes())
        }
        SystemOp::ReloadDhcpcd => reload_dhcpcd(files),
        SystemOp::DeleteVlanLink { name } => {
            let manager = need_netlink(manager, op)?;
            match resolve_vlan_link(manager, name)? {
                Some(index) => manager
                    .delete_link(index)
                    .context(NetlinkSnafu { op: op.to_string() }),
                // Already gone is the desired state, not a failure.
                None => Ok(()),
            }
        }
        SystemOp::DeleteBridgeVid { bridge, vid } => {
            let manager = need_netlink(manager, op)?;
            let index = resolve_link(manager, bridge)?.context(InterfaceNotFoundSnafu {
                name: bridge.clone(),
            })?;
            manager
                .del_bridge_vlans_self(index, &[*vid])
                .context(NetlinkSnafu { op: op.to_string() })
        }
    }
}

/// The vlan ops need the kernel; the file ops don't. Unreachable through
/// [`SystemConfig::apply`] — without a manager the kernel goes unobserved and the
/// plan contains no vlan ops — so this is a belt against a future caller
/// pairing an observed state with no manager.
fn need_netlink<'a>(
    manager: &'a mut Option<&mut SwitchManager>,
    op: &SystemOp,
) -> Result<&'a mut SwitchManager, SystemApplyError> {
    manager
        .as_deref_mut()
        .context(NoNetlinkSnafu { op: op.to_string() })
}

/// A link's ifindex by name, or None when it doesn't exist.
fn resolve_link(manager: &mut SwitchManager, name: &str) -> Result<Option<u32>, SystemApplyError> {
    let arena = Bump::new();
    Ok(manager
        .get_link_by_name(&arena, name)
        .context(NetlinkSnafu {
            op: format!("look up {name}"),
        })?
        .map(|link| link.index))
}

/// Like [`resolve_link`], but only a vlan-kind link resolves — the
/// delete paths use this so they can never take down a same-named link
/// of some other kind.
fn resolve_vlan_link(
    manager: &mut SwitchManager,
    name: &str,
) -> Result<Option<u32>, SystemApplyError> {
    let arena = Bump::new();
    Ok(manager
        .get_link_by_name(&arena, name)
        .context(NetlinkSnafu {
            op: format!("look up {name}"),
        })?
        .filter(|link| matches!(link.link_data, Some(LinkData::Vlan(_))))
        .map(|link| link.index))
}

/// ENETDOWN, the errno the kernel returns for upping a vlan whose
/// parent is down.
const ENETDOWN: i32 = 100;

/// Bring a vlan link admin-up, tolerating a down parent: ENETDOWN
/// means the bridge isn't up yet, and the kernel ups every vlan on it
/// the moment it comes up (pinned by the netns tests) — so "deferred
/// to the parent" is a success, not a failure to unwind over.
fn vlan_link_up(
    manager: &mut SwitchManager,
    name: &str,
    op: &SystemOp,
) -> Result<(), SystemApplyError> {
    let index = resolve_link(manager, name)?.context(InterfaceNotFoundSnafu {
        name: name.to_string(),
    })?;
    match manager.set_link(SetLink::new(index).up()) {
        Ok(()) => Ok(()),
        Err(TransportError::Parse(ParseError::NetlinkError(code))) if code == -ENETDOWN => {
            tracing::info!("{name}: parent is down; the kernel brings the vlan up with it");
            Ok(())
        }
        Err(source) => Err(SystemApplyError::Netlink {
            op: op.to_string(),
            source,
        }),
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

impl SystemConfig {
    /// Drive the OS to this desired state: observe, [`plan`], execute
    /// in phase order — the system counterpart of
    /// [`DataplaneConfig::apply`](crate::config::dataplane::DataplaneConfig::apply),
    /// implemented here beside its machinery.
    ///
    /// The one manager both observes and executes, so a plan can never
    /// act on state it didn't see. `None` (file-only tests, the seed)
    /// leaves the kernel unobserved: the file half converges completely
    /// and vlans are left entirely alone — a configured in-band link is
    /// created by areted's boot reapply, which always has a socket, and
    /// dhcpcd copes with the interface appearing after its own start.
    ///
    /// Keep-going, like the port reconcile: a failed op is collected
    /// and the rest still run — a failed shadow write must not stop
    /// the dhcpcd conf from converging. Safe because every op drives
    /// its own slice of the box toward the same desired state; the
    /// unwind for the collected failures happens one layer up in
    /// [`ConfigStore`](crate::config::ConfigStore), which is the only
    /// place that knows the previous config.
    pub fn apply(
        &self,
        files: &SystemFiles,
        mut manager: Option<&mut SwitchManager>,
    ) -> Result<(), SystemApplyError> {
        let actual = read_current(files, manager.as_deref_mut())?;
        let ops = plan(self, &actual);
        if ops.is_empty() {
            return Ok(());
        }
        tracing::info!("system: {}", ops.iter().join(" → "));
        let mut errors: Vec<SystemApplyError> = Vec::new();
        for op in &ops {
            if let Err(e) = execute_op(files, &mut manager, op) {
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
    Netlink { op: String, source: TransportError },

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
    use crate::config::system::{Addressing, OobIface, UserEntry};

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
            dhcpcd_conf: String::new(),
            links: None,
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

    fn addressing(ipv4: Ipv4Mode, ipv6: Ipv6Mode, dns: &[&str]) -> Addressing {
        Addressing {
            ipv4,
            ipv6,
            dns: dns.iter().map(|d| d.parse().unwrap()).collect(),
        }
    }

    fn oob(name: &str, a: Addressing) -> Option<OobIface> {
        Some(OobIface {
            name: name.into(),
            addressing: a,
        })
    }

    /// The default OOB shape: DHCP + SLAAC, DNS from lease/RA.
    fn oob_dhcp(name: &str) -> Option<OobIface> {
        oob(name, Addressing::default())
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
            links: None,
        };
        assert!(plan(&desired, &actual).is_empty());
    }

    /// The full render, pinned byte-for-byte: this string IS the
    /// contract with dhcpcd, and the bench results (address replaces,
    /// superseded removed, 6-7s settle) were measured against exactly
    /// this option set. The in-band link renders under its fixed name,
    /// after the OOB port.
    #[test]
    fn golden_render_static_everything_plus_a_default_inband() {
        let mut desired = config("leaf-01", "");
        desired.management.oob = oob(
            "eth0",
            addressing(
                Ipv4Mode::Static {
                    address: "10.0.0.2/24".parse().unwrap(),
                    gateway: Some("10.0.0.1".parse().unwrap()),
                },
                Ipv6Mode::Static {
                    address: "2001:db8::2/64".parse().unwrap(),
                },
                &["10.0.0.53", "2001:db8::53"],
            ),
        );
        desired.management.inband = inband(40);

        let expected = "\
# Generated by areted from config.json — edits are overwritten.

# Only the management interfaces, as a positive list — dhcpcd
# must never touch the switch ports (swp*).
allowinterfaces eth0 bridge.40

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
        desired.management.oob = oob_dhcp("eth0");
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
        desired.management.oob = oob_dhcp("eth0");
        let conf = render_dhcpcd_conf(&desired).unwrap();
        assert!(
            !conf.contains("interface eth0"),
            "default iface needs no block:\n{conf}"
        );

        desired.management.oob = oob("eth0", addressing(Ipv4Mode::None, Ipv6Mode::None, &[]));
        let conf = render_dhcpcd_conf(&desired).unwrap();
        assert!(conf.contains("interface eth0\nnoipv4\nnoipv6\n"), "{conf}");

        // Static v4 without a gateway renders no routers line.
        desired.management.oob = oob(
            "eth0",
            addressing(
                Ipv4Mode::Static {
                    address: "10.0.0.2/24".parse().unwrap(),
                    gateway: None,
                },
                Ipv6Mode::Slaac,
                &[],
            ),
        );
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

    /// A failing op does not stop the rest: against an unwritable root
    /// every planned op fails, and every failure comes back — each
    /// naming its path — rather than only the first.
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

    /// The point of the keep-going policy: an op that fails (the live
    /// hostname landing in an unwritable /proc stand-in) must not stop
    /// the later hosts write from converging.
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

    // --- In-band planning ------------------------------------------------

    /// A healthy observed vlan link: 802.1Q and up. Tests for the
    /// degenerate shapes patch the fields.
    fn ovlan(name: &str, parent: &str, vid: u16) -> ObservedVlan {
        ObservedVlan {
            name: name.into(),
            parent: parent.into(),
            vid,
            protocol: VLAN_PROTO_8021Q,
            up: true,
        }
    }

    /// A bridge whose self entries are all plain tagged (flags 0) —
    /// the shape areted writes. Flagged entries use `entry`.
    fn obridge(name: &str, self_vids: &[u16]) -> ObservedBridge {
        ObservedBridge {
            name: name.into(),
            self_vids: self_vids
                .iter()
                .map(|&vid| BridgeVlanEntry { vid, flags: 0 })
                .collect(),
        }
    }

    fn entry(vid: u16, flags: u16) -> BridgeVlanEntry {
        BridgeVlanEntry { vid, flags }
    }

    fn observed(vlans: &[ObservedVlan], bridges: &[ObservedBridge]) -> Option<LinkState> {
        Some(LinkState {
            vlans: vlans.to_vec(),
            bridges: bridges.to_vec(),
        })
    }

    /// A [`SystemState`] whose file half matches `desired` and whose
    /// kernel half is observed-empty, so in-band tests assert only
    /// vlan ops.
    fn file_converged(desired: &SystemConfig) -> SystemState {
        SystemState {
            hostname: desired.hostname.clone(),
            live_hostname: desired.hostname.clone(),
            hosts: render_hosts(desired),
            root_hash: None,
            dhcpcd_conf: render_dhcpcd_conf(desired).unwrap_or_default(),
            links: observed(&[], &[]),
        }
    }

    /// The order the whole design hangs on: the conf (a harmless file
    /// write) lands first so no vlan failure can block it, the bridge
    /// joins the vid and the link exists next, and only then does the
    /// reload go looking for the link the conf names.
    #[test]
    fn new_inband_vlan_lands_before_the_reload() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        actual.dhcpcd_conf = String::new(); // conf not written yet
        actual.links = observed(&[], &[obridge("bridge", &[1])]);

        assert_eq!(
            plan(&desired, &actual),
            vec![
                SystemOp::WriteDhcpcdConf(render_dhcpcd_conf(&desired).unwrap()),
                SystemOp::AddBridgeVid {
                    bridge: "bridge".into(),
                    vid: 40
                },
                SystemOp::CreateVlanLink {
                    name: "bridge.40".into(),
                    parent: "bridge".into(),
                    vid: 40
                },
                SystemOp::ReloadDhcpcd,
            ]
        );
    }

    /// The boot path for a box already in-band managed: nothing to do,
    /// so nothing is bounced and no netlink write happens.
    #[test]
    fn converged_inband_vlan_plans_nothing() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1, 40])],
        );

        assert!(plan(&desired, &actual).is_empty());
    }

    /// A vid change is a new link name: the old link is deleted (after
    /// the reload that moves dhcpcd off it), the new one created, and
    /// the bridge swaps membership with them.
    #[test]
    fn vid_change_replaces_link_and_membership() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(50);

        let mut actual = file_converged(&desired);
        actual.dhcpcd_conf = "# still names bridge.40\n".into();
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1, 40])],
        );

        assert_eq!(
            op_labels(&plan(&desired, &actual)),
            vec![
                "write_dhcpcd_conf",
                "add_bridge_vid",
                "create_vlan_link",
                "reload_dhcpcd",
                "delete_vlan_link",
                "delete_bridge_vid"
            ]
        );
    }

    /// The exact ops of a vid change, dhcpcd aside: new vid joins, new
    /// link created, old link deleted, old vid leaves.
    #[test]
    fn vid_change_exact_ops() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(50);

        let mut actual = file_converged(&desired);
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1, 40])],
        );

        assert_eq!(
            plan(&desired, &actual),
            vec![
                SystemOp::AddBridgeVid {
                    bridge: "bridge".into(),
                    vid: 50
                },
                SystemOp::CreateVlanLink {
                    name: "bridge.50".into(),
                    parent: "bridge".into(),
                    vid: 50
                },
                SystemOp::DeleteVlanLink {
                    name: "bridge.40".into()
                },
                SystemOp::DeleteBridgeVid {
                    bridge: "bridge".into(),
                    vid: 40
                },
            ]
        );
    }

    /// Unconfiguring in-band: the link is deleted only after the reload
    /// command has moved dhcpcd off it, and the bridge leaves the vid
    /// with it.
    #[test]
    fn removed_inband_is_torn_down_after_the_reload() {
        let mut desired = config("leaf-01", "");
        desired.management.oob = oob_dhcp("eth0");

        let mut actual = file_converged(&desired);
        actual.dhcpcd_conf = "# still names bridge.40\n".into();
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1, 40])],
        );

        assert_eq!(
            op_labels(&plan(&desired, &actual)),
            vec![
                "write_dhcpcd_conf",
                "reload_dhcpcd",
                "delete_vlan_link",
                "delete_bridge_vid"
            ]
        );
    }

    /// Native in-band creates nothing kernel-side: the kernel already
    /// delivers untagged traffic to the bridge device, so the whole
    /// apply is the dhcpcd render naming the bridge.
    #[test]
    fn native_inband_is_pure_dhcpcd() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = native();

        let mut actual = file_converged(&desired);
        actual.dhcpcd_conf = String::new();
        actual.links = observed(&[], &[obridge("bridge", &[1])]);

        let ops = plan(&desired, &actual);
        assert_eq!(op_labels(&ops), vec!["write_dhcpcd_conf", "reload_dhcpcd"]);
        let SystemOp::WriteDhcpcdConf(conf) = &ops[0] else {
            panic!("expected the conf write first");
        };
        assert!(conf.contains("allowinterfaces bridge\n"), "{conf}");
    }

    /// Switching tagged → native tears the tagged link down like any
    /// other teardown; the bridge itself needs no preparation.
    #[test]
    fn native_tears_down_a_tagged_leftover() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = native();

        let mut actual = file_converged(&desired);
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1, 40])],
        );

        assert_eq!(
            op_labels(&plan(&desired, &actual)),
            vec!["delete_vlan_link", "delete_bridge_vid"]
        );
    }

    /// A fully hands-off management section (both slots None) is
    /// hands-off for the links exactly as it is for the conf: the two
    /// halves must agree, or clearing management would delete the
    /// interface the operator is connected through while dhcpcd.conf —
    /// "not areted's to touch" — kept naming it. Ownership of the
    /// namespace resumes with either slot.
    #[test]
    fn empty_management_is_hands_off_for_links_too() {
        let desired = config("leaf-01", "");

        let mut actual = file_converged(&desired);
        actual.dhcpcd_conf = "# hand-written, not areted's business\n".into();
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1, 40])],
        );

        assert!(plan(&desired, &actual).is_empty());

        // Any configured slot resumes ownership: the stale tagged link
        // goes, and the conf is areted's again.
        let mut owned = config("leaf-01", "");
        owned.management.oob = oob_dhcp("eth0");
        let mut actual = file_converged(&owned);
        actual.dhcpcd_conf = "# hand-written\n".into();
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1, 40])],
        );
        assert_eq!(
            op_labels(&plan(&owned, &actual)),
            vec![
                "write_dhcpcd_conf",
                "reload_dhcpcd",
                "delete_vlan_link",
                "delete_bridge_vid"
            ]
        );
    }

    /// Two stale links (a crash between ops can leave both): all of
    /// them go, and each held vid leaves the bridge exactly once —
    /// links first, then the membership pass sweeps the vids.
    #[test]
    fn every_stale_namespace_link_is_torn_down() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(60);

        let mut actual = file_converged(&desired);
        actual.links = observed(
            &[
                ovlan("bridge.40", "bridge", 40),
                ovlan("bridge.50", "bridge", 50),
            ],
            &[obridge("bridge", &[1, 40, 50, 60])],
        );

        assert_eq!(
            plan(&desired, &actual),
            vec![
                SystemOp::CreateVlanLink {
                    name: "bridge.60".into(),
                    parent: "bridge".into(),
                    vid: 60
                },
                SystemOp::DeleteVlanLink {
                    name: "bridge.40".into()
                },
                SystemOp::DeleteVlanLink {
                    name: "bridge.50".into()
                },
                SystemOp::DeleteBridgeVid {
                    bridge: "bridge".into(),
                    vid: 40
                },
                SystemOp::DeleteBridgeVid {
                    bridge: "bridge".into(),
                    vid: 50
                },
            ]
        );
    }

    /// The leak the link-keyed teardown used to have: `AddBridgeVid`
    /// succeeded, `CreateVlanLink` crashed, and the rollback re-applied
    /// a config with no in-band — leaving a self-vid with no link.
    /// The membership pass is keyed on the observed entries, so the
    /// orphan is reclaimed.
    #[test]
    fn orphaned_self_vid_is_reclaimed() {
        let mut desired = config("leaf-01", "");
        desired.management.oob = oob_dhcp("eth0");

        let mut actual = file_converged(&desired);
        actual.links = observed(&[], &[obridge("bridge", &[1, 40])]);

        assert_eq!(
            plan(&desired, &actual),
            vec![SystemOp::DeleteBridgeVid {
                bridge: "bridge".into(),
                vid: 40
            }]
        );
    }

    /// A flagged (pvid/untagged) self entry for the desired vid is the
    /// wrong shape — frames would reach the bridge device untagged and
    /// starve the vlan link — and the kernel clears flags on re-add,
    /// so the same add op fixes it.
    #[test]
    fn flagged_membership_for_the_desired_vid_is_readded() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[ObservedBridge {
                name: "bridge".into(),
                self_vids: vec![
                    entry(1, BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED),
                    entry(40, BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED),
                ],
            }],
        );

        assert_eq!(op_labels(&plan(&desired, &actual)), vec!["add_bridge_vid"]);
    }

    /// A converged link that is administratively down is drift, not
    /// converged: dhcpcd can't use a down interface, and the kernel
    /// only auto-ups a vlan on its parent's transition.
    #[test]
    fn down_inband_link_is_brought_up() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        let mut down = ovlan("bridge.40", "bridge", 40);
        down.up = false;
        actual.links = observed(&[down], &[obridge("bridge", &[1, 40])]);

        assert_eq!(
            plan(&desired, &actual),
            vec![SystemOp::SetLinkUp {
                name: "bridge.40".into()
            }]
        );
    }

    /// An 802.1ad link with the right name, parent and vid still
    /// carries the wrong traffic — replaced like any other mismatch.
    #[test]
    fn wrong_protocol_link_is_replaced() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        let mut ad = ovlan("bridge.40", "bridge", 40);
        ad.protocol = 0x88a8;
        actual.links = observed(&[ad], &[obridge("bridge", &[1, 40])]);

        assert_eq!(
            op_labels(&plan(&desired, &actual)),
            vec!["create_vlan_link"]
        );
    }

    /// The guard the no-hostage rule needs: a dataplane apply can fail
    /// before the bridge exists and this pass still runs. With no
    /// bridge observed, nothing is created against it (the executor
    /// would die on the missing device and latch "the box is
    /// inconsistent"), while the teardown half — which never touches
    /// the bridge — still runs.
    #[test]
    fn absent_bridge_plans_no_creates() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        actual.links = observed(&[ovlan("bridge.50", "bridge", 50)], &[]);

        assert_eq!(
            op_labels(&plan(&desired, &actual)),
            vec!["delete_vlan_link"]
        );
    }

    /// vid 1 is the kernel's default_pvid entry with pvid/untagged
    /// semantics areted never wrote — teardown of a hand-made
    /// `bridge.1` deletes the link but never its membership.
    #[test]
    fn bridge_vid_1_is_never_removed() {
        let mut desired = config("leaf-01", "");
        desired.management.oob = oob_dhcp("eth0");

        // An owned name whose kernel vid was hand-tampered to 1: the
        // link goes, the default_pvid membership never does.
        let mut actual = file_converged(&desired);
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 1)],
            &[obridge("bridge", &[1])],
        );

        assert_eq!(
            op_labels(&plan(&desired, &actual)),
            vec!["delete_vlan_link"]
        );
    }

    /// Ownership is the `bridge.<vid>` namespace plus the plain-tagged
    /// self entries nothing else claims: vlan links with other names —
    /// whatever their parent or vid — keep both themselves and the
    /// vids they use, flagged (pvid/untagged) self entries are
    /// hand-made SVIs and stay, and other bridges are invisible.
    #[test]
    fn foreign_links_and_vids_are_never_touched() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        actual.links = observed(
            &[
                ovlan("bridge.40", "bridge", 40),
                ovlan("eth0.7", "eth0", 7),
                ovlan("mgmt", "bridge", 55),
                ovlan("hand0", "bridge", 99),
                // Names no config can produce are foreign too.
                ovlan("bridge.1", "bridge", 1),
                ovlan("bridge.9999", "bridge", 60),
            ],
            &[
                ObservedBridge {
                    name: "bridge".into(),
                    self_vids: vec![
                        entry(1, BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED),
                        entry(40, 0),
                        // Claimed by the foreign links above.
                        entry(55, 0),
                        entry(60, 0),
                        entry(99, 0),
                        // A hand-made untagged SVI: no link claims it,
                        // but the flags say areted never wrote it.
                        entry(200, BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED),
                    ],
                },
                obridge("br2", &[1, 9]),
            ],
        );

        assert!(plan(&desired, &actual).is_empty());
    }

    /// A namespace link on the wrong parent (or an orphan whose parent
    /// is gone — observed as "") is drift: replaced by its create op,
    /// and no membership is removed for a link that isn't on the
    /// bridge.
    #[test]
    fn mismatched_parent_is_replaced_not_deleted() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        actual.links = observed(
            &[ovlan("bridge.40", "", 40)],
            &[obridge("bridge", &[1, 40])],
        );

        assert_eq!(
            op_labels(&plan(&desired, &actual)),
            vec!["create_vlan_link"]
        );
    }

    /// Membership drift alone (someone `bridge vlan del`ed the self
    /// entry) is put back without touching the healthy link.
    #[test]
    fn self_vid_drift_alone_replans_membership() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1])],
        );

        assert_eq!(op_labels(&plan(&desired, &actual)), vec!["add_bridge_vid"]);
    }

    /// With no netlink connection the kernel goes unobserved: the file
    /// half converges completely and nothing vlan-shaped is planned —
    /// the seed path, where areted's boot reapply creates the link
    /// later and dhcpcd copes with it appearing after its own start.
    #[test]
    fn no_netlink_converges_files_and_leaves_vlans_alone() {
        let files = scratch("no-netlink");
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        desired.apply(&files, None).unwrap();

        assert_eq!(
            std::fs::read_to_string(files.hostname()).unwrap(),
            "leaf-01\n"
        );
        // The conf already names the link that doesn't exist yet.
        assert_eq!(
            std::fs::read_to_string(files.dhcpcd_conf()).unwrap(),
            render_dhcpcd_conf(&desired).unwrap()
        );
        cleanup(&files);
    }
}
