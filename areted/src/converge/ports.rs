//! Port reconciliation with phase-ordered operations.
//!
//! Each port diff produces a `Vec<PortOp>` sorted by execution phase.
//!
//! Phases (in execution order):
//!   0. Controller  — set master (bridge/bond/none)
//!   1. VlanDelete  — remove stale VLAN memberships
//!   2. VlanAdd     — program new VLAN memberships
//!   3. LinkAttrs   — MTU, speed, IPv6
//!   4. AdminState  — bring link up/down (always last)
//!
//! Apply is forward-only. Failure recovery happens one layer up by
//! re-applying the last-known-good config; see
//! [`ConfigStore::commit`](crate::config::ConfigStore::commit).
//!
//! The enslave baseline: a port joining the bridge loses its old
//! membership and gains exactly one kernel-installed entry — vid 1,
//! PVID|UNTAGGED, the bridge's default_pvid. Post-enslave diffs must
//! start from that entry, or it silently survives and passes traffic
//! the config never allowed. default_pvid is 1 by assumption: areted
//! never configures it (the bridge reconcile manages vlan_filtering
//! only); if a default_pvid knob ever appears, the baseline must
//! become the observed value. The netns test
//! `enslaving_reconcile_converges_in_one_pass` pins the kernel half.
//!
//! IPv6 on ports: a port under a controller has addr_gen_mode None, so
//! it gets no link-local of its own. Its frames go to the bridge, so the
//! address would be unreachable, and it would still send neighbour
//! discovery and multicast listener traffic out that port. Any other
//! port has EUI-64. The kernel only uses the mode when the port comes
//! up: setting it keeps an address the port already has, and changing
//! it back adds none until the port goes down and up again.
//!
//! The alternative is the sysctl net.ipv6.conf.<port>.disable_ipv6, a
//! write to /proc/sys/net/ipv6/conf/<port>/disable_ipv6 (netlink can't
//! set it). Writing 1 removes the port's addresses at once and writing
//! 0 brings the link-local back, so it also covers ports that change
//! role while up. Revisit it if routed ports need that.

use std::collections::HashMap;

use itertools::{EitherOrBoth, Itertools};
use netlink_arena::error::Error as NetlinkError;
use netlink_arena::ethtool::link_mode::{LinkModesConfig, SetLinkModes};
use netlink_arena::rtnetlink::bridge_vlan::{AddBridgeVlans, DelBridgeVlans};
use netlink_arena::rtnetlink::link::SetLink;
use netlink_arena::types::{AddrGenMode, BridgeVlanEntry};
use netlink_arena::{Bump, Netlink};
use snafu::prelude::*;

use crate::config::dataplane::{Controller, ControllerId, KernelPortState, PortConfig, PortSpeed};
use crate::vlan::VlanList;

#[derive(Debug, Snafu)]
pub enum PortsError {
    #[snafu(display("Failed to read ports from kernel"))]
    Read { source: NetlinkError },

    #[snafu(display("Interface `{name}` not found"))]
    InterfaceNotFound { name: String },

    #[snafu(display("Failed to apply `{op}` on port `{name}`"))]
    Apply {
        name: String,
        op: PortOp,
        source: NetlinkError,
    },

    #[snafu(display(
        "Port `{name}` does not support {speed} (supported: {supported_mbps:?} Mb/s)"
    ))]
    UnsupportedSpeed {
        name: String,
        speed: PortSpeed,
        supported_mbps: Vec<u32>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Controller = 0,
    VlanDelete = 1,
    VlanAdd = 2,
    LinkAttrs = 3,
    AdminState = 4,
}

/// A single atomic change to a port. Each variant is one netlink call.
#[derive(Debug, Clone, PartialEq)]
pub enum PortOp {
    SetController {
        index: u32,
        master: Option<u32>,
    },
    SetMtu {
        index: u32,
        mtu: u32,
    },
    SetSpeed {
        index: u32,
        speed: PortSpeed,
        /// Supported speed-mode bits, set in the advertising mask when
        /// returning to autoneg (`PortSpeed::Auto`); flag bits (pause,
        /// FEC) are preserved. Unused for forced speeds. Bare AUTONEG=1
        /// would be EINVAL on mlxsw, which reports an empty advertising
        /// mask while autoneg is off.
        advertise: Vec<u32>,
    },
    SetAdminUp {
        index: u32,
        up: bool,
    },
    DeleteVlans {
        index: u32,
        vids: VlanList,
    },
    AddVlans {
        index: u32,
        entries: Vec<BridgeVlanEntry>,
    },
    SetAddrGenMode {
        index: u32,
        mode: AddrGenMode,
    },
}

impl PortOp {
    fn phase(&self) -> Phase {
        match self {
            PortOp::SetController { .. } => Phase::Controller,
            PortOp::DeleteVlans { .. } => Phase::VlanDelete,
            PortOp::AddVlans { .. } => Phase::VlanAdd,
            PortOp::SetMtu { .. } => Phase::LinkAttrs,
            PortOp::SetSpeed { .. } => Phase::LinkAttrs,
            PortOp::SetAddrGenMode { .. } => Phase::LinkAttrs,
            PortOp::SetAdminUp { .. } => Phase::AdminState,
        }
    }

    #[cfg(test)]
    fn label(&self) -> &'static str {
        match self {
            PortOp::SetController { .. } => "set_controller",
            PortOp::SetMtu { .. } => "set_mtu",
            PortOp::SetSpeed { .. } => "set_speed",
            PortOp::SetAdminUp { .. } => "set_admin",
            PortOp::DeleteVlans { .. } => "del_vlans",
            PortOp::AddVlans { .. } => "add_vlans",
            PortOp::SetAddrGenMode { .. } => "set_addr_gen_mode",
        }
    }
}

impl std::fmt::Display for PortOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PortOp::SetController {
                master: Some(id), ..
            } => write!(f, "controller={id}"),
            PortOp::SetController { master: None, .. } => write!(f, "nomaster"),
            PortOp::SetMtu { mtu, .. } => write!(f, "mtu={mtu}"),
            PortOp::SetSpeed { speed, .. } => write!(f, "speed={speed}"),
            PortOp::SetAdminUp { up, .. } => write!(f, "admin={}", if *up { "up" } else { "down" }),
            PortOp::DeleteVlans { vids, .. } => write!(f, "del_vlans={vids}"),
            PortOp::SetAddrGenMode { mode, .. } => write!(f, "addr_gen_mode={mode:?}"),
            PortOp::AddVlans { entries, .. } => {
                let vids: VlanList = entries.iter().map(|e| e.vid).collect();
                write!(f, "add_vlans={vids}")
            }
        }
    }
}

/// A port's ops, sorted by phase.
#[derive(Debug)]
pub struct PortPlan {
    pub port_name: String,
    ops: Vec<PortOp>,
}

impl PortPlan {
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

impl std::fmt::Display for PortPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.ops.is_empty() {
            return write!(f, "{}: no changes", self.port_name);
        }
        write!(f, "{}: ", self.port_name)?;
        for (i, op) in self.ops.iter().enumerate() {
            if i > 0 {
                write!(f, " → ")?;
            }
            write!(f, "{op}")?;
        }
        Ok(())
    }
}

// Plan construction: diff → collect ops → sort by phase
//
// `controller` is the desired controller resolved to a live ifindex
// (the config only stores names; see `resolve_controller`).
pub fn plan_port(
    desired: &PortConfig,
    actual: &KernelPortState,
    controller: Option<ControllerId>,
) -> PortPlan {
    let mut ops = Vec::new();
    let index = actual.index;
    let controller_changed = controller != actual.controller;
    let desired_is_bridge = matches!(controller, Some(ControllerId::Bridge(_)));

    if controller_changed {
        ops.push(PortOp::SetController {
            index,
            master: controller.map(|c| c.id()),
        });
    }

    if desired.mtu != actual.mtu {
        ops.push(PortOp::SetMtu {
            index,
            mtu: desired.mtu,
        });
    }

    // Only interfaces with ethtool link modes have a speed to plan.
    if let Some(actual_autoneg) = actual.autoneg {
        match desired.speed {
            PortSpeed::Auto => {
                // Matches only if autoneg is on AND advertising the full
                // supported set — a lazy "autoneg on" with a narrowed mask
                // would autonegotiate a subset of speeds.
                let full_advert = actual.advertised_speeds == actual.supported_speeds;
                if !(actual_autoneg && full_advert) {
                    ops.push(PortOp::SetSpeed {
                        index,
                        speed: PortSpeed::Auto,
                        advertise: actual.supported_speed_bits.clone(),
                    });
                }
            }
            forced => {
                // Skip only when the kernel observably confirms the desired
                // state. With autoneg off and the link down mlxsw can't
                // report the forced speed (actual.speed is None) — program
                // it anyway
                let verified = !actual_autoneg && actual.speed == Some(forced);
                if !verified {
                    ops.push(PortOp::SetSpeed {
                        index,
                        speed: forced,
                        advertise: Vec::new(),
                    });
                }
            }
        }
    }

    let mode = if controller.is_some() {
        AddrGenMode::None
    } else {
        AddrGenMode::Eui64
    };
    if actual.addr_gen_mode.is_some_and(|m| m != mode) {
        ops.push(PortOp::SetAddrGenMode { index, mode });
    }

    if desired.admin_up != actual.admin_up {
        ops.push(PortOp::SetAdminUp {
            index,
            up: desired.admin_up,
        });
    }

    // VLAN membership is only meaningful for bridge ports.
    if desired_is_bridge {
        let (del_vids, add_entries) = diff_vlans(desired, actual, controller_changed);
        if !del_vids.is_empty() {
            ops.push(PortOp::DeleteVlans {
                index,
                vids: del_vids,
            });
        }
        if !add_entries.is_empty() {
            ops.push(PortOp::AddVlans {
                index,
                entries: add_entries,
            });
        }
    }

    // Sort by phase — this is where all ordering comes from.
    ops.sort_by_key(|op| op.phase());

    PortPlan {
        port_name: actual.name.clone(),
        ops,
    }
}

/// Pre-flight check that every forced speed in the config is supported by
/// its port's hardware. Runs before planning so an invalid config rejects
/// the whole apply instead of half-applying.
/// Both slices must be sorted by name.
fn validate_speeds(desired: &[&PortConfig], actual: &[&KernelPortState]) -> Vec<PortsError> {
    let mut errors = Vec::new();
    for d in desired {
        let Some(mbps) = d.speed.as_kernel() else {
            continue; // Auto is always valid
        };
        let Ok(i) = actual.binary_search_by(|a| a.name.as_str().cmp(&d.name)) else {
            continue; // missing ports are logged and skipped during planning
        };
        let a = &actual[i];
        // No ethtool link modes → the planner emits no speed ops either.
        if a.autoneg.is_some() && !a.supported_speeds.contains(&mbps) {
            errors.push(PortsError::UnsupportedSpeed {
                name: d.name.clone(),
                speed: d.speed,
                supported_mbps: a.supported_speeds.clone(),
            });
        }
    }
    errors
}

fn execute_op(netlink: &mut Netlink, op: &PortOp) -> Result<(), NetlinkError> {
    match op {
        PortOp::SetController { index, master } => {
            let link = match master {
                Some(id) => SetLink::new(*index).controller(*id),
                None => SetLink::new(*index).nomaster(),
            };
            netlink.apply(&link)
        }
        PortOp::SetMtu { index, mtu } => netlink.apply(&SetLink::new(*index).mtu(*mtu)),
        PortOp::SetAddrGenMode { index, mode } => {
            netlink.apply(&SetLink::new(*index).addr_gen_mode(*mode))
        }
        PortOp::SetSpeed {
            index,
            speed,
            advertise,
        } => {
            let config = match speed.as_kernel() {
                Some(speed_mbps) => LinkModesConfig::Forced { speed_mbps },
                None => LinkModesConfig::Auto {
                    advertise: advertise.as_slice(),
                },
            };
            netlink.apply(&SetLinkModes {
                index: *index,
                config,
            })
        }
        PortOp::SetAdminUp { index, up } => {
            let link = if *up {
                SetLink::new(*index).up()
            } else {
                SetLink::new(*index).down()
            };
            netlink.apply(&link)
        }
        PortOp::DeleteVlans { index, vids } => netlink.apply(&DelBridgeVlans {
            index: *index,
            vids,
            on_self: false,
        }),
        PortOp::AddVlans { index, entries } => netlink.apply(&AddBridgeVlans {
            index: *index,
            vlans: entries,
            on_self: false,
        }),
    }
}

pub fn apply_plan(netlink: &mut Netlink, plan: &PortPlan) -> Result<(), PortsError> {
    for op in &plan.ops {
        tracing::debug!(port = %plan.port_name, %op, "applying");
        execute_op(netlink, op).context(ApplySnafu {
            name: plan.port_name.clone(),
            op: op.clone(),
        })?;
    }
    Ok(())
}

pub fn read_kernel(netlink: &mut Netlink) -> Result<Vec<KernelPortState>, PortsError> {
    let arena = Bump::new();
    let interfaces = crate::interface::dump_interfaces(netlink, &arena).context(ReadSnafu)?;

    let results = interfaces
        .iter()
        .map(|iface| {
            let speed = PortSpeed::infer(iface.autoneg, iface.advertised_speeds, iface.speed);

            let controller = match (iface.master_kind, iface.master_index) {
                (Some("bridge"), Some(i)) => Some(ControllerId::Bridge(i)),
                (Some("bond"), Some(i)) => Some(ControllerId::Bond(i)),
                _ => None,
            };

            let (allowed_vlans, native_vlan) = build_vlans(iface.vlans);

            KernelPortState {
                index: iface.index,
                name: iface.name.to_string(),
                admin_up: iface.is_admin_up(),
                mtu: iface.mtu,
                autoneg: iface.autoneg,
                speed,
                supported_speeds: iface.supported_speeds.to_vec(),
                advertised_speeds: iface.advertised_speeds.to_vec(),
                supported_speed_bits: iface.supported_speed_bits.to_vec(),
                allowed_vlans,
                native_vlan,
                controller,
                addr_gen_mode: iface.addr_gen_mode,
            }
        })
        .collect();

    Ok(results)
}

/// Plan every port change without touching the kernel: sort, validate
/// speeds against hardware, resolve controllers, and diff each port.
///
/// Fail fast: a config the switch can't satisfy — an unsupported speed,
/// a dangling controller, no bridge — returns the errors and no plans,
/// so nothing is half-applied. A configured port that's merely absent
/// from the kernel is different: that's transient kernel state (a
/// breakout mid-change, a config copied from a bigger model), not a
/// config error, and one stale entry must not veto converging the
/// other 47 ports. It logs and is skipped.
fn plan_all(
    bridge_name: &str,
    desired_ports: &[PortConfig],
    actual_ports: &[KernelPortState],
) -> Result<Vec<PortPlan>, Vec<PortsError>> {
    let mut desired_ports: Vec<&PortConfig> = desired_ports.iter().collect();
    let mut actual_ports: Vec<&KernelPortState> = actual_ports.iter().collect();
    desired_ports.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    actual_ports.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    // Config the hardware can't satisfy rejects the whole apply up front;
    // planning below is infallible.
    let speed_errors = validate_speeds(&desired_ports, &actual_ports);
    if !speed_errors.is_empty() {
        return Err(speed_errors);
    }

    // The config references controllers by name; resolve to live ifindexes
    // using the dump we already have
    let index_by_name: HashMap<String, u32> = actual_ports
        .iter()
        .map(|p| (p.name.clone(), p.index))
        .collect();

    let Some(&bridge_id) = index_by_name.get(bridge_name) else {
        return Err(vec![PortsError::InterfaceNotFound {
            name: bridge_name.to_string(),
        }]);
    };

    let walk = desired_ports
        .iter()
        .merge_join_by(actual_ports.iter(), |d, a| d.name.cmp(&a.name));

    let mut errors: Vec<PortsError> = Vec::new();
    let mut plans: Vec<PortPlan> = Vec::new();

    for item in walk {
        let plan = match item {
            EitherOrBoth::Both(desired, actual) => {
                match resolve_controller(desired.controller.as_ref(), &index_by_name) {
                    Ok(controller) => plan_port(desired, actual, controller),
                    Err(e) => {
                        errors.push(e);
                        continue;
                    }
                }
            }
            EitherOrBoth::Right(actual) => {
                // "swp" is the platform's front-panel port prefix; other
                // unconfigured links (mgmt, the bridge itself) aren't adopted.
                if !actual.name.starts_with("swp") {
                    continue;
                }
                // Unconfigured switch port → default to bridge with PVID 1.
                let desired = PortConfig {
                    name: actual.name.clone(),
                    controller: Some(Controller::Bridge(bridge_name.to_string())),
                    ..PortConfig::default()
                };
                plan_port(&desired, actual, Some(ControllerId::Bridge(bridge_id)))
            }
            EitherOrBoth::Left(desired) => {
                tracing::warn!(port = %desired.name, "in config but not in kernel; skipping");
                continue;
            }
        };

        if plan.is_empty() {
            continue;
        }

        plans.push(plan);
    }

    if errors.is_empty() {
        Ok(plans)
    } else {
        Err(errors)
    }
}

pub fn reconcile_all(
    netlink: &mut Netlink,
    bridge_name: &str,
    desired_ports: &[PortConfig],
    actual_ports: &[KernelPortState],
) -> Result<(), Vec<PortsError>> {
    let plans = plan_all(bridge_name, desired_ports, actual_ports)?;

    // One bad port doesn't stop the others ("no hostages",
    // config/mod.rs); everything rejectable up front already was, in
    // plan_all.
    let mut errors: Vec<PortsError> = Vec::new();
    for plan in &plans {
        tracing::info!(%plan);
        if let Err(e) = apply_plan(netlink, plan) {
            tracing::warn!(port = %plan.port_name, err = %e, "reconciliation failed");
            errors.push(e);
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Resolve a config controller (by name) to its live kernel ifindex.
fn resolve_controller(
    controller: Option<&Controller>,
    index_by_name: &HashMap<String, u32>,
) -> Result<Option<ControllerId>, PortsError> {
    let Some(controller) = controller else {
        return Ok(None);
    };
    let &index =
        index_by_name
            .get(controller.name())
            .ok_or_else(|| PortsError::InterfaceNotFound {
                name: controller.name().to_string(),
            })?;
    Ok(Some(match controller {
        Controller::Bridge(_) => ControllerId::Bridge(index),
        Controller::Bond(_) => ControllerId::Bond(index),
    }))
}

// Construct vlan deletions, and vlan additions to the port (del, add)
fn diff_vlans(
    desired: &PortConfig,
    actual: &KernelPortState,
    controller_changed: bool,
) -> (VlanList, Vec<BridgeVlanEntry>) {
    // The native VLAN is implicitly allowed; fold it into a local
    // effective set rather than mutating the caller's config.
    let mut allowed_vlans = desired.allowed_vlans.clone();
    if let Some(native) = desired.native_vlan {
        allowed_vlans.insert(native);
    }

    // Enslave in flight: diff against the enslave baseline (module doc),
    // not the pre-move membership its DELs would no longer match.
    let (actual_vlans, actual_native): (&[u16], Option<u16>) = if controller_changed {
        (&[1], Some(1))
    } else {
        (&actual.allowed_vlans, actual.native_vlan)
    };

    let mut del = Vec::new();
    let mut add = Vec::new();

    let walk = allowed_vlans
        .iter()
        .merge_join_by(actual_vlans.iter(), |d, a| d.cmp(a));

    for item in walk {
        match item {
            EitherOrBoth::Left(&vid) => add.push(vlan_entry(vid, desired.native_vlan)),
            EitherOrBoth::Right(&vid) => del.push(vid),
            EitherOrBoth::Both(&vid, _) => {
                let d_flags = pvid_flags(vid, desired.native_vlan);
                let a_flags = pvid_flags(vid, actual_native);
                if d_flags != a_flags {
                    add.push(BridgeVlanEntry {
                        vid,
                        flags: d_flags,
                    });
                }
            }
        }
    }

    (VlanList::from(del), add)
}

fn pvid_flags(vid: u16, native: Option<u16>) -> u16 {
    if Some(vid) == native {
        BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED
    } else {
        0
    }
}

fn vlan_entry(vid: u16, native: Option<u16>) -> BridgeVlanEntry {
    BridgeVlanEntry {
        vid,
        flags: pvid_flags(vid, native),
    }
}

fn build_vlans(vlans: &[BridgeVlanEntry]) -> (VlanList, Option<u16>) {
    let native = vlans.iter().find(|v| v.is_pvid()).map(|v| v.vid);
    let allowed = vlans.iter().map(|v| v.vid).collect();
    (allowed, native)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port_config(name: &str) -> PortConfig {
        PortConfig {
            name: name.to_string(),
            ..PortConfig::default()
        }
    }

    // Autonegotiating with the full mask advertised — matches the default
    // PortConfig speed (Auto), so speed contributes no ops unless a test
    // changes it.
    fn kernel_port(name: &str) -> KernelPortState {
        KernelPortState {
            index: 7,
            name: name.to_string(),
            admin_up: true,
            mtu: 9216,
            autoneg: Some(true),
            speed: Some(PortSpeed::Auto),
            supported_speeds: vec![1000, 10000, 25000],
            advertised_speeds: vec![1000, 10000, 25000],
            supported_speed_bits: vec![17, 19, 31, 32, 33],
            allowed_vlans: vec![1].into(),
            native_vlan: Some(1),
            controller: Some(ControllerId::Bridge(100)),
            addr_gen_mode: Some(AddrGenMode::None),
        }
    }

    /// The bridge as it appears in the kernel dump: index 100, matching
    /// the ControllerId::Bridge(100) the port fixtures are enslaved to.
    fn kernel_bridge(name: &str) -> KernelPortState {
        let mut bridge = kernel_port(name);
        bridge.index = 100;
        bridge.controller = None;
        bridge.addr_gen_mode = Some(AddrGenMode::Eui64);
        bridge
    }

    fn op_labels(plan: &PortPlan) -> Vec<&'static str> {
        plan.ops.iter().map(|op| op.label()).collect()
    }

    fn assert_before(plan: &PortPlan, before: &str, after: &str) {
        let labels = op_labels(plan);
        let a = labels
            .iter()
            .position(|l| *l == before)
            .unwrap_or_else(|| panic!("{before} not in plan: {labels:?}"));
        let b = labels
            .iter()
            .position(|l| *l == after)
            .unwrap_or_else(|| panic!("{after} not in plan: {labels:?}"));
        assert!(a < b, "expected {before} before {after}, got: {labels:?}");
    }

    #[test]
    fn noop_when_state_matches() {
        let actual = kernel_port("swp1");

        let desired = port_config("swp1");

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert!(plan.is_empty());
    }

    #[test]
    fn single_admin_change() {
        let actual = kernel_port("swp1");

        let mut desired = port_config("swp1");
        desired.admin_up = false;

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(op_labels(&plan), vec!["set_admin"]);
    }

    #[test]
    fn single_mtu_change() {
        let actual = kernel_port("swp1");

        let mut desired = port_config("swp1");
        desired.mtu = 1500;

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(op_labels(&plan), vec!["set_mtu"]);
    }

    #[test]
    fn bridged_port_gets_no_link_local_before_it_comes_up() {
        let mut actual = kernel_port("swp1");
        actual.admin_up = false;
        actual.addr_gen_mode = Some(AddrGenMode::Eui64);

        let plan = plan_port(
            &port_config("swp1"),
            &actual,
            Some(ControllerId::Bridge(100)),
        );
        assert!(plan.ops.contains(&PortOp::SetAddrGenMode {
            index: 7,
            mode: AddrGenMode::None
        }));
        assert_before(&plan, "set_addr_gen_mode", "set_admin");
    }

    #[test]
    fn port_leaving_the_bridge_gets_eui64() {
        let actual = kernel_port("swp1");

        let plan = plan_port(&port_config("swp1"), &actual, None);
        assert!(plan.ops.contains(&PortOp::SetAddrGenMode {
            index: 7,
            mode: AddrGenMode::Eui64
        }));
    }

    #[test]
    fn no_addr_gen_mode_op_without_ipv6_state() {
        let mut actual = kernel_port("swp1");
        actual.addr_gen_mode = None;

        let plan = plan_port(&port_config("swp1"), &actual, None);
        assert_eq!(op_labels(&plan), vec!["set_controller"]);
    }

    #[test]
    fn controller_before_vlans() {
        let actual = kernel_port("swp1");

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![10, 20].into();
        desired.native_vlan = Some(10);

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(200)));
        assert_before(&plan, "set_controller", "add_vlans");
    }

    #[test]
    fn vlan_deletes_before_adds() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![1, 30].into();
        actual.native_vlan = Some(1);

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![10, 20].into();
        desired.native_vlan = Some(10);

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_before(&plan, "del_vlans", "add_vlans");
    }

    #[test]
    fn admin_state_is_always_last() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = VlanList::default();
        actual.native_vlan = None;

        let mut desired = port_config("swp1");
        desired.mtu = 1500;
        desired.admin_up = false;
        desired.allowed_vlans = vec![10].into();
        desired.native_vlan = Some(10);

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(200)));
        let labels = op_labels(&plan);
        assert_eq!(
            labels.last(),
            Some(&"set_admin"),
            "admin must be last: {labels:?}"
        );
    }

    #[test]
    fn bond_port_has_no_vlan_ops() {
        let actual = kernel_port("swp1");

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![10, 20].into();

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bond(42)));
        let labels = op_labels(&plan);
        assert!(!labels.contains(&"add_vlans"));
        assert!(!labels.contains(&"del_vlans"));
    }

    /// A bridge move diffs against the post-enslave state, not the
    /// pre-move membership: the old bridge's 50/60 die with the move
    /// (no DELs for them — they'd be invalid), and the one entry the
    /// new bridge installs at enslave time (default_pvid, vid 1) is
    /// planned for deletion, so the move converges in one pass.
    #[test]
    fn bridge_move_diffs_against_the_new_bridge_default_pvid() {
        let mut actual = kernel_port("swp1");
        actual.controller = Some(ControllerId::Bridge(100));
        actual.allowed_vlans = vec![50, 60].into();
        actual.native_vlan = Some(50);

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![10, 20].into();
        desired.native_vlan = Some(10);

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(200)));

        assert_eq!(
            plan.ops[1],
            PortOp::DeleteVlans {
                index: 7,
                vids: vec![1].into(),
            },
            "exactly the default_pvid entry, none of the old bridge's: {:?}",
            plan.ops
        );
        assert!(op_labels(&plan).contains(&"add_vlans"));
    }

    #[test]
    fn vlan_change_produces_correct_order() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![1, 30].into();
        actual.native_vlan = Some(1);

        let mut desired = port_config("swp1");
        desired.mtu = 1500;
        desired.admin_up = false;
        desired.allowed_vlans = vec![10, 20].into();
        desired.native_vlan = Some(10);
        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        let labels = op_labels(&plan);

        assert_eq!(
            labels,
            vec!["del_vlans", "add_vlans", "set_mtu", "set_admin"],
            "vlan change order"
        );
    }

    #[test]
    fn change_pvid_to_existing_vlan() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![10, 20].into();
        actual.native_vlan = Some(10);

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![10, 20].into();
        desired.native_vlan = Some(20);

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));

        assert_eq!(
            plan.ops[0],
            PortOp::AddVlans {
                index: 7,
                entries: vec![
                    BridgeVlanEntry { vid: 10, flags: 0 },
                    BridgeVlanEntry {
                        vid: 20,
                        flags: BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED,
                    },
                ],
            }
        );
    }

    #[test]
    fn clear_native_vlan() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![1, 2].into();
        actual.native_vlan = Some(1);

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![1, 2].into();
        desired.native_vlan = None;

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(
            plan.ops[0],
            PortOp::AddVlans {
                index: 7,
                entries: vec![BridgeVlanEntry { vid: 1, flags: 0 },],
            }
        );
    }

    #[test]
    fn native_vlan_added_if_missing_from_allowed_vlans() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![1, 2].into();
        actual.native_vlan = Some(1);

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![1, 2].into();
        desired.native_vlan = Some(100);

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(
            plan.ops[0],
            PortOp::AddVlans {
                index: 7,
                entries: vec![
                    BridgeVlanEntry { vid: 1, flags: 0 },
                    BridgeVlanEntry {
                        vid: 100,
                        flags: BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED
                    },
                ],
            }
        );
    }

    #[test]
    fn remove_vlans() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![1, 2, 3, 4, 5].into();
        actual.native_vlan = Some(1);

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![1, 2].into();
        desired.native_vlan = Some(1);

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(
            plan.ops[0],
            PortOp::DeleteVlans {
                index: 7,
                vids: vec![3, 4, 5].into()
            }
        );
    }

    #[test]
    fn all_vlan_ops_at_once() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![1, 2, 3, 4, 5].into();
        actual.native_vlan = Some(1);

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![3, 4, 5, 6, 7].into();
        desired.native_vlan = Some(3);

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(
            plan.ops[0],
            PortOp::DeleteVlans {
                index: 7,
                vids: vec![1, 2].into()
            }
        );
        assert_eq!(
            plan.ops[1],
            PortOp::AddVlans {
                index: 7,
                entries: vec![
                    BridgeVlanEntry {
                        vid: 3,
                        flags: BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED
                    },
                    BridgeVlanEntry { vid: 6, flags: 0 },
                    BridgeVlanEntry { vid: 7, flags: 0 }
                ]
            }
        );
    }

    #[test]
    fn port_leaves_bridge() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![1, 2, 3, 4, 5].into();
        actual.native_vlan = Some(1);

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![].into();
        desired.native_vlan = None;

        let plan = plan_port(&desired, &actual, None);
        assert_eq!(
            plan.ops[0],
            PortOp::SetController {
                index: 7,
                master: None
            }
        );
    }

    #[test]
    fn add_native_vlan_from_existing_vlans() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![10, 20].into();
        actual.native_vlan = None;

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![10, 20].into();
        desired.native_vlan = Some(10);

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(
            plan.ops[0],
            PortOp::AddVlans {
                index: 7,
                entries: vec![BridgeVlanEntry {
                    vid: 10,
                    flags: BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED
                },],
            }
        );
    }

    #[test]
    fn change_pvid_to_existing_vlan_unordered() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![20, 10].into();
        actual.native_vlan = Some(20);

        let mut desired = port_config("swp1");
        desired.allowed_vlans = vec![10, 20].into();
        desired.native_vlan = Some(10);

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        let labels = op_labels(&plan);

        assert_eq!(labels, vec!["add_vlans"], "pvid change updates vlans");
    }

    #[test]
    fn full_change_produces_correct_order() {
        let mut actual = kernel_port("swp1");
        actual.allowed_vlans = vec![1, 30].into();
        actual.native_vlan = Some(1);

        let mut desired = port_config("swp1");
        desired.mtu = 1500;
        desired.admin_up = false;
        desired.allowed_vlans = vec![10, 20].into();
        desired.native_vlan = Some(10);

        // The del is the new bridge's enslave-time default_pvid entry
        // (vid 1) — the old membership (1, 30) dies with the master
        // change and is never deleted explicitly.
        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(200)));
        let labels = op_labels(&plan);
        println!("{}", plan);

        assert_eq!(
            labels,
            vec![
                "set_controller",
                "del_vlans",
                "add_vlans",
                "set_mtu",
                "set_admin"
            ],
            "full change order"
        );
    }

    #[test]
    fn force_speed_from_autoneg() {
        let actual = kernel_port("swp1");

        let mut desired = port_config("swp1");
        desired.speed = PortSpeed::S25G;

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(
            plan.ops,
            vec![PortOp::SetSpeed {
                index: 7,
                speed: PortSpeed::S25G,
                advertise: Vec::new(),
            }]
        );
    }

    #[test]
    fn forced_speed_matching_oper_is_noop() {
        let mut actual = kernel_port("swp1");
        actual.autoneg = Some(false);
        actual.speed = Some(PortSpeed::S25G);
        actual.advertised_speeds = Vec::new();

        let mut desired = port_config("swp1");
        desired.speed = PortSpeed::S25G;

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert!(plan.is_empty());
    }

    /// Pins `plan_port`'s forced-speed rule: an unverifiable forced
    /// speed is always programmed.
    #[test]
    fn dark_port_forced_speed_is_programmed() {
        let mut actual = kernel_port("swp1");
        actual.autoneg = Some(false);
        actual.speed = None;
        actual.advertised_speeds = Vec::new();

        let mut desired = port_config("swp1");
        desired.speed = PortSpeed::S25G;

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(op_labels(&plan), vec!["set_speed"]);
    }

    #[test]
    fn return_to_autoneg_advertises_full_supported_set() {
        let mut actual = kernel_port("swp1");
        actual.autoneg = Some(false);
        actual.speed = Some(PortSpeed::S10G);
        actual.advertised_speeds = Vec::new();

        let desired = port_config("swp1"); // default speed: Auto

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(
            plan.ops,
            vec![PortOp::SetSpeed {
                index: 7,
                speed: PortSpeed::Auto,
                advertise: vec![17, 19, 31, 32, 33],
            }]
        );
    }

    /// Autoneg on but advertising a subset (e.g. after a lazy speed change)
    /// still differs from Auto, which means "advertise everything".
    #[test]
    fn narrowed_advertising_is_not_auto() {
        let mut actual = kernel_port("swp1");
        actual.advertised_speeds = vec![10000];

        let desired = port_config("swp1");

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_eq!(op_labels(&plan), vec!["set_speed"]);
    }

    #[test]
    fn unsupported_speed_fails_validation() {
        let actual = kernel_port("swp1");

        let mut desired = port_config("swp1");
        desired.speed = PortSpeed::S100G;

        let errors = validate_speeds(&[&desired], &[&actual]);
        assert!(matches!(errors[..], [PortsError::UnsupportedSpeed { .. }]));
    }

    /// Ports without ethtool link modes are skipped by validation, matching
    /// the planner emitting no speed ops for them.
    #[test]
    fn validation_skips_ports_without_ethtool() {
        let mut actual = kernel_port("swp1");
        actual.autoneg = None;
        actual.supported_speeds = Vec::new();

        let mut desired = port_config("swp1");
        desired.speed = PortSpeed::S100G;

        assert!(validate_speeds(&[&desired], &[&actual]).is_empty());
    }

    /// Interfaces without ethtool link modes (no autoneg info) get no
    /// speed ops at all.
    #[test]
    fn no_speed_ops_without_ethtool() {
        let mut actual = kernel_port("swp1");
        actual.autoneg = None;
        actual.speed = None;
        actual.supported_speeds = Vec::new();
        actual.advertised_speeds = Vec::new();
        actual.supported_speed_bits = Vec::new();

        let mut desired = port_config("swp1");
        desired.speed = PortSpeed::S25G;

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert!(plan.is_empty());
    }

    #[test]
    fn speed_change_before_admin_state() {
        let mut actual = kernel_port("swp1");
        actual.admin_up = false;

        let mut desired = port_config("swp1");
        desired.speed = PortSpeed::S10G;

        let plan = plan_port(&desired, &actual, Some(ControllerId::Bridge(100)));
        assert_before(&plan, "set_speed", "set_admin");
    }

    /// A kernel swp* port with no config entry is driven to the default
    /// PortConfig on the configured bridge — the out-of-the-box policy.
    #[test]
    fn plan_all_adopts_unconfigured_swp_ports() {
        let mut actual = vec![kernel_bridge("bridge"), kernel_port("swp1")];
        actual[1].admin_up = false; // differs from the default (up)

        let plans = plan_all("bridge", &[], &actual).unwrap();

        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].port_name, "swp1");
        assert_eq!(op_labels(&plans[0]), vec!["set_admin"]);
    }

    /// Interfaces that aren't switch ports (eth0, lo, the bridge itself)
    /// are never adopted, no matter how far from defaults they sit.
    #[test]
    fn plan_all_ignores_non_switch_interfaces() {
        let mut actual = vec![kernel_bridge("bridge"), kernel_port("eth0")];
        actual[1].admin_up = false;

        let plans = plan_all("bridge", &[], &actual).unwrap();
        assert!(plans.is_empty(), "got {plans:?}");
    }

    /// The bridge must exist in the kernel before ports can be planned
    /// onto it; apply creates it first, so a missing bridge here is
    /// a real failure, not a config choice.
    #[test]
    fn plan_all_requires_the_bridge() {
        let errors = plan_all("bridge", &[], &[kernel_port("swp1")]).unwrap_err();
        assert!(
            matches!(&errors[..], [PortsError::InterfaceNotFound { name }] if name == "bridge"),
            "got {errors:?}"
        );
    }

    /// The merge-join only works over sorted inputs and plan_all owns
    /// the sort — so the order the caller happens to hold ports in must
    /// not change what gets planned.
    #[test]
    fn plan_all_sorts_unsorted_inputs() {
        let mut desired = vec![port_config("swp2"), port_config("swp1")];
        for d in &mut desired {
            d.admin_up = false; // differs from the kernel (up)
            d.controller = Some(Controller::Bridge("bridge".into()));
        }
        let actual = vec![
            kernel_port("swp2"),
            kernel_bridge("bridge"),
            kernel_port("swp1"),
        ];

        let plans = plan_all("bridge", &desired, &actual).unwrap();

        let names: Vec<_> = plans.iter().map(|p| p.port_name.as_str()).collect();
        assert_eq!(names, ["swp1", "swp2"]);
        for plan in &plans {
            assert_eq!(op_labels(plan), vec!["set_admin"]);
        }
    }

    /// The kernel dump → config mapping: every entry's vid is allowed,
    /// and the pvid entry — the kernel's spelling of the untagged vlan
    /// — reads back as the native vlan.
    #[test]
    fn build_vlans_maps_the_pvid_entry_to_native() {
        let entries = [
            vlan_entry(30, None),
            vlan_entry(10, None),
            vlan_entry(20, Some(20)),
        ];
        let (allowed, native) = build_vlans(&entries);
        assert_eq!(allowed, VlanList::from(vec![10, 20, 30]));
        assert_eq!(native, Some(20));
    }

    /// A pure trunk (no pvid entry) and an empty membership both read
    /// back with no native vlan — `None`, not a default.
    #[test]
    fn build_vlans_without_a_pvid_has_no_native() {
        let (allowed, native) = build_vlans(&[vlan_entry(10, None), vlan_entry(20, None)]);
        assert_eq!(allowed, VlanList::from(vec![10, 20]));
        assert_eq!(native, None);

        let (allowed, native) = build_vlans(&[]);
        assert!(allowed.is_empty());
        assert_eq!(native, None);
    }

    /// Pins the transient-port skip documented on `plan_all`.
    #[test]
    fn plan_all_skips_a_configured_port_missing_from_the_kernel() {
        let desired = vec![port_config("swp9")];
        let mut actual = vec![kernel_bridge("bridge"), kernel_port("swp1")];
        actual[1].admin_up = false; // swp1 still needs its plan

        let plans = plan_all("bridge", &desired, &actual).unwrap();

        assert_eq!(plans.len(), 1, "got {plans:?}");
        assert_eq!(plans[0].port_name, "swp1");
    }
}
