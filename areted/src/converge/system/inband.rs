//! The in-band management link: a tagged `bridge.<vid>` device hanging
//! off the dataplane bridge, plus the bridge's own VLAN membership that
//! feeds it.
//!
//! **Ownership doctrine**, stated once here so the planning code below
//! need not restate it: areted owns exactly the vlan links whose names
//! it could have created ([`parse_inband_link_name`]) and, on the
//! dataplane bridge, the *plain tagged* self entries no foreign link
//! claims. Everything else is somebody else's — a hand-made
//! `bridge.9999` no config can produce, a pvid/untagged self entry
//! (flags != 0) that is a hand-built SVI, vid 1 (the kernel's
//! default_pvid entry, written at enslave time), and every vlan link on
//! a parent other than the bridge. None of those are ever created,
//! deleted, or brought up here.
//!
//! Two more rules the planner leans on: an unobserved kernel
//! (`links: None`) plans nothing at all, because creating or deleting
//! against a guess is not reconciling; and an empty management section
//! is hands-off for links exactly as it is for `dhcpcd.conf`, so
//! clearing management can never delete the interface an operator is
//! connected through.

use netlink_arena::error::{ParseError, TransportError};
use netlink_arena::protocol::rtnetlink::link::{IFF_UP, SetLink};
use netlink_arena::types::{BridgeVlanEntry, LinkData};
use netlink_arena::{Bump, SwitchManager};
use snafu::prelude::*;

use crate::config::BRIDGE_NAME;
use crate::config::system::{Inband, SystemConfig, inband_link_name, parse_inband_link_name};

use super::{InterfaceNotFoundSnafu, NetlinkSnafu, SystemApplyError, SystemOp, SystemState};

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
pub(super) fn read_links(manager: &mut SwitchManager) -> Result<LinkState, SystemApplyError> {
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

/// The in-band portion of [`plan`], under the module's ownership
/// doctrine: the desired link is created, every other owned link
/// deleted, unclaimed plain-tagged self entries swept. Native in-band
/// creates nothing at all; it only tears stale tagged links down. And
/// the create half only runs against an observed bridge: every
/// converge runs the dataplane section first so it normally exists,
/// but the no-hostage rule runs this pass even when that apply failed
/// — possibly before the bridge was ever created — and must not die
/// on the missing device.
pub(super) fn plan_inband(desired: &SystemConfig, actual: &SystemState, ops: &mut Vec<SystemOp>) {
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
    // leak it forever. Only plain-tagged, non-vid-1 entries are ours
    // (the doctrine above); a vid claimed by a foreign vlan link on
    // the bridge is that link's business, not a leak.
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

/// A link's ifindex by name, or None when it doesn't exist.
pub(super) fn resolve_link(
    manager: &mut SwitchManager,
    name: &str,
) -> Result<Option<u32>, SystemApplyError> {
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
pub(super) fn resolve_vlan_link(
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
pub(super) fn vlan_link_up(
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

#[cfg(test)]
mod tests {
    use super::*;

    use crate::converge::system::fixtures::*;
    use crate::converge::system::{plan, render_dhcpcd_conf, render_hosts};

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
