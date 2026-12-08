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
//! is hands-off for links exactly as it is for `/etc/dhcpcd/`, so
//! clearing management can never delete the interface an operator is
//! connected through.

use netlink_arena::error::Error as NetlinkError;
use netlink_arena::rtnetlink::bridge_vlan::DumpBridgeVlans;
use netlink_arena::rtnetlink::link::{DumpLinks, GetLink, SetLink};
use netlink_arena::sys::ENETDOWN;
use netlink_arena::types::{BridgeVlanEntry, LinkData};
use netlink_arena::{Bump, Netlink};
use snafu::prelude::*;

use crate::config::BRIDGE_NAME;
use crate::config::system::{Inband, SystemConfig, inband_link_name, parse_inband_link_name};

use super::{InterfaceNotFoundSnafu, NetlinkSnafu, SystemApplyError, SystemOp, SystemState};

/// Observed vlan links and bridge VLAN self-membership — the part of
/// [`SystemState`] that comes from the kernel instead of `/etc`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkState {
    /// Every vlan-kind link on the box, whether or not the config
    /// describes it — the delete pass in [`plan_inband`] needs the strays.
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

/// The netlink half of [`read_current`](super::read_current): one link
/// dump, one bridge VLAN dump.
pub(super) fn read_links(netlink: &mut Netlink) -> Result<LinkState, SystemApplyError> {
    let arena = Bump::new();
    let links = netlink.get(&arena, &DumpLinks).context(NetlinkSnafu {
        op: "dump links".to_string(),
    })?;
    let bridge_vlans = netlink
        .get(&arena, &DumpBridgeVlans)
        .context(NetlinkSnafu {
            op: "dump bridge vlans".to_string(),
        })?;

    let mut state = LinkState::default();
    for link in links.iter() {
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
                    up: link.is_admin_up(),
                });
            }
            Some(LinkData::Bridge(_)) => {
                let self_vids = bridge_vlans
                    .by_index(link.index)
                    .map(|e| e.vlans.to_vec())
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

/// Plan in-band VLAN link and bridge self-membership ops. Returns
/// whether a VLAN link is being created in this plan so the caller can
/// configure its IPv6 sysctls and bounce dhcpcd onto it.
pub(super) fn plan_inband(
    desired: &SystemConfig,
    actual: &SystemState,
    ops: &mut Vec<SystemOp>,
) -> bool {
    let Some(links) = actual.links.as_ref() else {
        return false;
    };
    if desired.management.is_empty() {
        return false;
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
    let mut created = false;

    if let Some(vid) = desired_vid
        && bridge.is_some()
    {
        // Membership must be a *plain* tagged entry: pvid/untagged
        // flags would deliver the frames untagged to the bridge device
        // and starve the vlan link. Re-adding clears the flags, so
        // both "absent" and "flagged" plan the same add. Validation
        // bans vid 1; the `vid != 1` check keeps a hand-edited config
        // from clobbering the default_pvid entry.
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
            _ => {
                ops.push(SystemOp::CreateVlanLink {
                    name: inband_link_name(vid),
                    parent: BRIDGE_NAME.to_string(),
                    vid,
                });
                created = true;
            }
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

    created
}

/// A link's ifindex by name, or None when it doesn't exist.
pub(super) fn resolve_link(
    netlink: &mut Netlink,
    name: &str,
) -> Result<Option<u32>, SystemApplyError> {
    let arena = Bump::new();
    Ok(netlink
        .get(&arena, &GetLink::by_name(name))
        .context(NetlinkSnafu {
            op: format!("look up {name}"),
        })?
        .map(|link| link.index))
}

/// Like [`resolve_link`], but only a vlan-kind link resolves — the
/// delete paths use this so they can never take down a same-named link
/// of some other kind.
pub(super) fn resolve_vlan_link(
    netlink: &mut Netlink,
    name: &str,
) -> Result<Option<u32>, SystemApplyError> {
    let arena = Bump::new();
    Ok(netlink
        .get(&arena, &GetLink::by_name(name))
        .context(NetlinkSnafu {
            op: format!("look up {name}"),
        })?
        .filter(|link| matches!(link.link_data, Some(LinkData::Vlan(_))))
        .map(|link| link.index))
}

/// Bring a vlan link admin-up, tolerating a down parent: ENETDOWN
/// means the bridge isn't up yet, and the kernel ups every vlan on it
/// when it comes up (pinned by the netns tests) — so "deferred
/// to the parent" is a success, not a failure to unwind over.
pub(super) fn vlan_link_up(
    netlink: &mut Netlink,
    name: &str,
    op: &SystemOp,
) -> Result<(), SystemApplyError> {
    let index = resolve_link(netlink, name)?.context(InterfaceNotFoundSnafu {
        name: name.to_string(),
    })?;
    match netlink.apply(&SetLink::new(index).up()) {
        Ok(()) => Ok(()),
        Err(NetlinkError::Kernel {
            errno: ENETDOWN, ..
        }) => {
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
    use crate::converge::system::{DhcpcdInstance, DhcpcdState, plan, render_dhcpcd, render_hosts};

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

    fn dhcpcd_converged(conf: Option<String>) -> DhcpcdState {
        let running = conf.is_some();
        DhcpcdState {
            conf: conf.clone(),
            service_started: running,
            applied_conf: conf,
        }
    }

    /// A [`SystemState`] whose file and service halves match `desired`
    /// and whose kernel half is observed-empty, so in-band tests assert
    /// only vlan/IPv6 ops unless they patch `oob` or `inband`.
    fn file_converged(desired: &SystemConfig) -> SystemState {
        SystemState {
            hostname: desired.hostname.clone(),
            live_hostname: desired.hostname.clone(),
            hosts: render_hosts(desired),
            root_hash: None,
            authorized_keys: String::new(),
            manage_services: true,
            oob: dhcpcd_converged(render_dhcpcd(desired, DhcpcdInstance::Oob)),
            inband: dhcpcd_converged(render_dhcpcd(desired, DhcpcdInstance::Inband)),
            link_ipv6: Default::default(),
            links: observed(&[], &[]),
        }
    }

    /// The order the whole design hangs on: the conf lands first so no
    /// vlan failure can block it, the bridge joins the vid and the link
    /// exists next, IPv6 is enabled on the new link, and only then does
    /// `dhcpcd-inband` start on it.
    #[test]
    fn new_inband_vlan_lands_before_dhcpcd_start() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        actual.inband = DhcpcdState::default();
        actual.links = observed(&[], &[obridge("bridge", &[1])]);

        assert_eq!(
            plan(&desired, &actual),
            vec![
                SystemOp::WriteDhcpcdConf {
                    instance: DhcpcdInstance::Inband,
                    contents: render_dhcpcd(&desired, DhcpcdInstance::Inband).unwrap(),
                },
                SystemOp::AddBridgeVid {
                    bridge: "bridge".into(),
                    vid: 40
                },
                SystemOp::CreateVlanLink {
                    name: "bridge.40".into(),
                    parent: "bridge".into(),
                    vid: 40
                },
                SystemOp::SetLinkIpv6 {
                    name: "bridge.40".into(),
                    enabled: true,
                },
                SystemOp::StartDhcpcd(DhcpcdInstance::Inband),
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

    /// A vid change is a new link name: the new vid and link are
    /// prepared, IPv6 is enabled on the new link, `dhcpcd-inband`
    /// restarts onto it, and the old link and vid are torn down after.
    #[test]
    fn vid_change_replaces_link_and_membership() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(50);

        let mut actual = file_converged(&desired);
        actual.inband = DhcpcdState {
            conf: Some("# still names bridge.40\n".into()),
            service_started: true,
            applied_conf: Some("# still names bridge.40\n".into()),
        };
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
                "set_link_ipv6",
                "restart_dhcpcd",
                "delete_vlan_link",
                "delete_bridge_vid"
            ]
        );
    }

    /// The exact ops of a vid change, dhcpcd aside: new vid joins, new
    /// link created, IPv6 configured on it, old link deleted, old vid leaves.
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
                SystemOp::SetLinkIpv6 {
                    name: "bridge.50".into(),
                    enabled: true,
                },
                SystemOp::RestartDhcpcd(DhcpcdInstance::Inband),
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

    /// Unconfiguring in-band stops `dhcpcd-inband` without touching
    /// `dhcpcd-oob`, then deletes the vlan link and bridge self-vid.
    #[test]
    fn removed_inband_is_torn_down_after_stop() {
        let mut desired = config("leaf-01", "");
        desired.management.oob = oob_dhcp("eth0");

        let mut actual = file_converged(&desired);
        actual.inband = DhcpcdState {
            conf: Some("allowinterfaces bridge.40\n".into()),
            service_started: true,
            applied_conf: Some("allowinterfaces bridge.40\n".into()),
        };
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1, 40])],
        );

        assert_eq!(
            op_labels(&plan(&desired, &actual)),
            vec![
                "remove_dhcpcd_conf",
                "stop_dhcpcd",
                "delete_vlan_link",
                "delete_bridge_vid"
            ]
        );
    }

    /// Native in-band creates no vlan links: it writes the in-band conf
    /// naming the bridge and starts `dhcpcd-inband`.
    #[test]
    fn native_inband_starts_dhcpcd_on_bridge() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = native();

        let mut actual = file_converged(&desired);
        actual.inband = DhcpcdState::default();
        actual.links = observed(&[], &[obridge("bridge", &[1])]);

        let ops = plan(&desired, &actual);
        assert_eq!(op_labels(&ops), vec!["write_dhcpcd_conf", "start_dhcpcd"]);
        let SystemOp::WriteDhcpcdConf { instance, contents } = &ops[0] else {
            panic!("expected the conf write first");
        };
        assert_eq!(*instance, DhcpcdInstance::Inband);
        assert!(contents.contains("allowinterfaces bridge\n"), "{contents}");
    }

    /// Switching tagged → native tears the tagged link down like any
    /// other teardown; the bridge itself needs no vlan link.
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

    /// A fully hands-off management section (both `oob` and `inband`
    /// `None`) is hands-off for links, bridge IPv6, and dhcpcd alike.
    /// Ownership resumes as soon as either is configured.
    #[test]
    fn empty_management_is_hands_off_for_links_too() {
        let desired = config("leaf-01", "");

        let mut actual = file_converged(&desired);
        actual.inband = DhcpcdState {
            conf: Some("# hand-written, not areted's business\n".into()),
            service_started: true,
            applied_conf: Some("# hand-written, not areted's business\n".into()),
        };
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1, 40])],
        );

        assert!(plan(&desired, &actual).is_empty());

        // Configuring either resumes ownership: the stale tagged link
        // and `dhcpcd-inband` go, and `dhcpcd-oob` is started.
        let mut owned = config("leaf-01", "");
        owned.management.oob = oob_dhcp("eth0");
        let mut actual = file_converged(&owned);
        actual.oob = DhcpcdState::default();
        actual.inband = DhcpcdState {
            conf: Some("# hand-written\n".into()),
            service_started: true,
            applied_conf: Some("# hand-written\n".into()),
        };
        actual.links = observed(
            &[ovlan("bridge.40", "bridge", 40)],
            &[obridge("bridge", &[1, 40])],
        );
        assert_eq!(
            op_labels(&plan(&owned, &actual)),
            vec![
                "write_dhcpcd_conf",
                "remove_dhcpcd_conf",
                "start_dhcpcd",
                "stop_dhcpcd",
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
                SystemOp::SetLinkIpv6 {
                    name: "bridge.60".into(),
                    enabled: true,
                },
                SystemOp::RestartDhcpcd(DhcpcdInstance::Inband),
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

    /// `AddBridgeVid` can succeed and `CreateVlanLink` crash, leaving
    /// a self-vid with no link. The membership pass is keyed on the
    /// observed entries, so the orphan is reclaimed.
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

    /// Pins the plain-tagged membership rule in `plan_inband`: a
    /// flagged self entry for the desired vid plans the same add,
    /// which clears the flags.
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
            vec!["create_vlan_link", "set_link_ipv6", "restart_dhcpcd"]
        );
    }

    /// The guard the no-hostages rule (config/mod.rs) needs: a
    /// dataplane apply can fail before the bridge exists and this pass
    /// still runs. With no bridge observed nothing is created against
    /// it and `dhcpcd-inband` is not started, while teardown still runs.
    #[test]
    fn absent_bridge_plans_no_creates_or_inband_start() {
        let mut desired = config("leaf-01", "");
        desired.management.inband = inband(40);

        let mut actual = file_converged(&desired);
        actual.inband = DhcpcdState {
            conf: render_dhcpcd(&desired, DhcpcdInstance::Inband),
            service_started: false,
            applied_conf: None,
        };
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
    /// self entries nothing else claims: foreign vlan links and flagged
    /// self entries stay untouched.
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
                ovlan("bridge.1", "bridge", 1),
                ovlan("bridge.9999", "bridge", 60),
            ],
            &[
                ObservedBridge {
                    name: "bridge".into(),
                    self_vids: vec![
                        entry(1, BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED),
                        entry(40, 0),
                        entry(55, 0),
                        entry(60, 0),
                        entry(99, 0),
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
            vec!["create_vlan_link", "set_link_ipv6", "restart_dhcpcd"]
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

    /// Unobserved kernel (no netlink): the file half converges
    /// completely and nothing vlan-shaped is planned.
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
            std::fs::read_to_string(files.dhcpcd_conf(DhcpcdInstance::Inband)).unwrap(),
            render_dhcpcd(&desired, DhcpcdInstance::Inband).unwrap()
        );
        cleanup(&files);
    }
}
