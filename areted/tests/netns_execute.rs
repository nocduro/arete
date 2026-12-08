// Live-kernel tests for the execute layer — bridge reconcile, ports
// reconcile, the system apply's vlan ops — run inside a private network
// namespace. The netlink crate's netns tests pin protocol and kernel
// semantics (ENETDOWN, auto-up, NLM_F_EXCL); these pin the reconcile
// logic areted builds on top: what gets planned against a live kernel
// and what the execute layer leaves behind.
//
// Same pattern as netlink_arena/tests/netns_write.rs: each test re-execs this
// binary under `unshare -rn` (user-mapped root + a fresh netns), so the
// writes are permitted and can't touch the real host network. Dummy
// links stand in for switch ports. If unshare or unprivileged user
// namespaces are unavailable, tests print why and pass.

use std::net::{IpAddr, Ipv6Addr};
use std::process::Command;
use std::time::{Duration, Instant};

use areted::config::BRIDGE_NAME;
use areted::config::dataplane::{
    BridgeConfig, Controller, ControllerId, DataplaneConfig, KernelPortState, PortConfig,
};
use areted::config::system::{Addressing, Inband, Ipv6Mode, Management, SystemConfig};
use areted::converge::bridge::DesiredBridge;
use areted::converge::system::SystemFiles;
use areted::converge::{bridge, ports};
use areted::facts::Facts;
use areted::interface;
use netlink_arena::rtnetlink::address::GetAddrs;
use netlink_arena::rtnetlink::bridge_vlan::{AddBridgeVlans, DumpBridgeVlans};
use netlink_arena::rtnetlink::link::{DeleteLink, DumpLinks, GetLink, IFF_UP, NewLink, SetLink};
use netlink_arena::types::{BridgeVlanEntry, LinkData, Mac};
use netlink_arena::{Bump, Netlink};

/// Set in the re-exec'd child so it runs the test body instead of spawning
/// another child. Recursion is impossible by construction, not by detection.
const MARKER: &str = "ARETE_NETNS_TEST";

/// Declare a test whose body runs inside a private network namespace,
/// with an open [`Netlink`] already verified to be isolated:
///
/// ```ignore
/// netns_test! {
///     fn my_test(netlink) { netlink.apply(&NewLink::new("bridge").bridge().vlan_filtering(true).up()).unwrap(); }
/// }
/// ```
///
/// Expands to a `#[test]` fn that re-execs itself under `unshare` (see
/// [`enter_netns`]), binds a `Netlink` to the caller-named
/// `$netlink`, and runs [`assert_isolated`] before the body. The macro
/// passes the fn's own name to libtest's `--exact` filter, so the two
/// can never drift — a mismatch would run zero tests in the child, exit
/// 0, and pass silently.
///
/// There is deliberately no cleanup arm: the namespace dies with the
/// child process and takes every link in it along, so teardown is free
/// by construction.
macro_rules! netns_test {
    ($(#[$attr:meta])* fn $name:ident($netlink:ident) $body:block) => {
        $(#[$attr])*
        #[test]
        fn $name() {
            if !enter_netns(stringify!($name)) {
                return;
            }
            let mut $netlink = Netlink::new().unwrap();
            assert_isolated(&mut $netlink);
            $body
        }
    };
}

/// Returns true when the caller should run the test body — i.e. we are the
/// child, already inside the namespace. In the parent this spawns the child
/// and returns false, so the body is skipped.
fn enter_netns(name: &str) -> bool {
    if std::env::var_os(MARKER).is_some() {
        return true;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let status = Command::new("unshare")
        .arg("--map-root-user")
        .arg("--net")
        .arg(&exe)
        .arg(name)
        .arg("--exact")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env(MARKER, "1")
        .status();

    match status {
        Ok(s) if s.success() => false,
        Ok(s) => panic!("netns child for {name} failed: {s}"),
        Err(e) => {
            eprintln!("SKIPPED {name}: cannot run `unshare --map-root-user --net`: {e}");
            false
        }
    }
}

/// A fresh netns has exactly one interface, so this doubles as a check that
/// the re-exec actually landed somewhere isolated — if it didn't, the tests
/// below would be reconciling the developer's real machine.
fn assert_isolated(netlink: &mut Netlink) {
    let arena = Bump::new();
    let links = netlink.get(&arena, &DumpLinks).unwrap();
    let names: Vec<_> = links.iter().map(|i| i.name).collect();
    assert_eq!(
        names,
        vec!["lo"],
        "not in a private netns; refusing to write"
    );
}

/// A link's ifindex by name; panics if it doesn't exist.
fn index_of(netlink: &mut Netlink, name: &str) -> u32 {
    let arena = Bump::new();
    netlink
        .get(&arena, &GetLink::by_name(name))
        .unwrap()
        .unwrap_or_else(|| panic!("{name} should exist"))
        .index
}

/// A link's MAC by name; panics if it doesn't exist or has none.
fn mac_of(netlink: &mut Netlink, name: &str) -> Mac {
    let arena = Bump::new();
    netlink
        .get(&arena, &GetLink::by_name(name))
        .unwrap()
        .unwrap_or_else(|| panic!("{name} should exist"))
        .mac
        .unwrap_or_else(|| panic!("{name} should have a MAC"))
}

/// The IPv6 link-local addresses on a link.
fn link_locals(netlink: &mut Netlink, name: &str) -> Vec<Ipv6Addr> {
    let index = index_of(netlink, name);
    let arena = Bump::new();
    netlink
        .get(&arena, &GetAddrs { index })
        .unwrap()
        .iter()
        .filter(|a| a.index == index)
        .filter_map(|a| match a.address {
            Some(IpAddr::V6(v6)) if v6.is_unicast_link_local() => Some(v6),
            _ => None,
        })
        .collect()
}

/// One port's kernel state, through the same read the reconcile uses.
fn state_of(netlink: &mut Netlink, name: &str) -> KernelPortState {
    ports::read_kernel(netlink)
        .unwrap()
        .into_iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("{name} should exist"))
}

fn bridged_port(name: &str) -> PortConfig {
    PortConfig {
        name: name.to_string(),
        controller: Some(Controller::Bridge(BRIDGE_NAME.to_string())),
        ..PortConfig::default()
    }
}

// --- bridge reconcile ---

netns_test! {
    fn bridge_reconcile_creates_the_bridge(netlink) {
        let actual = bridge::read_kernel(&mut netlink).unwrap();
        assert!(actual.is_empty(), "fresh netns has no bridges");

        let desired = DesiredBridge {
            vlan_filtering: true,
            mac: None,
        };
        bridge::reconcile(&mut netlink, &desired, &actual).unwrap();

        let bridges = bridge::read_kernel(&mut netlink).unwrap();
        assert_eq!(bridges.len(), 1, "got {bridges:?}");
        assert_eq!(bridges[0].name, BRIDGE_NAME);
        assert!(bridges[0].vlan_filtering);
        assert!(bridges[0].admin_up, "created up");
    }
}

netns_test! {
    /// Attribute drift is fixed in place — same ifindex, member ports
    /// kept — while any bridge that isn't ours is deleted. The ifindex
    /// comparison is the "no flap" proof: a delete-and-recreate would
    /// converge to the same attributes with a new index and a torn-down
    /// dataplane.
    fn bridge_reconcile_fixes_drift_in_place_and_deletes_strays(netlink) {
        netlink.apply(&NewLink::new(BRIDGE_NAME).bridge().vlan_filtering(false).up()).unwrap();
        netlink.apply(&NewLink::new("br-stray").bridge().vlan_filtering(true).up()).unwrap();
        netlink.apply(&NewLink::new("swp1").dummy()).unwrap();
        let bridge_index = index_of(&mut netlink, BRIDGE_NAME);
        let port_index = index_of(&mut netlink, "swp1");
        netlink
            .apply(&SetLink::new(port_index).controller(bridge_index))
            .unwrap();

        let desired = DesiredBridge {
            vlan_filtering: true,
            mac: None,
        };
        let actual = bridge::read_kernel(&mut netlink).unwrap();
        bridge::reconcile(&mut netlink, &desired, &actual).unwrap();

        let arena = Bump::new();
        assert!(
            netlink.get(&arena, &GetLink::by_name("br-stray")).unwrap().is_none(),
            "stray bridge deleted"
        );
        let bridges = bridge::read_kernel(&mut netlink).unwrap();
        assert_eq!(bridges.len(), 1);
        assert!(bridges[0].vlan_filtering, "drift fixed");
        assert_eq!(
            index_of(&mut netlink, BRIDGE_NAME),
            bridge_index,
            "fixed in place, not recreated"
        );
        let port = netlink.get(&arena, &GetLink::by_name("swp1")).unwrap().unwrap();
        assert_eq!(port.master_index, Some(bridge_index), "member kept");
    }
}

netns_test! {
    /// The boot path for a converged box: the reconcile touches
    /// nothing. The ifindex comparison is the proof it wasn't
    /// deleted and recreated.
    fn bridge_reconcile_leaves_a_converged_bridge_alone(netlink) {
        netlink.apply(&NewLink::new(BRIDGE_NAME).bridge().vlan_filtering(true).up()).unwrap();
        let bridge_index = index_of(&mut netlink, BRIDGE_NAME);

        let desired = DesiredBridge {
            vlan_filtering: true,
            mac: None,
        };
        let actual = bridge::read_kernel(&mut netlink).unwrap();
        bridge::reconcile(&mut netlink, &desired, &actual).unwrap();

        let bridges = bridge::read_kernel(&mut netlink).unwrap();
        assert_eq!(bridges.len(), 1);
        assert!(bridges[0].vlan_filtering && bridges[0].admin_up);
        assert_eq!(
            index_of(&mut netlink, BRIDGE_NAME),
            bridge_index,
            "left in place, not recreated"
        );
    }
}

netns_test! {
    fn bridge_reconcile_ups_a_hand_downed_bridge(netlink) {
        netlink.apply(&NewLink::new(BRIDGE_NAME).bridge().vlan_filtering(true).up()).unwrap();
        let bridge_index = index_of(&mut netlink, BRIDGE_NAME);
        netlink.apply(&SetLink::new(bridge_index).down()).unwrap();

        let desired = DesiredBridge {
            vlan_filtering: true,
            mac: None,
        };
        let actual = bridge::read_kernel(&mut netlink).unwrap();
        assert!(!actual[0].admin_up, "observed down before the reconcile");
        bridge::reconcile(&mut netlink, &desired, &actual).unwrap();

        let bridges = bridge::read_kernel(&mut netlink).unwrap();
        assert!(bridges[0].admin_up);
    }
}

/// The ASIC base MAC the bridge tests use; ports get base + index,
/// as mlxsw gives them.
const BASE: Mac = Mac([0x02, 0x3f, 0x72, 0x30, 0xa5, 0x00]);

/// Create dummy ports `swp1`..`swp{n}` with MACs base + 1..n.
fn create_ports(netlink: &mut Netlink, n: u8) -> Vec<String> {
    (1..=n)
        .map(|i| {
            let name = format!("swp{i}");
            let mut mac = BASE;
            mac.0[5] = i;
            netlink
                .apply(&NewLink::new(&name).mac(mac).dummy())
                .unwrap();
            name
        })
        .collect()
}

netns_test! {
    /// The bridge's MAC is fixed from creation on: ports joining and
    /// leaving, including the one with the lowest MAC, never change it.
    fn bridge_mac_survives_port_churn(netlink) {
        let ports = create_ports(&mut netlink, 3);

        let desired = DesiredBridge {
            vlan_filtering: true,
            mac: Some(BASE),
        };
        bridge::reconcile(&mut netlink, &desired, &[]).unwrap();
        let bridge_index = index_of(&mut netlink, BRIDGE_NAME);
        assert_eq!(mac_of(&mut netlink, BRIDGE_NAME), BASE, "at create");

        for name in &ports {
            let index = index_of(&mut netlink, name);
            netlink.apply(&SetLink::new(index).controller(bridge_index)).unwrap();
        }
        assert_eq!(mac_of(&mut netlink, BRIDGE_NAME), BASE, "after ports joined");

        // Remove swp1, the lowest MAC: the kernel's default pick.
        let index = index_of(&mut netlink, "swp1");
        netlink.apply(&SetLink::new(index).nomaster()).unwrap();
        assert_eq!(mac_of(&mut netlink, BRIDGE_NAME), BASE, "after swp1 left");

        for name in &ports {
            let index = index_of(&mut netlink, name);
            netlink.apply(&SetLink::new(index).nomaster()).unwrap();
        }
        assert_eq!(mac_of(&mut netlink, BRIDGE_NAME), BASE, "after all ports left");
    }
}

netns_test! {
    /// A bridge with the kernel's MAC gets the base MAC in place, and a
    /// second reconcile changes nothing.
    fn bridge_reconcile_fixes_a_drifted_mac_in_place(netlink) {
        let ports = create_ports(&mut netlink, 2);
        netlink.apply(&NewLink::new(BRIDGE_NAME).bridge().vlan_filtering(true).up()).unwrap();
        let bridge_index = index_of(&mut netlink, BRIDGE_NAME);
        for name in &ports {
            let index = index_of(&mut netlink, name);
            netlink.apply(&SetLink::new(index).controller(bridge_index)).unwrap();
        }
        assert_ne!(mac_of(&mut netlink, BRIDGE_NAME), BASE, "kernel picked a port's MAC");

        let desired = DesiredBridge {
            vlan_filtering: true,
            mac: Some(BASE),
        };
        for _ in 0..2 {
            let actual = bridge::read_kernel(&mut netlink).unwrap();
            bridge::reconcile(&mut netlink, &desired, &actual).unwrap();
            assert_eq!(mac_of(&mut netlink, BRIDGE_NAME), BASE);
            assert_eq!(index_of(&mut netlink, BRIDGE_NAME), bridge_index, "fixed in place");
        }
    }
}

// --- ports reconcile ---

netns_test! {
    /// The full converge on already-enslaved ports: MTU, admin state,
    /// VLAN membership and PVID all reach the desired state in one
    /// pass, including deleting the enslave-time default_pvid entry.
    /// A second reconcile against a fresh observation changes nothing.
    fn ports_reconcile_converges_and_is_idempotent(netlink) {
        netlink.apply(&NewLink::new(BRIDGE_NAME).bridge().vlan_filtering(true).up()).unwrap();
        let bridge_index = index_of(&mut netlink, BRIDGE_NAME);
        for name in ["swp1", "swp2"] {
            netlink.apply(&NewLink::new(name).dummy()).unwrap();
            let index = index_of(&mut netlink, name);
            netlink
                .apply(&SetLink::new(index).controller(bridge_index))
                .unwrap();
        }

        let mut swp1 = bridged_port("swp1");
        swp1.mtu = 1500;
        swp1.allowed_vlans = vec![10, 20].into();
        swp1.native_vlan = Some(10);
        let mut swp2 = bridged_port("swp2");
        swp2.mtu = 1400;
        swp2.admin_up = false;
        let desired = vec![swp1, swp2];

        let actual = ports::read_kernel(&mut netlink).unwrap();
        ports::reconcile_all(&mut netlink, BRIDGE_NAME, &desired, &actual).unwrap();

        let swp1 = state_of(&mut netlink, "swp1");
        assert_eq!(swp1.mtu, 1500);
        assert!(swp1.admin_up);
        assert_eq!(swp1.controller, Some(ControllerId::Bridge(bridge_index)));
        assert_eq!(&*swp1.allowed_vlans, &[10, 20], "default_pvid 1 deleted");
        assert_eq!(swp1.native_vlan, Some(10));
        let swp2 = state_of(&mut netlink, "swp2");
        assert_eq!(swp2.mtu, 1400);
        assert!(!swp2.admin_up);

        // Idempotence, observed: a second reconcile over a fresh read
        // must leave the kernel exactly as it found it.
        let before = ports::read_kernel(&mut netlink).unwrap();
        ports::reconcile_all(&mut netlink, BRIDGE_NAME, &desired, &before).unwrap();
        assert_eq!(before, ports::read_kernel(&mut netlink).unwrap());
    }
}

netns_test! {
    /// No port has IPv6, in the bridge or not. A port that comes up
    /// under areted never gets a link-local; a port that already had
    /// one loses it at once. The hand-made bridge still gets one, which
    /// shows IPv6 is on in this netns.
    fn ports_have_no_ipv6(netlink) {
        netlink.apply(&NewLink::new(BRIDGE_NAME).bridge().vlan_filtering(true).up()).unwrap();
        for name in ["swp1", "swp2", "swp3"] {
            netlink.apply(&NewLink::new(name).dummy()).unwrap();
        }
        // swp2 is up, with its link-local, before areted bridges it.
        let swp2 = index_of(&mut netlink, "swp2");
        netlink.apply(&SetLink::new(swp2).up()).unwrap();
        assert_eq!(link_locals(&mut netlink, "swp2").len(), 1, "swp2 starts with one");

        let unbridged = PortConfig {
            name: "swp3".to_string(),
            ..PortConfig::default()
        };
        let desired = vec![bridged_port("swp1"), bridged_port("swp2"), unbridged];
        let actual = ports::read_kernel(&mut netlink).unwrap();
        ports::reconcile_all(&mut netlink, BRIDGE_NAME, &desired, &actual).unwrap();

        assert_eq!(link_locals(&mut netlink, BRIDGE_NAME).len(), 1, "bridge has one");
        assert!(link_locals(&mut netlink, "swp1").is_empty(), "came up bridged");
        assert!(!state_of(&mut netlink, "swp2").ipv6);
        assert!(link_locals(&mut netlink, "swp2").is_empty(), "gone at once");
        assert!(state_of(&mut netlink, "swp3").admin_up, "swp3 is up, outside the bridge");
        assert!(link_locals(&mut netlink, "swp3").is_empty(), "came up unbridged");
    }
}

netns_test! {
    /// The behavior the store layer's unwind logic cites as an
    /// assumption: one port failing to apply must not stop the others
    /// from converging. The failure here is the realistic one — a port
    /// vanishing between observe and apply (breakout mid-change,
    /// hotplug) — so the ops hit a dead ifindex.
    fn ports_reconcile_continues_past_a_failed_port(netlink) {
        netlink.apply(&NewLink::new(BRIDGE_NAME).bridge().vlan_filtering(true).up()).unwrap();
        netlink.apply(&NewLink::new("swp1").dummy()).unwrap();
        netlink.apply(&NewLink::new("swp2").dummy()).unwrap();

        let mut swp1 = bridged_port("swp1");
        swp1.mtu = 1400;
        let mut swp2 = bridged_port("swp2");
        swp2.mtu = 1400;
        let desired = vec![swp1, swp2];

        // Observe, then yank swp1 before the apply.
        let actual = ports::read_kernel(&mut netlink).unwrap();
        let swp1_index = index_of(&mut netlink, "swp1");
        netlink.apply(&DeleteLink { index: swp1_index }).unwrap();

        let errors = ports::reconcile_all(&mut netlink, BRIDGE_NAME, &desired, &actual)
            .expect_err("ops against the deleted port must fail");
        assert!(
            matches!(&errors[..], [ports::PortsError::Apply { name, .. }] if name == "swp1"),
            "exactly the dead port errors: {errors:?}"
        );

        // swp2 converged anyway.
        let swp2 = state_of(&mut netlink, "swp2");
        assert_eq!(swp2.mtu, 1400);
        assert_eq!(
            swp2.controller,
            Some(ControllerId::Bridge(index_of(&mut netlink, BRIDGE_NAME)))
        );
    }
}

// --- system apply: in-band vlan ops ---

/// A scratch root with the directories the system apply writes into.
/// The netns dies with the child, but files don't — callers remove the
/// returned root at the end.
fn scratch(tag: &str) -> (std::path::PathBuf, SystemFiles) {
    let root = std::env::temp_dir().join(format!("areted-netns-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
    (root.clone(), SystemFiles::under(root))
}

fn inband_vlan_config(vid: u16) -> SystemConfig {
    SystemConfig {
        management: Management {
            oob: None,
            inband: Some(Inband::Vlan {
                vid,
                addressing: Addressing::default(),
            }),
        },
        ..SystemConfig::default()
    }
}

netns_test! {
    /// The CreateVlanLink replace sequence: a same-named link with the
    /// wrong vid is deleted, recreated with the right one, and brought
    /// up — and the bridge's own membership gains the vid.
    fn system_apply_replaces_a_mismatched_inband_link(netlink) {
        netlink.apply(&NewLink::new(BRIDGE_NAME).bridge().vlan_filtering(true).up()).unwrap();
        let bridge_index = index_of(&mut netlink, BRIDGE_NAME);
        // Right name, wrong vid — the mismatch the plan replaces.
        netlink.apply(&NewLink::new("bridge.100").vlan(bridge_index, 999)).unwrap();
        let stale_index = index_of(&mut netlink, "bridge.100");

        let (root, files) = scratch("replace");
        inband_vlan_config(100)
            .apply(&files, Some(&mut netlink))
            .unwrap();

        let arena = Bump::new();
        let link = netlink
            .get(&arena, &GetLink::by_name("bridge.100"))
            .unwrap()
            .expect("link exists after apply");
        assert_ne!(link.index, stale_index, "replaced, not left in place");
        match link.link_data {
            Some(LinkData::Vlan(d)) => assert_eq!(d.id, 100),
            other => panic!("expected vlan link data, got {other:?}"),
        }
        assert_eq!(link.link_index, Some(bridge_index), "parented on the bridge");
        assert_eq!(link.flags & IFF_UP, IFF_UP, "upped after create");

        let dump = netlink.get(&arena, &DumpBridgeVlans).unwrap();
        let self_vids: Vec<u16> = dump
            .by_index(bridge_index)
            .map(|e| e.vlans.iter().map(|v| v.vid).collect())
            .unwrap_or_default();
        assert_eq!(self_vids, vec![1, 100], "bridge joined the vid");

        let _ = std::fs::remove_dir_all(root);
    }
}

netns_test! {
    /// ENETDOWN tolerance in vlan_link_up: with the bridge down, the
    /// apply still succeeds — the vlan is created and left for the
    /// kernel to bring up with its parent, which the second half
    /// verifies actually happens.
    fn system_apply_tolerates_a_down_parent(netlink) {
        netlink.apply(&NewLink::new(BRIDGE_NAME).bridge().vlan_filtering(true).up()).unwrap();
        let bridge_index = index_of(&mut netlink, BRIDGE_NAME);
        netlink.apply(&SetLink::new(bridge_index).down()).unwrap();

        let (root, files) = scratch("enetdown");
        inband_vlan_config(200)
            .apply(&files, Some(&mut netlink))
            .expect("a down parent must not fail the apply");

        let arena = Bump::new();
        let link = netlink
            .get(&arena, &GetLink::by_name("bridge.200"))
            .unwrap()
            .expect("created despite the down parent");
        assert_eq!(link.flags & IFF_UP, 0, "down while its parent is");

        // The deferred half of the contract: the parent coming up
        // brings the vlan with it. Wait for it: kernel 7.3 does this
        // from deferred work.
        netlink.apply(&SetLink::new(bridge_index).up()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let arena = Bump::new();
            let link = netlink
                .get(&arena, &GetLink::by_name("bridge.200"))
                .unwrap()
                .unwrap();
            if link.flags & IFF_UP == IFF_UP {
                break;
            }
            assert!(Instant::now() < deadline, "kernel upped it with the parent");
            std::thread::sleep(Duration::from_millis(5));
        }

        let _ = std::fs::remove_dir_all(root);
    }
}

// --- forward-order revert ---
//
// The store's unwind — a failed commit's rollback and the confirm
// window's revert — is a plain *forward* converge of the old config,
// dataplane before system, identical to the forward apply. There used
// to be a reverse-order `rollback()` on the theory that the system
// section may reference dataplane objects about to revert away; these
// tests pin the claim that let it be deleted: a forward converge
// restores the kernel from every state a failed or completed
// new-config apply can leave behind.

/// One forward converge, the same section order as the store's apply:
/// the bridge and ports exist before the system pass plans in-band
/// links against them.
fn converge(
    netlink: &mut Netlink,
    files: &SystemFiles,
    dataplane: &DataplaneConfig,
    system: &SystemConfig,
) {
    dataplane.apply(netlink, &Facts::default()).unwrap();
    system.apply(files, Some(netlink)).unwrap();
}

fn dataplane(ports: Vec<PortConfig>) -> DataplaneConfig {
    DataplaneConfig {
        bridge: BridgeConfig {
            vlan_filtering: true,
        },
        ports,
    }
}

/// The bridge device's own VLAN entries, by vid.
fn bridge_self_vids(netlink: &mut Netlink) -> Vec<u16> {
    let bridge_index = index_of(netlink, BRIDGE_NAME);
    let arena = Bump::new();
    let dump = netlink.get(&arena, &DumpBridgeVlans).unwrap();
    dump.by_index(bridge_index)
        .map(|e| e.vlans.iter().map(|v| v.vid).collect())
        .unwrap_or_default()
}

netns_test! {
    /// Revert from a *fully applied* new config: forward converge(old)
    /// puts every port attribute, VLAN membership, in-band link, and
    /// bridge self-vid back exactly where the old config had them —
    /// asserted by comparing full kernel observations, not spot checks.
    /// Nothing the system section owns (the stale `bridge.200` link)
    /// blocks the dataplane pass that runs first.
    fn forward_order_revert_restores_the_previous_config(netlink) {
        for name in ["swp1", "swp2"] {
            netlink.apply(&NewLink::new(name).dummy()).unwrap();
        }
        let (root, files) = scratch("fwd-revert");

        let mut swp1 = bridged_port("swp1");
        swp1.allowed_vlans = vec![10, 20].into();
        swp1.native_vlan = Some(10);
        let old_dp = dataplane(vec![swp1, bridged_port("swp2")]);
        let old_sys = inband_vlan_config(100);

        // The in-band link is the one object a revert legitimately
        // recreates (new ifindex); it's excluded from the exact
        // comparison and asserted on its own below. Keeping indexes in
        // the snapshot is the point for everything else: ports and
        // bridge must be converged in place, not flapped.
        let without_inband = |ports: Vec<KernelPortState>| {
            ports
                .into_iter()
                .filter(|p| p.name != "bridge.100")
                .collect::<Vec<_>>()
        };

        converge(&mut netlink, &files, &old_dp, &old_sys);
        let ports_before = without_inband(ports::read_kernel(&mut netlink).unwrap());
        let bridges_before = bridge::read_kernel(&mut netlink).unwrap();

        let mut swp1 = bridged_port("swp1");
        swp1.allowed_vlans = vec![30].into();
        swp1.native_vlan = Some(30);
        let mut swp2 = bridged_port("swp2");
        swp2.admin_up = false;
        let new_dp = dataplane(vec![swp1, swp2]);
        let new_sys = inband_vlan_config(200);

        converge(&mut netlink, &files, &new_dp, &new_sys);
        let arena = Bump::new();
        assert!(
            netlink.get(&arena, &GetLink::by_name("bridge.100")).unwrap().is_none(),
            "new config landed: old in-band link gone"
        );
        drop(arena);

        // The revert under test: forward order, old config.
        converge(&mut netlink, &files, &old_dp, &old_sys);

        assert_eq!(
            without_inband(ports::read_kernel(&mut netlink).unwrap()),
            ports_before,
            "ports restored exactly, in place"
        );
        assert_eq!(
            bridge::read_kernel(&mut netlink).unwrap(),
            bridges_before,
            "bridge restored exactly"
        );
        let arena = Bump::new();
        let link = netlink
            .get(&arena, &GetLink::by_name("bridge.100"))
            .unwrap()
            .expect("old in-band link recreated");
        match link.link_data {
            Some(LinkData::Vlan(d)) => assert_eq!(d.id, 100),
            other => panic!("expected vlan link data, got {other:?}"),
        }
        assert!(
            netlink.get(&arena, &GetLink::by_name("bridge.200")).unwrap().is_none(),
            "new in-band link torn down"
        );
        drop(arena);
        assert_eq!(
            bridge_self_vids(&mut netlink),
            vec![1, 100],
            "bridge membership restored"
        );

        let _ = std::fs::remove_dir_all(root);
    }
}

netns_test! {
    /// The bridge has IPv6 only while management is on it. It is
    /// created without a link-local, though a port is up, and with one
    /// under native in-band. With tagged in-band the vlan link on top
    /// has its own. A change turns the bridge's IPv6 on or off at once,
    /// with no recreate.
    fn bridge_has_ipv6_only_when_management_is_on_it(netlink) {
        netlink.apply(&NewLink::new("swp1").dummy()).unwrap();
        let (root, files) = scratch("bridge-ipv6");
        let dp = dataplane(vec![bridged_port("swp1")]);
        let tagged = inband_vlan_config(100);
        let native = SystemConfig {
            management: Management {
                oob: None,
                inband: Some(Inband::Native(Addressing::default())),
            },
            ..SystemConfig::default()
        };

        converge(&mut netlink, &files, &dp, &native);
        assert_eq!(link_locals(&mut netlink, BRIDGE_NAME).len(), 1, "created with one");
        let index = index_of(&mut netlink, BRIDGE_NAME);
        netlink.apply(&DeleteLink { index }).unwrap();

        // Empty management: only the bridge's create sets its IPv6.
        converge(&mut netlink, &files, &dp, &SystemConfig::default());
        let bridge_index = index_of(&mut netlink, BRIDGE_NAME);
        assert!(link_locals(&mut netlink, BRIDGE_NAME).is_empty(), "created without one");

        converge(&mut netlink, &files, &dp, &tagged);
        assert!(link_locals(&mut netlink, BRIDGE_NAME).is_empty(), "off with tagged in-band");
        assert_eq!(link_locals(&mut netlink, "bridge.100").len(), 1, "vlan link has its own");

        converge(&mut netlink, &files, &dp, &native);
        assert_eq!(link_locals(&mut netlink, BRIDGE_NAME).len(), 1, "on at once");

        // Empty management is hands-off: leaves the bridge's IPv6 alone.
        converge(&mut netlink, &files, &dp, &SystemConfig::default());
        assert_eq!(
            link_locals(&mut netlink, BRIDGE_NAME).len(),
            1,
            "empty management is hands-off"
        );

        // Native in-band with ipv6: none turns IPv6 off on the bridge.
        let native_v4_only = SystemConfig {
            management: Management {
                oob: None,
                inband: Some(Inband::Native(Addressing {
                    ipv6: Ipv6Mode::None,
                    ..Addressing::default()
                })),
            },
            ..SystemConfig::default()
        };
        converge(&mut netlink, &files, &dp, &native_v4_only);
        assert!(
            link_locals(&mut netlink, BRIDGE_NAME).is_empty(),
            "off with native ipv6: none"
        );

        converge(&mut netlink, &files, &dp, &native);
        assert_eq!(link_locals(&mut netlink, BRIDGE_NAME).len(), 1, "back on");

        converge(&mut netlink, &files, &dp, &tagged);
        assert!(link_locals(&mut netlink, BRIDGE_NAME).is_empty(), "off at once");
        assert_eq!(index_of(&mut netlink, BRIDGE_NAME), bridge_index, "not recreated");

        let _ = std::fs::remove_dir_all(root);
    }
}

netns_test! {
    /// The rollback scenario proper: a commit's forward apply dies
    /// partway — new dataplane fully applied, new system section only
    /// as far as its first op (`AddBridgeVid 200`; the vlan link never
    /// got created). Forward converge(old) unwinds it: ports revert,
    /// the orphaned self-vid is deleted, and the old in-band link —
    /// still correct throughout — is left in place, not flapped.
    fn forward_order_revert_unwinds_a_partial_apply(netlink) {
        netlink.apply(&NewLink::new("swp1").dummy()).unwrap();
        let (root, files) = scratch("fwd-partial");

        let mut swp1 = bridged_port("swp1");
        swp1.allowed_vlans = vec![10].into();
        let old_dp = dataplane(vec![swp1]);
        let old_sys = inband_vlan_config(100);
        converge(&mut netlink, &files, &old_dp, &old_sys);
        let ports_before = ports::read_kernel(&mut netlink).unwrap();
        let inband_index = index_of(&mut netlink, "bridge.100");

        // The interrupted new apply: dataplane done, system crashed
        // right after joining the bridge to the new vid.
        let mut swp1 = bridged_port("swp1");
        swp1.allowed_vlans = vec![30].into();
        dataplane(vec![swp1])
            .apply(&mut netlink, &Facts::default())
            .unwrap();
        let bridge_index = index_of(&mut netlink, BRIDGE_NAME);
        netlink
            .apply(&AddBridgeVlans { index: bridge_index, vlans: &[BridgeVlanEntry::trunk_tagged(200)], on_self: true })
            .unwrap();

        converge(&mut netlink, &files, &old_dp, &old_sys);

        assert_eq!(
            ports::read_kernel(&mut netlink).unwrap(),
            ports_before,
            "ports restored exactly"
        );
        assert_eq!(
            bridge_self_vids(&mut netlink),
            vec![1, 100],
            "orphaned self-vid 200 deleted"
        );
        assert_eq!(
            index_of(&mut netlink, "bridge.100"),
            inband_index,
            "the still-correct in-band link was not flapped"
        );

        let _ = std::fs::remove_dir_all(root);
    }
}

netns_test! {
    /// The case that forced `plan_inband`'s absent-bridge guard: an
    /// apply that died before the bridge ever existed. Reverse-order
    /// rollback ran system-first against no bridge and could only skip
    /// the in-band create, leaving management unconverged. Forward
    /// order has no such gap — the dataplane pass creates the bridge,
    /// so the same system pass brings up the in-band link. One
    /// converge, fully converged.
    fn forward_order_revert_converges_inband_from_a_bridgeless_box(netlink) {
        netlink.apply(&NewLink::new("swp1").dummy()).unwrap();
        let (root, files) = scratch("fwd-bridgeless");

        let old_dp = dataplane(vec![bridged_port("swp1")]);
        let old_sys = inband_vlan_config(100);
        converge(&mut netlink, &files, &old_dp, &old_sys);

        let arena = Bump::new();
        let link = netlink
            .get(&arena, &GetLink::by_name("bridge.100"))
            .unwrap()
            .expect("in-band link created in the same pass as the bridge");
        assert_eq!(link.flags & IFF_UP, IFF_UP, "and brought up");
        drop(arena);
        assert_eq!(bridge_self_vids(&mut netlink), vec![1, 100]);

        let _ = std::fs::remove_dir_all(root);
    }
}

netns_test! {
    /// A reconcile that *enslaves* a port converges its VLANs in one
    /// pass. The planner diffs against the post-enslave state — the
    /// default_pvid entry (vid 1) the kernel installs during the
    /// master change — so the DEL for it is planned up front rather
    /// than left for a second converge to observe. This is the kernel
    /// half of the hardcoded default_pvid == 1 assumption in
    /// `diff_vlans`: if enslaving ever leaves anything other than a
    /// vid-1 pvid entry, this test is what fails.
    fn enslaving_reconcile_converges_in_one_pass(netlink) {
        netlink.apply(&NewLink::new(BRIDGE_NAME).bridge().vlan_filtering(true).up()).unwrap();
        netlink.apply(&NewLink::new("swp1").dummy()).unwrap();

        let mut swp1 = bridged_port("swp1");
        swp1.allowed_vlans = vec![10, 20].into();
        swp1.native_vlan = Some(10);
        let desired = vec![swp1];

        let actual = ports::read_kernel(&mut netlink).unwrap();
        ports::reconcile_all(&mut netlink, BRIDGE_NAME, &desired, &actual).unwrap();

        let observed = state_of(&mut netlink, "swp1");
        assert_eq!(
            &*observed.allowed_vlans,
            &[10, 20],
            "no enslave-time default_pvid entry left behind"
        );
        assert_eq!(observed.native_vlan, Some(10));
    }
}

netns_test! {
    /// `get_full_interface_by_name` on the bridge itself must include
    /// the bridge-self VLAN list.
    fn get_full_interface_on_bridge_includes_self_vlans(netlink) {
        netlink.apply(&NewLink::new("br-test").bridge().vlan_filtering(true).up()).unwrap();
        let arena = Bump::new();
        let bridge = netlink.get(&arena, &GetLink::by_name("br-test")).unwrap().unwrap();
        netlink
            .apply(&AddBridgeVlans {
                index: bridge.index,
                vlans: &[BridgeVlanEntry::trunk_tagged(100)],
                on_self: true,
            })
            .unwrap();

        let arena = Bump::new();
        let iface = interface::get_full_interface_by_name(&mut netlink, &arena, "br-test")
            .unwrap()
            .expect("br-test exists");
        assert_eq!(iface.link_kind, Some("bridge"));
        let vids: Vec<u16> = iface.vlans.iter().map(|v| v.vid).collect();
        assert_eq!(vids, vec![1, 100]);
    }
}
