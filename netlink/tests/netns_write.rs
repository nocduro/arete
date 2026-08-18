// Live-kernel WRITE tests, run inside a private network namespace.
//
// The read-only live tests (live_kernel.rs) need no privilege, but creating
// links does. Rather than skip or require root, each test re-execs this test
// binary under `unshare -rn`: that maps the invoking user to root in a new
// user namespace and gives it a fresh network namespace, so the writes are
// both permitted and unable to touch the real host network.
//
// If `unshare` is missing or unprivileged user namespaces are disabled, the
// test prints why and passes — a CI environment without them should not fail
// the build, but it must say so rather than look like it ran.

use std::process::Command;

use bumpalo::Bump;
use netlink_arena::error::{ParseError, TransportError};
use netlink_arena::protocol::rtnetlink::link::SetLink;
use netlink_arena::sys::ENETDOWN;
use netlink_arena::types::{BridgeVlanEntry, LinkData};
use netlink_arena::{NetlinkRouteSocket, SwitchManager};

/// Set in the re-exec'd child so it runs the test body instead of spawning
/// another child. Recursion is impossible by construction, not by detection.
const MARKER: &str = "ARETE_NETNS_TEST";

/// Declare a test whose body runs inside a private network namespace,
/// with an open route socket already verified to be isolated:
///
/// ```ignore
/// netns_test! {
///     fn my_test(sock) { sock.create_bridge("br-test", true).unwrap(); }
/// }
/// ```
///
/// Expands to a `#[test]` fn that re-execs itself under `unshare` (see
/// [`enter_netns`]), binds `NetlinkRouteSocket` to the caller-named
/// `$sock`, and runs [`assert_isolated`] before the body. The macro
/// passes the fn's own name to libtest's `--exact` filter, so the two
/// can never drift — a mismatch would run zero tests in the child, exit
/// 0, and pass silently.
///
/// There is deliberately no cleanup arm: the namespace dies with the
/// child process and takes every link in it along, so teardown is free
/// by construction.
macro_rules! netns_test {
    ($(#[$attr:meta])* fn $name:ident($sock:ident) $body:block) => {
        $(#[$attr])*
        #[test]
        fn $name() {
            if !enter_netns(stringify!($name)) {
                return;
            }
            let mut $sock = NetlinkRouteSocket::new().unwrap();
            assert_isolated(&mut $sock);
            $body
        }
    };
}

/// Returns true when the caller should run the test body — i.e. we are the
/// child, already inside the namespace. In the parent this spawns the child
/// and returns false, so the body is skipped.
///
/// `name` must be this test's function name; libtest's `--exact` filter is
/// how the child is told which single test to run.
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
/// below would be creating links on the developer's real machine.
fn assert_isolated(sock: &mut NetlinkRouteSocket) {
    let arena = Bump::new();
    let links = sock.dump_links(&arena).unwrap();
    let names: Vec<_> = links.interfaces.iter().map(|i| i.name).collect();
    assert_eq!(
        names,
        vec!["lo"],
        "not in a private netns; refusing to write"
    );
}

netns_test! {
    fn create_vlan_over_a_bridge(sock) {
        sock.create_bridge("br-test", true).unwrap();
        let arena = Bump::new();
        let bridge = sock
            .get_link_by_name(&arena, "br-test")
            .unwrap()
            .expect("bridge exists after create");

        sock.create_vlan("br-test.100", bridge.index, 100).unwrap();

        // Re-read through the parse path the daemon uses, so this pins the
        // round trip and not just the syscall's return code.
        let arena = Bump::new();
        let vlan = sock
            .get_link_by_name(&arena, "br-test.100")
            .unwrap()
            .expect("vlan exists after create");

        assert_eq!(vlan.link_kind, Some("vlan"));
        match vlan.link_data {
            Some(LinkData::Vlan(data)) => {
                assert_eq!(data.id, 100);
                // The kernel default we deliberately don't write: 802.1Q.
                assert_eq!(data.protocol, 0x8100);
            }
            other => panic!("expected vlan link data, got {other:?}"),
        }
        // IFLA_LINK is how the reconcile pairs an observed vlan with its
        // parent — a mismatch there must read as drift, not be invisible.
        assert_eq!(
            vlan.link_index,
            Some(bridge.index),
            "vlan must name its parent"
        );
    }
}

netns_test! {
    /// Why `create_vlan` never asks for IFF_UP: requesting up while the parent is
    /// down fails with ENETDOWN — the order the system apply actually hits — and
    /// once the parent is up the kernel ups the vlan unprompted.
    fn vlan_admin_state_follows_the_parent(sock) {
        const IFF_UP: u32 = 1;

        // A bridge is created administratively up (it has no lower device
        // to be waiting on) — pin that before forcing it down for the
        // parent-down half of this test.
        sock.create_bridge("br-test", true).unwrap();
        let arena = Bump::new();
        let bridge = sock.get_link_by_name(&arena, "br-test").unwrap().unwrap();
        assert_eq!(
            bridge.flags & IFF_UP,
            IFF_UP,
            "create_bridge must bring the bridge up"
        );

        // Parent down: the vlan create still succeeds, and the vlan is
        // down with it.
        sock.set_link(SetLink::new(bridge.index).down()).unwrap();
        sock.create_vlan("br-test.42", bridge.index, 42).unwrap();

        let arena = Bump::new();
        let vlan = sock
            .get_link_by_name(&arena, "br-test.42")
            .unwrap()
            .unwrap();
        assert_eq!(vlan.flags & IFF_UP, 0, "vlan is down while its parent is");

        // Upping the vlan while the parent is down is ENETDOWN — the
        // exact code the system apply tolerates, counting on the auto-up
        // below to finish the job.
        let err = sock
            .set_link(SetLink::new(vlan.index).up())
            .expect_err("upping a vlan under a down parent must fail");
        match err {
            TransportError::Parse(ParseError::NetlinkError { errno, .. }) => {
                assert_eq!(errno, ENETDOWN);
            }
            other => panic!("expected a netlink errno, got {other:?}"),
        }

        // Bringing the parent up brings the vlan up, unprompted.
        sock.set_link(SetLink::new(bridge.index).up()).unwrap();
        let arena = Bump::new();
        let vlan = sock
            .get_link_by_name(&arena, "br-test.42")
            .unwrap()
            .unwrap();
        assert_eq!(
            vlan.flags & IFF_UP,
            IFF_UP,
            "the kernel ups a vlan when its lower device comes up"
        );
    }
}

netns_test! {
    /// A vlan created while its parent is *already* up does NOT come up on
    /// its own — 8021q's auto-up fires only on the parent's down→up
    /// transition. This is the case the system apply hits at runtime (the
    /// bridge is long up when a tagged in-band commit lands), and why the
    /// apply ups the link explicitly right after creating it.
    fn vlan_created_under_an_up_parent_stays_down_until_upped(sock) {
        const IFF_UP: u32 = 1;

        sock.create_bridge("br-test", true).unwrap();
        let arena = Bump::new();
        let bridge = sock.get_link_by_name(&arena, "br-test").unwrap().unwrap();
        assert_eq!(bridge.flags & IFF_UP, IFF_UP, "bridge is up from create");

        sock.create_vlan("br-test.7", bridge.index, 7).unwrap();
        let arena = Bump::new();
        let vlan = sock.get_link_by_name(&arena, "br-test.7").unwrap().unwrap();
        assert_eq!(
            vlan.flags & IFF_UP,
            0,
            "no parent transition, no auto-up — the vlan is born down"
        );

        sock.set_link(SetLink::new(vlan.index).up()).unwrap();
        let arena = Bump::new();
        let vlan = sock.get_link_by_name(&arena, "br-test.7").unwrap().unwrap();
        assert_eq!(vlan.flags & IFF_UP, IFF_UP);
    }
}

netns_test! {
    /// Deleting a vlan link is the unwind half of the apply, and it must leave
    /// the parent alone — the reconcile deletes stale mgmt interfaces without
    /// touching the bridge they hang off.
    fn delete_vlan_leaves_the_parent(sock) {
        sock.create_bridge("br-test", true).unwrap();
        let arena = Bump::new();
        let bridge = sock.get_link_by_name(&arena, "br-test").unwrap().unwrap();
        sock.create_vlan("br-test.100", bridge.index, 100).unwrap();

        let arena = Bump::new();
        let vlan = sock
            .get_link_by_name(&arena, "br-test.100")
            .unwrap()
            .unwrap();
        sock.delete_link(vlan.index).unwrap();

        let arena = Bump::new();
        assert!(
            sock.get_link_by_name(&arena, "br-test.100")
                .unwrap()
                .is_none(),
            "vlan link should be gone"
        );
        assert!(
            sock.get_link_by_name(&arena, "br-test").unwrap().is_some(),
            "deleting the vlan must not take the bridge with it"
        );
    }
}

netns_test! {
    /// Two vlans on one parent: the case an in-band management VLAN plus a
    /// second tagged interface hits, and the one where a shared-buffer bug in
    /// the request builder would show up as the second create failing.
    fn two_vlans_on_one_parent(sock) {
        sock.create_bridge("br-test", true).unwrap();
        let arena = Bump::new();
        let bridge = sock.get_link_by_name(&arena, "br-test").unwrap().unwrap();

        sock.create_vlan("br-test.100", bridge.index, 100).unwrap();
        sock.create_vlan("br-test.200", bridge.index, 200).unwrap();

        for (name, vid) in [("br-test.100", 100u16), ("br-test.200", 200)] {
            let arena = Bump::new();
            let link = sock.get_link_by_name(&arena, name).unwrap().unwrap();
            match link.link_data {
                Some(LinkData::Vlan(d)) => assert_eq!(d.id, vid),
                other => panic!("{name}: expected vlan data, got {other:?}"),
            }
        }
    }
}

netns_test! {
    /// The bridge device's own VLAN membership, managed with the `self`
    /// flag: tagged frames only pass up to a vlan link over the bridge when
    /// the bridge device is a member of that VLAN, so the in-band management
    /// apply needs add/del/observe on the bridge's own entries. Also pins
    /// why the flag exists at all: the flagless call routes through the
    /// device's master, and a bridge has none.
    fn bridge_device_vlan_membership_needs_self(sock) {
        sock.create_bridge("br-test", true).unwrap();
        let arena = Bump::new();
        let bridge = sock.get_link_by_name(&arena, "br-test").unwrap().unwrap();

        assert!(
            sock.add_bridge_vlans(bridge.index, &[BridgeVlanEntry::trunk_tagged(100)])
                .is_err(),
            "flagless add on the bridge itself has no master to route through"
        );

        sock.add_bridge_vlans_self(bridge.index, &[BridgeVlanEntry::trunk_tagged(100)])
            .unwrap();

        let vids_of = |sock: &mut NetlinkRouteSocket, index: u32| -> Vec<u16> {
            let arena = Bump::new();
            let dump = sock.dump_bridge_vlans(&arena).unwrap();
            dump.by_index(index)
                .map(|e| e.vlans.iter().map(|v| v.vid).collect())
                .unwrap_or_default()
        };

        // Alongside the kernel's default_pvid entry, not instead of it.
        assert_eq!(vids_of(&mut sock, bridge.index), vec![1, 100]);

        sock.del_bridge_vlans_self(bridge.index, &[100]).unwrap();
        assert_eq!(vids_of(&mut sock, bridge.index), vec![1]);
    }
}

netns_test! {
    /// `get_full_interface_by_name` on the bridge itself must include
    /// the bridge-self VLAN list. The dump path always did; the
    /// single-get path used to skip it because it only dumped VLANs
    /// when `master_kind == Some("bridge")`.
    fn get_full_interface_on_bridge_includes_self_vlans(sock) {
        sock.create_bridge("br-test", true).unwrap();
        let arena = Bump::new();
        let bridge = sock.get_link_by_name(&arena, "br-test").unwrap().unwrap();
        sock.add_bridge_vlans_self(bridge.index, &[BridgeVlanEntry::trunk_tagged(100)])
            .unwrap();

        let mut mgr = SwitchManager::new().unwrap();
        let arena = Bump::new();
        let iface = mgr
            .get_full_interface_by_name(&arena, "br-test")
            .unwrap()
            .expect("br-test exists");
        assert_eq!(iface.link_kind, Some("bridge"));
        let vids: Vec<u16> = iface.vlans.iter().map(|v| v.vid).collect();
        assert_eq!(vids, vec![1, 100]);
    }
}

netns_test! {
    /// A dummy link must take the operations a physical switch port
    /// does — enslave to a bridge, MTU, admin up, VLAN membership via
    /// its master — because dummies are what stand in for ports when
    /// the reconcile layer is tested inside a netns.
    fn dummy_link_stands_in_for_a_switch_port(sock) {
        const IFF_UP: u32 = 1;

        sock.create_bridge("br-test", true).unwrap();
        sock.create_dummy("swp1").unwrap();

        let arena = Bump::new();
        let bridge = sock.get_link_by_name(&arena, "br-test").unwrap().unwrap();
        let port = sock
            .get_link_by_name(&arena, "swp1")
            .unwrap()
            .expect("dummy exists after create");
        assert_eq!(port.link_kind, Some("dummy"));

        sock.set_link(
            SetLink::new(port.index)
                .controller(bridge.index)
                .mtu(9216)
                .up(),
        )
        .unwrap();
        // Enslaved: the flagless VLAN add routes through the master.
        sock.add_bridge_vlans(port.index, &[BridgeVlanEntry::trunk_tagged(100)])
            .unwrap();

        let arena = Bump::new();
        let port = sock.get_link_by_name(&arena, "swp1").unwrap().unwrap();
        assert_eq!(port.master_index, Some(bridge.index));
        assert_eq!(port.mtu, 9216);
        assert_eq!(port.flags & IFF_UP, IFF_UP);
    }
}

netns_test! {
    /// A duplicate create must fail rather than silently succeed: NLM_F_EXCL is
    /// what makes the reconcile's "create if missing" safe to retry.
    fn duplicate_vlan_create_is_an_error(sock) {
        sock.create_bridge("br-test", true).unwrap();
        let arena = Bump::new();
        let bridge = sock.get_link_by_name(&arena, "br-test").unwrap().unwrap();

        sock.create_vlan("br-test.100", bridge.index, 100).unwrap();
        assert!(
            sock.create_vlan("br-test.100", bridge.index, 100).is_err(),
            "NLM_F_EXCL must make the second create fail"
        );
    }
}
