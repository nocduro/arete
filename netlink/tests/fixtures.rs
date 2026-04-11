// Fixture-based tests that parse captured netlink responses from real systems.
// Fixtures live in testdata/<prefix>_*.fixture (captured via `cargo run --example capture -- <prefix>`).
//
// These fixtures were captured from the user's desktop:
//   lo    (idx 1) — loopback, mtu 65536, state UNKNOWN
//   eth0  (idx 2) — mtu 1500, mac 78:55:36:00:85:90, state UP, 1000Mb/s Full
//   wlan0 (idx 3) — mtu 1500, mac 68:c6:ac:15:ec:30, state DOWN

use bumpalo::Bump;

use netlink::protocol::ethtool::link_mode::{parse_linkmodes_dump, parse_linkmodes_get};
use netlink::protocol::genetlink::parse_family_id;
use netlink::protocol::rtnetlink::bridge_vlan::parse_bridge_vlan_get;
use netlink::protocol::rtnetlink::link::{parse_link_dump, parse_link_get};
use netlink::types::{Duplex, Mac, OperState};

fn fixture(name: &str) -> Option<Vec<u8>> {
    let path = format!("testdata/{name}");
    match std::fs::read(&path) {
        Ok(data) => Some(data),
        Err(_) => {
            eprintln!("skipping: {path} not found (run `cargo run --example capture`)");
            None
        }
    }
}

// ---- Link dump fixtures ----

#[test]
fn link_dump_has_three_interfaces() {
    let Some(data) = fixture("desktop_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_link_dump(&arena, &data).unwrap();
    assert_eq!(dump.interfaces.len(), 3);
}

#[test]
fn link_dump_loopback() {
    let Some(data) = fixture("desktop_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_link_dump(&arena, &data).unwrap();

    let lo = dump.by_index(1).expect("lo not found at index 1");
    assert_eq!(lo.name, "lo");
    assert_eq!(lo.index, 1);
    assert_eq!(lo.mtu, 65536);
    assert_eq!(lo.mac, Mac([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]));
    assert_eq!(lo.oper_state, OperState::Unknown); // loopback reports UNKNOWN
    assert!(lo.master_index.is_none());
    assert!(lo.link_kind.is_none());
}

#[test]
fn link_dump_eth0() {
    let Some(data) = fixture("desktop_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_link_dump(&arena, &data).unwrap();

    let eth0 = dump.by_index(2).expect("eth0 not found at index 2");
    assert_eq!(eth0.name, "eth0");
    assert_eq!(eth0.index, 2);
    assert_eq!(eth0.mtu, 1500);
    assert_eq!(eth0.mac, Mac([0x78, 0x55, 0x36, 0x00, 0x85, 0x90]));
    assert_eq!(eth0.oper_state, OperState::Up);
    assert!(eth0.master_index.is_none());
}

#[test]
fn link_dump_wlan0() {
    let Some(data) = fixture("desktop_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_link_dump(&arena, &data).unwrap();

    let wlan0 = dump.by_index(3).expect("wlan0 not found at index 3");
    assert_eq!(wlan0.name, "wlan0");
    assert_eq!(wlan0.index, 3);
    assert_eq!(wlan0.mtu, 1500);
    assert_eq!(wlan0.mac, Mac([0x68, 0xc6, 0xac, 0x15, 0xec, 0x30]));
    assert_eq!(wlan0.oper_state, OperState::Down);
    assert!(wlan0.master_index.is_none());
}

#[test]
fn link_dump_index_lookup() {
    let Some(data) = fixture("desktop_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_link_dump(&arena, &data).unwrap();

    // Every interface is findable by its own index
    for iface in dump.interfaces.iter() {
        let found = dump.by_index(iface.index);
        assert!(found.is_some(), "by_index({}) returned None", iface.index);
        assert_eq!(found.unwrap().name, iface.name);
    }

    // Non-existent indices
    assert!(dump.by_index(0).is_none());
    assert!(dump.by_index(99999).is_none());
}

// ---- Generic netlink family fixtures ----

#[test]
fn genetlink_family_parses_valid_id() {
    let Some(data) = fixture("desktop_genetlink_family.fixture") else {
        return;
    };
    let family_id = parse_family_id(&data).unwrap();

    // Generic netlink family IDs start at NLMSG_MIN_TYPE (0x10)
    assert!(
        family_id >= 0x10,
        "family_id {family_id:#x} is below NLMSG_MIN_TYPE"
    );
}

// ---- Ethtool linkmodes fixtures ----

#[test]
fn ethtool_linkmodes_eth0() {
    let Some(data) = fixture("desktop_ethtool_linkmodes.fixture") else {
        return;
    };
    let arena = Bump::new();
    let modes = parse_linkmodes_dump(&arena, &data).unwrap();

    let eth0 = modes
        .iter()
        .find(|m| m.dev_name == Some("eth0"))
        .expect("eth0 not found in ethtool linkmodes dump");

    assert_eq!(eth0.dev_index, Some(2));
    assert_eq!(eth0.speed, Some(1000)); // 1000Mb/s
    assert_eq!(eth0.duplex, Some(Duplex::Full));
    assert_eq!(eth0.autoneg, Some(true));
}

#[test]
fn ethtool_linkmodes_all_entries_have_identity() {
    let Some(data) = fixture("desktop_ethtool_linkmodes.fixture") else {
        return;
    };
    let arena = Bump::new();
    let modes = parse_linkmodes_dump(&arena, &data).unwrap();

    for mode in modes.iter() {
        assert!(
            mode.dev_name.is_some() || mode.dev_index.is_some(),
            "ethtool entry has neither dev_name nor dev_index"
        );
        if let Some(name) = mode.dev_name {
            assert!(!name.is_empty(), "ethtool entry has empty dev_name");
        }
    }
}

// ==== Single-interface get fixtures ====
//
// Captured via `cargo run --example capture_single -- <arg>`:
//   arg=1    → lo    (loopback, no ethtool, bridge vlan vid=1)
//   arg=2    → eth0  (1000Mb/s Full autoneg, bridge vlan vid=1)
//   arg=eth0 → eth0  (same interface, queried by name instead of index)

#[test]
fn single_link_by_index_and_name_match() {
    let Some(by_idx) = fixture("desktop_link_single_2.fixture") else {
        return;
    };
    let Some(by_name) = fixture("desktop_link_single_eth0.fixture") else {
        return;
    };
    let arena = Bump::new();
    let a = parse_link_get(&arena, &by_idx).unwrap().expect("by index");
    let b = parse_link_get(&arena, &by_name).unwrap().expect("by name");
    assert_eq!(a, b);
}

// ---- Link get by index ----

#[test]
fn link_single_lo_by_index() {
    let Some(data) = fixture("desktop_link_single_1.fixture") else {
        return;
    };
    let arena = Bump::new();
    let info = parse_link_get(&arena, &data)
        .unwrap()
        .expect("expected lo at index 1");

    assert_eq!(info.name, "lo");
    assert_eq!(info.index, 1);
    assert_eq!(info.mtu, 65536);
    assert_eq!(info.mac, Mac([0; 6]));
    assert_eq!(info.oper_state, OperState::Unknown);
    assert!(info.link_kind.is_none());
}

#[test]
fn link_single_eth0_by_index() {
    let Some(data) = fixture("desktop_link_single_2.fixture") else {
        return;
    };
    let arena = Bump::new();
    let info = parse_link_get(&arena, &data)
        .unwrap()
        .expect("expected eth0 at index 2");

    assert_eq!(info.name, "eth0");
    assert_eq!(info.index, 2);
    assert_eq!(info.mtu, 1500);
    assert_eq!(info.mac, Mac([0x78, 0x55, 0x36, 0x00, 0x85, 0x90]));
    assert_eq!(info.oper_state, OperState::Up);
}

// ---- Link get by name ----

#[test]
fn link_single_eth0_by_name() {
    let Some(data) = fixture("desktop_link_single_eth0.fixture") else {
        return;
    };
    let arena = Bump::new();
    let info = parse_link_get(&arena, &data)
        .unwrap()
        .expect("expected eth0 by name");

    assert_eq!(info.name, "eth0");
    assert_eq!(info.index, 2);
    assert_eq!(info.mtu, 1500);
    assert_eq!(info.mac, Mac([0x78, 0x55, 0x36, 0x00, 0x85, 0x90]));
    assert_eq!(info.oper_state, OperState::Up);
}

// ---- Ethtool get ----

#[test]
fn ethtool_single_lo_unsupported() {
    let Some(data) = fixture("desktop_ethtool_linkmodes_single_1.fixture") else {
        return;
    };
    let arena = Bump::new();
    // Loopback doesn't support ethtool — should return None (EOPNOTSUPP)
    let result = parse_linkmodes_get(&arena, &data).unwrap();
    assert!(result.is_none(), "loopback should not have ethtool data");
}

#[test]
fn ethtool_single_eth0_by_index() {
    let Some(data) = fixture("desktop_ethtool_linkmodes_single_2.fixture") else {
        return;
    };
    let arena = Bump::new();
    let mode = parse_linkmodes_get(&arena, &data)
        .unwrap()
        .expect("expected ethtool data for eth0");

    assert_eq!(mode.dev_name, Some("eth0"));
    assert_eq!(mode.dev_index, Some(2));
    assert_eq!(mode.speed, Some(1000));
    assert_eq!(mode.duplex, Some(Duplex::Full));
    assert_eq!(mode.autoneg, Some(true));
}

#[test]
fn ethtool_single_eth0_by_name() {
    let Some(data) = fixture("desktop_ethtool_linkmodes_single_eth0.fixture") else {
        return;
    };
    let arena = Bump::new();
    let mode = parse_linkmodes_get(&arena, &data)
        .unwrap()
        .expect("expected ethtool data for eth0 by name");

    assert_eq!(mode.dev_name, Some("eth0"));
    assert_eq!(mode.dev_index, Some(2));
    assert_eq!(mode.speed, Some(1000));
    assert_eq!(mode.duplex, Some(Duplex::Full));
    assert_eq!(mode.autoneg, Some(true));
}

// ---- Bridge VLAN get ----

#[test]
fn bridge_vlan_single_lo_by_index() {
    let Some(data) = fixture("desktop_bridge_vlan_single_1.fixture") else {
        return;
    };
    let arena = Bump::new();
    let entry = parse_bridge_vlan_get(&arena, &data).unwrap();

    // lo may or may not have bridge VLAN entries depending on kernel config.
    // On this desktop it has vid=1.
    if let Some(entry) = entry {
        assert_eq!(entry.vlans.len(), 1);
        assert_eq!(entry.vlans[0].vid, 1);
    }
}

#[test]
fn bridge_vlan_single_eth0_by_index() {
    let Some(data) = fixture("desktop_bridge_vlan_single_2.fixture") else {
        return;
    };
    let arena = Bump::new();
    let entry = parse_bridge_vlan_get(&arena, &data)
        .unwrap()
        .expect("expected bridge vlan data for eth0");

    assert_eq!(entry.vlans.len(), 1);
    assert_eq!(entry.vlans[0].vid, 1);
}

#[test]
fn bridge_vlan_single_eth0_by_name() {
    let Some(data) = fixture("desktop_bridge_vlan_single_eth0.fixture") else {
        return;
    };
    let arena = Bump::new();
    let entry = parse_bridge_vlan_get(&arena, &data)
        .unwrap()
        .expect("expected bridge vlan data for eth0 by name");

    assert_eq!(entry.vlans.len(), 1);
    assert_eq!(entry.vlans[0].vid, 1);
}
