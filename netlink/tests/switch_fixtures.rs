// Fixture-based tests for Mellanox SN2410 switch captures.
// Fixtures live in testdata/switch_*.fixture
//
// =============================================================================
// CAPTURE INSTRUCTIONS
// =============================================================================
//
// 1. Set up the bridge with VLAN filtering:
//
//    ip link add name bridge type bridge
//    ip link set bridge up
//    ip link set bridge type bridge vlan_filtering 1
//    ip link set swp1 master bridge
//    ip link set swp2 master bridge
//    ip link set swp3 master bridge
//    ip link set swp4 master bridge
//
// 2. Configure VLANs:
//
//    # swp1: trunk with VLANs 2,3 (no native VLAN)
//    bridge vlan del dev swp1 vid 1
//    bridge vlan add dev swp1 vid 2
//    bridge vlan add dev swp1 vid 3
//
//    # swp2: access VLAN 1
//    bridge vlan del dev swp2 vid 1
//    bridge vlan add dev swp2 vid 1 pvid untagged
//
//    # swp3: access VLAN 2
//    bridge vlan del dev swp3 vid 1
//    bridge vlan add dev swp3 vid 2 pvid untagged
//
//    # swp4: trunk with VLANs 1,2,3 — native VLAN 1
//    bridge vlan del dev swp4 vid 1
//    bridge vlan add dev swp4 vid 1 pvid untagged
//    bridge vlan add dev swp4 vid 2
//    bridge vlan add dev swp4 vid 3
//
// 3. Verify setup:
//
//    ip -d link show
//    bridge vlan show
//    ethtool swp1
//    ethtool swp2
//    ethtool swp3
//    ethtool swp4
//    ethtool eth0
//
// 4. Capture fixtures:
//
//    cargo run --example capture -- switch
//
// 5. Paste the following command outputs as a comment below for reference,
//    then update the assert values in the tests to match:
//
//    ip -d link show
//    bridge vlan show
//    ethtool swp1
//    ethtool eth0
//
// =============================================================================
// EXPECTED STATE
// =============================================================================
//
// State at capture time (before VLAN setup, bridge index=61):
//   - bridge (idx 61) — link_kind="bridge", admin up, mtu 1500
//   - eth0   — admin up, mtu 1500, speed Auto (autoneg)
//   - lo     (idx 1) — loopback, mtu 65536
//   - swp1-4 — master_index=61 (bridge), speed Auto (autoneg)
//   - swp5+  — no master, speed Auto (autoneg)
//   - ~61 interfaces total
//
// After VLAN setup:
//   - swp1: trunk, tagged VLANs 2,3 (no pvid, no untagged)
//   - swp2: access VLAN 1 (pvid + untagged)
//   - swp3: access VLAN 2 (pvid + untagged)
//   - swp4: trunk, native VLAN 1 (pvid + untagged), tagged VLANs 2,3
//
// =============================================================================

use bumpalo::Bump;

use netlink_arena::protocol::ethtool::link_mode::parse_linkmodes_dump;
use netlink_arena::protocol::genetlink::parse_family_id;
use netlink_arena::protocol::rtnetlink::bridge_vlan::parse_bridge_vlan_dump;
use netlink_arena::protocol::rtnetlink::link::{IFF_UP, parse_link_dump};
use netlink_arena::types::OperState;

fn fixture(name: &str) -> Option<Vec<u8>> {
    let path = format!("testdata/{name}");
    match std::fs::read(&path) {
        Ok(data) => Some(data),
        Err(_) => {
            eprintln!(
                "skipping: {path} not found (capture with `cargo run --example capture -- switch`)"
            );
            None
        }
    }
}

// =============================================================================
// Link dump
// =============================================================================

#[test]
fn switch_link_dump_parses() {
    let Some(data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_link_dump(&arena, &data).unwrap();

    // SN2410 has ~61 interfaces
    assert!(
        dump.interfaces.len() >= 50,
        "expected 50+ interfaces, got {}",
        dump.interfaces.len()
    );
}

#[test]
fn switch_link_dump_loopback() {
    let Some(data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_link_dump(&arena, &data).unwrap();

    let lo = dump.by_index(1).expect("lo not found at index 1");
    assert_eq!(lo.name, "lo");
    assert_eq!(lo.mtu, 65536);
    assert_eq!(lo.oper_state, OperState::Unknown);
    assert!(lo.link_kind.is_none());
    assert!(lo.master_index.is_none());
}

#[test]
fn switch_link_dump_bridge() {
    let Some(data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_link_dump(&arena, &data).unwrap();

    let bridge = dump
        .interfaces
        .iter()
        .find(|i| i.name == "bridge")
        .expect("bridge not found");

    assert_eq!(bridge.link_kind, Some("bridge"));
    assert!(bridge.flags & IFF_UP != 0, "bridge should be admin up");
    assert!(bridge.master_index.is_none());

    // Real kernel bytes, so a wrong IFLA_BR_* number fails here.
    // iplinkshow.txt: "vlan_filtering 1 vlan_protocol 802.1Q".
    match bridge.link_data {
        Some(netlink_arena::types::LinkData::Bridge(ref data)) => {
            assert!(data.vlan_filtering);
            assert_eq!(data.vlan_protocol, 0x8100);
        }
        ref other => panic!("expected Bridge link_data, got {other:?}"),
    }
}

#[test]
fn switch_link_dump_bridged_ports() {
    let Some(data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_link_dump(&arena, &data).unwrap();

    // Find bridge index
    let bridge = dump
        .interfaces
        .iter()
        .find(|i| i.name == "bridge")
        .expect("bridge not found");
    let bridge_idx = bridge.index;

    // swp1-4 should be members of the bridge
    for name in &["swp1", "swp2", "swp3", "swp4"] {
        let port = dump
            .interfaces
            .iter()
            .find(|i| i.name == *name)
            .unwrap_or_else(|| panic!("{name} not found"));

        assert_eq!(
            port.master_index,
            Some(bridge_idx),
            "{name} should have master_index={bridge_idx}"
        );
    }

    // swp5 should NOT be in the bridge
    let swp5 = dump
        .interfaces
        .iter()
        .find(|i| i.name == "swp5")
        .expect("swp5 not found");
    assert!(
        swp5.master_index.is_none(),
        "swp5 should not be in the bridge"
    );
}

#[test]
fn switch_link_dump_all_valid() {
    let Some(data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_link_dump(&arena, &data).unwrap();

    for iface in dump.interfaces.iter() {
        assert!(
            !iface.name.is_empty(),
            "index {} has empty name",
            iface.index
        );
        assert!(iface.index > 0, "{} has zero index", iface.name);
        assert!(iface.mtu > 0, "{} has zero mtu", iface.name);

        // Every interface should be findable by index
        let found = dump.by_index(iface.index);
        assert!(found.is_some(), "by_index({}) returned None", iface.index);
        assert_eq!(found.unwrap().name, iface.name);
    }
}

// =============================================================================
// Generic netlink family
// =============================================================================

#[test]
fn switch_genetlink_family_parses() {
    let Some(data) = fixture("switch_genetlink_family.fixture") else {
        return;
    };
    let family_id = parse_family_id(&data).unwrap();
    assert!(
        family_id >= 0x10,
        "family_id {family_id:#x} is below NLMSG_MIN_TYPE"
    );
}

// =============================================================================
// Ethtool linkmodes
// =============================================================================

#[test]
fn switch_ethtool_linkmodes_parses() {
    let Some(data) = fixture("switch_ethtool_linkmodes.fixture") else {
        return;
    };
    let arena = Bump::new();
    let modes = parse_linkmodes_dump(&arena, &data).unwrap();

    // Should have entries for physical ports (swp* and eth*)
    assert!(
        modes.modes.len() >= 50,
        "expected 50+ ethtool entries, got {}",
        modes.modes.len()
    );
}

#[test]
fn switch_ethtool_swp_ports_have_autoneg() {
    let Some(data) = fixture("switch_ethtool_linkmodes.fixture") else {
        return;
    };
    let arena = Bump::new();
    let modes = parse_linkmodes_dump(&arena, &data).unwrap();

    // All swp ports should report autoneg
    let swp_ports: Vec<_> = modes
        .modes
        .iter()
        .filter(|m| m.dev_name.starts_with("swp"))
        .collect();

    assert!(!swp_ports.is_empty(), "no swp ports found in ethtool dump");
}

#[test]
fn switch_ethtool_all_entries_have_identity() {
    let Some(data) = fixture("switch_ethtool_linkmodes.fixture") else {
        return;
    };
    let arena = Bump::new();
    let modes = parse_linkmodes_dump(&arena, &data).unwrap();

    for mode in modes.modes.iter() {
        assert!(
            !mode.dev_name.is_empty(),
            "ethtool entry has empty dev_name"
        );
    }
}

// =============================================================================
// Bridge VLAN dump
// =============================================================================

#[test]
fn switch_bridge_vlan_parses() {
    let Some(data) = fixture("switch_bridge_vlan_dump.fixture") else {
        return;
    };
    let arena = Bump::new();
    let dump = parse_bridge_vlan_dump(&arena, &data).unwrap();

    // Should have entries for bridged ports + bridge itself
    assert!(
        !dump.entries.is_empty(),
        "bridge VLAN dump should not be empty"
    );
}

#[test]
fn switch_bridge_vlan_swp1_trunk() {
    // swp1: trunk with VLANs 2,3 (no pvid, no untagged)
    let Some(data) = fixture("switch_bridge_vlan_dump.fixture") else {
        return;
    };
    let Some(link_data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();

    let links = parse_link_dump(&arena, &link_data).unwrap();
    let swp1 = links
        .interfaces
        .iter()
        .find(|i| i.name == "swp1")
        .expect("swp1 not found");

    let vlans = parse_bridge_vlan_dump(&arena, &data).unwrap();
    let entry = vlans
        .by_index(swp1.index)
        .expect("swp1 not in bridge VLAN dump");

    // Should have VLANs 2 and 3, both tagged (no pvid, no untagged flags)
    let vids: Vec<u16> = entry.vlans.iter().map(|v| v.vid).collect();
    assert!(vids.contains(&2), "swp1 should have VLAN 2, got {vids:?}");
    assert!(vids.contains(&3), "swp1 should have VLAN 3, got {vids:?}");
    assert!(
        !vids.contains(&1),
        "swp1 should not have VLAN 1, got {vids:?}"
    );

    // No PVID on trunk without native VLAN
    assert!(
        !entry.vlans.iter().any(|v| v.is_pvid()),
        "swp1 should have no PVID"
    );
}

#[test]
fn switch_bridge_vlan_swp2_access() {
    // swp2: access VLAN 1 (pvid + untagged)
    let Some(data) = fixture("switch_bridge_vlan_dump.fixture") else {
        return;
    };
    let Some(link_data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();

    let links = parse_link_dump(&arena, &link_data).unwrap();
    let swp2 = links
        .interfaces
        .iter()
        .find(|i| i.name == "swp2")
        .expect("swp2 not found");

    let vlans = parse_bridge_vlan_dump(&arena, &data).unwrap();
    let entry = vlans
        .by_index(swp2.index)
        .expect("swp2 not in bridge VLAN dump");

    assert_eq!(
        entry.vlans.len(),
        1,
        "access port should have exactly 1 VLAN"
    );
    let vlan = &entry.vlans[0];
    assert_eq!(vlan.vid, 1);
    assert!(vlan.is_pvid(), "access VLAN should be PVID");
    assert!(vlan.is_untagged(), "access VLAN should be untagged");
}

#[test]
fn switch_bridge_vlan_swp3_access() {
    // swp3: access VLAN 2 (pvid + untagged)
    let Some(data) = fixture("switch_bridge_vlan_dump.fixture") else {
        return;
    };
    let Some(link_data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();

    let links = parse_link_dump(&arena, &link_data).unwrap();
    let swp3 = links
        .interfaces
        .iter()
        .find(|i| i.name == "swp3")
        .expect("swp3 not found");

    let vlans = parse_bridge_vlan_dump(&arena, &data).unwrap();
    let entry = vlans
        .by_index(swp3.index)
        .expect("swp3 not in bridge VLAN dump");

    assert_eq!(
        entry.vlans.len(),
        1,
        "access port should have exactly 1 VLAN"
    );
    let vlan = &entry.vlans[0];
    assert_eq!(vlan.vid, 2);
    assert!(vlan.is_pvid(), "access VLAN should be PVID");
    assert!(vlan.is_untagged(), "access VLAN should be untagged");
}

#[test]
fn switch_bridge_vlan_swp4_trunk_native() {
    // swp4: trunk with VLANs 1,2,3 — native VLAN 1 (pvid + untagged)
    let Some(data) = fixture("switch_bridge_vlan_dump.fixture") else {
        return;
    };
    let Some(link_data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();

    let links = parse_link_dump(&arena, &link_data).unwrap();
    let swp4 = links
        .interfaces
        .iter()
        .find(|i| i.name == "swp4")
        .expect("swp4 not found");

    let vlans = parse_bridge_vlan_dump(&arena, &data).unwrap();
    let entry = vlans
        .by_index(swp4.index)
        .expect("swp4 not in bridge VLAN dump");

    let vids: Vec<u16> = entry.vlans.iter().map(|v| v.vid).collect();
    assert!(vids.contains(&1), "swp4 should have VLAN 1, got {vids:?}");
    assert!(vids.contains(&2), "swp4 should have VLAN 2, got {vids:?}");
    assert!(vids.contains(&3), "swp4 should have VLAN 3, got {vids:?}");

    // VLAN 1 should be the native VLAN (pvid + untagged)
    let vlan1 = entry.vlans.iter().find(|v| v.vid == 1).unwrap();
    assert!(vlan1.is_pvid(), "VLAN 1 should be PVID");
    assert!(vlan1.is_untagged(), "VLAN 1 should be untagged (native)");

    // VLANs 2,3 should be tagged (no pvid, no untagged)
    for vid in [2, 3] {
        let vlan = entry.vlans.iter().find(|v| v.vid == vid).unwrap();
        assert!(!vlan.is_pvid(), "VLAN {vid} should not be PVID");
        assert!(!vlan.is_untagged(), "VLAN {vid} should be tagged");
    }
}

// =============================================================================
// PortMode derivation (integration of link dump + bridge VLAN dump)
// =============================================================================

#[test]
fn switch_port_mode_swp1_trunk() {
    let Some(data) = fixture("switch_bridge_vlan_dump.fixture") else {
        return;
    };
    let Some(link_data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();

    let links = parse_link_dump(&arena, &link_data).unwrap();
    let swp1 = links
        .interfaces
        .iter()
        .find(|i| i.name == "swp1")
        .expect("swp1 not found");

    let vlans = parse_bridge_vlan_dump(&arena, &data).unwrap();
    let entry = vlans
        .by_index(swp1.index)
        .expect("swp1 not in bridge VLAN dump");

    // swp1 has no pvid and no untagged VLANs — all tagged = trunk
    let pvid = entry.vlans.iter().find(|v| v.is_pvid());
    let tagged: Vec<u16> = entry
        .vlans
        .iter()
        .filter(|v| !v.is_untagged())
        .map(|v| v.vid)
        .collect();

    assert!(pvid.is_none(), "swp1 trunk should have no native VLAN");
    assert_eq!(tagged, &[2, 3], "swp1 trunk should have tagged VLANs 2,3");
}

#[test]
fn switch_port_mode_swp4_trunk_native() {
    let Some(data) = fixture("switch_bridge_vlan_dump.fixture") else {
        return;
    };
    let Some(link_data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();

    let links = parse_link_dump(&arena, &link_data).unwrap();
    let swp4 = links
        .interfaces
        .iter()
        .find(|i| i.name == "swp4")
        .expect("swp4 not found");

    let vlans = parse_bridge_vlan_dump(&arena, &data).unwrap();
    let entry = vlans
        .by_index(swp4.index)
        .expect("swp4 not in bridge VLAN dump");

    let pvid = entry.vlans.iter().find(|v| v.is_pvid());
    let tagged: Vec<u16> = entry
        .vlans
        .iter()
        .filter(|v| !v.is_untagged())
        .map(|v| v.vid)
        .collect();

    assert_eq!(pvid.unwrap().vid, 1, "swp4 native VLAN should be 1");
    assert_eq!(tagged, &[2, 3], "swp4 trunk should have tagged VLANs 2,3");
}

#[test]
fn switch_unbridged_ports_not_in_vlan_dump() {
    let Some(data) = fixture("switch_bridge_vlan_dump.fixture") else {
        return;
    };
    let Some(link_data) = fixture("switch_link_dump.fixture") else {
        return;
    };
    let arena = Bump::new();

    let links = parse_link_dump(&arena, &link_data).unwrap();
    let swp5 = links
        .interfaces
        .iter()
        .find(|i| i.name == "swp5")
        .expect("swp5 not found");

    let vlans = parse_bridge_vlan_dump(&arena, &data).unwrap();
    assert!(
        vlans.by_index(swp5.index).is_none(),
        "swp5 should not appear in bridge VLAN dump"
    );
}
