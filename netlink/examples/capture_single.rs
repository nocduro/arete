// Test-fixture tool: query one interface by index or name, save the raw
// kernel replies to testdata/, and print what they parse to. For normal
// use, see interfaces.rs.
//
// Run with: cargo run --example capture_single -- <index|name>
// Examples:
//   cargo run --example capture_single -- 2        # by index
//   cargo run --example capture_single -- eth0     # by name
// Needs no privileges.
//
// Writes to testdata/:
//   link_single_<arg>.fixture
//   ethtool_linkmodes_single_<arg>.fixture

use netlink_arena::ethtool::link_mode::*;
use netlink_arena::rtnetlink::link::*;
use netlink_arena::types::Target;
use netlink_arena::{Bump, Netlink, Request};

/// Send `req` and save the raw reply as `testdata/<name>.fixture`.
fn capture(netlink: &mut Netlink, name: &str, req: &impl Request) -> Vec<u8> {
    let bytes = netlink
        .request(req)
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .to_vec();
    let path = format!("testdata/{name}.fixture");
    std::fs::write(&path, &bytes).unwrap();
    eprintln!("{path}: {} bytes", bytes.len());
    bytes
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: capture_single <index|name>");
        eprintln!("  e.g. `capture_single 2` or `capture_single eth0`");
        std::process::exit(1);
    });

    std::fs::create_dir_all("testdata").unwrap();

    let target = match arg.parse::<u32>() {
        Ok(index) => Target::Index(index),
        Err(_) => Target::Name(&arg),
    };

    let mut netlink = Netlink::new().expect("failed to open netlink sockets");

    // --- Link get ---
    let link_bytes = capture(
        &mut netlink,
        &format!("link_single_{arg}"),
        &GetLink { target },
    );

    let arena = Bump::new();
    let link = parse_link_get(&arena, &link_bytes).expect("link parse failed");

    match &link {
        Some(info) => {
            let admin = if info.flags & IFF_UP != 0 {
                "up"
            } else {
                "down"
            };
            let mac = info.mac.map(|m| m.to_string());
            eprintln!(
                "  {} (index={}) admin={} mtu={} mac={} oper={:?} kind={:?}",
                info.name,
                info.index,
                admin,
                info.mtu,
                mac.as_deref().unwrap_or("none"),
                info.oper_state,
                info.link_kind,
            );
        }
        None => {
            eprintln!("  not found");
        }
    }

    // --- Ethtool linkmodes get ---
    let eth_bytes = capture(
        &mut netlink,
        &format!("ethtool_linkmodes_single_{arg}"),
        &GetLinkModes { target },
    );

    let arena2 = Bump::new();
    let ethtool = parse_linkmodes_get(&arena2, &eth_bytes).expect("ethtool parse failed");

    match &ethtool {
        Some(mode) => {
            eprintln!(
                "  speed={:?} duplex={:?} autoneg={:?} lanes={:?}",
                mode.speed, mode.duplex, mode.autoneg, mode.lanes,
            );
        }
        None => {
            eprintln!("  not found (or no ethtool support)");
        }
    }

    // No bridge VLAN single-get: the kernel responds with AF_UNSPEC and
    // no IFLA_BRIDGE_VLAN_INFO attributes. Use the dump path
    // (DumpBridgeVlans) for bridge VLAN data.

    eprintln!("\nall fixtures written to testdata/");
}
