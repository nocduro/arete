// Query a single interface by index or name, saving raw netlink responses as
// fixture files and printing parsed results.
//
// Run with: cargo run --example capture_single -- <index|name>
// Examples:
//   cargo run --example capture_single -- 2        # by index
//   cargo run --example capture_single -- swp1     # by name
// Requires root or CAP_NET_ADMIN.
//
// Writes to testdata/:
//   link_single_<arg>.fixture
//   ethtool_linkmodes_single_<arg>.fixture

use netlink_arena::protocol::ethtool::link_mode::*;
use netlink_arena::protocol::rtnetlink::link::*;
use netlink_arena::types::Target;
use netlink_arena::{Bump, Netlink, Request};

/// Send `req` and save the raw reply as `testdata/<name>.fixture`.
fn capture(nl: &mut Netlink, name: &str, req: &impl Request) -> Vec<u8> {
    let bytes = nl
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
        eprintln!("  e.g. `capture_single 2` or `capture_single swp1`");
        std::process::exit(1);
    });

    std::fs::create_dir_all("testdata").unwrap();

    let target = match arg.parse::<u32>() {
        Ok(index) => Target::Index(index),
        Err(_) => Target::Name(&arg),
    };

    let mut nl = Netlink::new().expect("failed to open netlink sockets");

    // --- Link get ---
    let link_bytes = capture(&mut nl, &format!("link_single_{arg}"), &GetLink { target });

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
        &mut nl,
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
    // (build_bridge_vlan_dump_request) for bridge VLAN data.

    eprintln!("\nall fixtures written to testdata/");
}
