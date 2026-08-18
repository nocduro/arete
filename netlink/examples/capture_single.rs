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

use netlink_arena::Bump;
use netlink_arena::protocol::ethtool::ETHTOOL_GENL_NAME;
use netlink_arena::protocol::ethtool::link_mode::*;
use netlink_arena::protocol::genetlink::{GenlMessage, ResolveFamily, parse_family_id};
use netlink_arena::protocol::netlink::Request;
use netlink_arena::protocol::rtnetlink::link::*;
use netlink_arena::transport::sync_socket::NetlinkSocket;
use netlink_arena::types::Target;

/// Send `req` and save the raw reply as `testdata/<name>.fixture`.
fn capture(sock: &mut NetlinkSocket, name: &str, req: &impl Request) -> Vec<u8> {
    let bytes = sock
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

    // --- Route socket (link + bridge VLAN) ---
    let mut route_sock = NetlinkSocket::new(netlink_arena::sys::NETLINK_ROUTE)
        .expect("failed to create route socket (need root?)");

    // --- Link get ---
    let link_bytes = capture(
        &mut route_sock,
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

    // --- Generic netlink socket (ethtool) ---
    let mut genl_sock = NetlinkSocket::new(netlink_arena::sys::NETLINK_GENERIC)
        .expect("failed to create generic netlink socket");

    let reply = genl_sock
        .request(&ResolveFamily {
            name: ETHTOOL_GENL_NAME,
        })
        .expect("family resolution failed");
    let family_id = parse_family_id(reply).expect("failed to parse family id");
    eprintln!("ethtool family_id: {family_id}");

    // --- Ethtool linkmodes get ---
    let eth_bytes = capture(
        &mut genl_sock,
        &format!("ethtool_linkmodes_single_{arg}"),
        &GenlMessage {
            family_id,
            cmd: &GetLinkModes { target },
        },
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
