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
use netlink_arena::protocol::ethtool::link_mode::*;
use netlink_arena::protocol::genetlink::{
    GenlRequest, build_resolve_family_request, parse_family_id,
};
use netlink_arena::protocol::rtnetlink::link::*;
use netlink_arena::transport::sync_socket::NetlinkSocket;

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: capture_single <index|name>");
        eprintln!("  e.g. `capture_single 2` or `capture_single swp1`");
        std::process::exit(1);
    });

    std::fs::create_dir_all("testdata").unwrap();

    let by_index = arg.parse::<u32>().ok();

    // --- Route socket (link + bridge VLAN) ---
    let mut route_sock = NetlinkSocket::new(netlink_arena::sys::NETLINK_ROUTE)
        .expect("failed to create route socket (need root?)");

    // --- Link get ---
    let seq = route_sock.next_seq();
    route_sock.send_buf.clear();
    if let Some(index) = by_index {
        build_link_get_request(&mut route_sock.send_buf, seq, index);
    } else {
        build_link_get_by_name_request(&mut route_sock.send_buf, seq, &arg);
    }
    let response = route_sock.execute().expect("link get failed");
    let link_bytes = response.to_vec();
    let path = format!("testdata/link_single_{arg}.fixture");
    std::fs::write(&path, &link_bytes).unwrap();
    eprintln!("{path}: {} bytes", link_bytes.len());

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

    // Resolve ethtool family ID
    let seq = genl_sock.next_seq();
    genl_sock.send_buf.clear();
    build_resolve_family_request(&mut genl_sock.send_buf, seq, "ethtool");
    let response = genl_sock.execute().expect("family resolution failed");
    let family_id = parse_family_id(response).expect("failed to parse family id");
    eprintln!("ethtool family_id: {family_id}");

    // --- Ethtool linkmodes get ---
    let seq = genl_sock.next_seq();
    genl_sock.send_buf.clear();
    if let Some(index) = by_index {
        build_linkmodes_get_request(
            &mut genl_sock.send_buf,
            GenlRequest { family_id, seq },
            index,
        );
    } else {
        build_linkmodes_get_by_name_request(
            &mut genl_sock.send_buf,
            GenlRequest { family_id, seq },
            &arg,
        );
    }
    let response = genl_sock.execute().expect("ethtool linkmodes get failed");
    let eth_bytes = response.to_vec();
    let path = format!("testdata/ethtool_linkmodes_single_{arg}.fixture");
    std::fs::write(&path, &eth_bytes).unwrap();
    eprintln!("{path}: {} bytes", eth_bytes.len());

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
