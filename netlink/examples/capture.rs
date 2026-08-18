// Capture raw netlink responses to disk for use as test fixtures.
// Run with: cargo run --example capture -- <prefix>
// Example: cargo run --example capture -- desktop
// Requires root or CAP_NET_ADMIN.

use netlink_arena::protocol::devlink::DEVLINK_GENL_NAME;
use netlink_arena::protocol::devlink::port::build_port_dump_request;
use netlink_arena::protocol::ethtool::link_mode::build_linkmodes_dump_request;
use netlink_arena::protocol::genetlink::{
    GenlRequest, build_resolve_family_request, parse_family_id,
};
use netlink_arena::protocol::rtnetlink::bridge_vlan::build_bridge_vlan_dump_request;
use netlink_arena::protocol::rtnetlink::link::build_link_dump_request;
use netlink_arena::transport::sync_socket::NetlinkSocket;

fn main() {
    let prefix = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: capture <prefix>");
        eprintln!("  e.g. `capture desktop` writes desktop_link_dump.fixture, etc.");
        std::process::exit(1);
    });

    std::fs::create_dir_all("testdata").unwrap();

    // --- Link dump (NETLINK_ROUTE) ---
    let mut route_sock = NetlinkSocket::new(netlink_arena::sys::NETLINK_ROUTE)
        .expect("failed to create route socket (need root?)");

    let seq = route_sock.next_seq();
    route_sock.send_buf.clear();
    build_link_dump_request(&mut route_sock.send_buf, seq);
    let response = route_sock.execute().expect("link dump failed");
    let link_bytes = response.to_vec();
    let path = format!("testdata/{prefix}_link_dump.fixture");
    std::fs::write(&path, &link_bytes).unwrap();
    eprintln!("{path}: {} bytes", link_bytes.len());

    // --- Bridge VLAN dump (NETLINK_ROUTE, AF_BRIDGE) ---
    let seq = route_sock.next_seq();
    route_sock.send_buf.clear();
    build_bridge_vlan_dump_request(&mut route_sock.send_buf, seq);
    let response = route_sock.execute().expect("bridge vlan dump failed");
    let brvlan_bytes = response.to_vec();
    let path = format!("testdata/{prefix}_bridge_vlan_dump.fixture");
    std::fs::write(&path, &brvlan_bytes).unwrap();
    eprintln!("{path}: {} bytes", brvlan_bytes.len());

    // --- Generic netlink family resolution ---
    let mut genl_sock = NetlinkSocket::new(netlink_arena::sys::NETLINK_GENERIC)
        .expect("failed to create generic netlink socket");

    let seq = genl_sock.next_seq();
    genl_sock.send_buf.clear();
    build_resolve_family_request(&mut genl_sock.send_buf, seq, "ethtool");
    let response = genl_sock.execute().expect("family resolution failed");
    let family_bytes = response.to_vec();
    let path = format!("testdata/{prefix}_genetlink_family.fixture");
    std::fs::write(&path, &family_bytes).unwrap();
    eprintln!("{path}: {} bytes", family_bytes.len());

    let family_id = parse_family_id(&family_bytes).expect("failed to parse family id");
    eprintln!("ethtool family_id: {family_id}");

    // --- Ethtool linkmodes dump ---
    let seq = genl_sock.next_seq();
    genl_sock.send_buf.clear();
    build_linkmodes_dump_request(&mut genl_sock.send_buf, GenlRequest { family_id, seq });
    let response = genl_sock.execute().expect("ethtool linkmodes dump failed");
    let eth_bytes = response.to_vec();
    let path = format!("testdata/{prefix}_ethtool_linkmodes.fixture");
    std::fs::write(&path, &eth_bytes).unwrap();
    eprintln!("{path}: {} bytes", eth_bytes.len());

    // --- Devlink port dump ---
    let seq = genl_sock.next_seq();
    genl_sock.send_buf.clear();
    build_resolve_family_request(&mut genl_sock.send_buf, seq, DEVLINK_GENL_NAME);
    let response = genl_sock
        .execute()
        .expect("devlink family resolution failed");
    let devlink_family_id = parse_family_id(response).expect("failed to parse family id");
    eprintln!("devlink family_id: {devlink_family_id}");

    let seq = genl_sock.next_seq();
    genl_sock.send_buf.clear();
    build_port_dump_request(
        &mut genl_sock.send_buf,
        GenlRequest {
            family_id: devlink_family_id,
            seq,
        },
    );
    let response = genl_sock.execute().expect("devlink port dump failed");
    let port_bytes = response.to_vec();
    let path = format!("testdata/{prefix}_devlink_port_dump.fixture");
    std::fs::write(&path, &port_bytes).unwrap();
    eprintln!("{path}: {} bytes", port_bytes.len());

    eprintln!("\nall fixtures written to testdata/");
}
