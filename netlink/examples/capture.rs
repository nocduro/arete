// Capture raw netlink responses to disk for use as test fixtures.
// Run with: cargo run --example capture -- <prefix>
// Example: cargo run --example capture -- desktop
// Requires root or CAP_NET_ADMIN.

use netlink_arena::protocol::devlink::DEVLINK_GENL_NAME;
use netlink_arena::protocol::devlink::port::DumpDevlinkPorts;
use netlink_arena::protocol::ethtool::ETHTOOL_GENL_NAME;
use netlink_arena::protocol::ethtool::link_mode::DumpLinkModes;
use netlink_arena::protocol::genetlink::{GenlMessage, ResolveFamily, parse_family_id};
use netlink_arena::protocol::netlink::Request;
use netlink_arena::protocol::rtnetlink::bridge_vlan::DumpBridgeVlans;
use netlink_arena::protocol::rtnetlink::link::DumpLinks;
use netlink_arena::transport::sync_socket::NetlinkSocket;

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
    let prefix = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: capture <prefix>");
        eprintln!("  e.g. `capture desktop` writes desktop_link_dump.fixture, etc.");
        std::process::exit(1);
    });

    std::fs::create_dir_all("testdata").unwrap();

    // --- NETLINK_ROUTE: link dump, bridge VLAN dump ---
    let mut route_sock = NetlinkSocket::new(netlink_arena::sys::NETLINK_ROUTE)
        .expect("failed to create route socket (need root?)");
    capture(&mut route_sock, &format!("{prefix}_link_dump"), &DumpLinks);
    capture(
        &mut route_sock,
        &format!("{prefix}_bridge_vlan_dump"),
        &DumpBridgeVlans,
    );

    // --- NETLINK_GENERIC: family resolution, ethtool, devlink ---
    let mut genl_sock = NetlinkSocket::new(netlink_arena::sys::NETLINK_GENERIC)
        .expect("failed to create generic netlink socket");
    let family_bytes = capture(
        &mut genl_sock,
        &format!("{prefix}_genetlink_family"),
        &ResolveFamily {
            name: ETHTOOL_GENL_NAME,
        },
    );
    let family_id = parse_family_id(&family_bytes).expect("failed to parse family id");
    eprintln!("ethtool family_id: {family_id}");
    capture(
        &mut genl_sock,
        &format!("{prefix}_ethtool_linkmodes"),
        &GenlMessage {
            family_id,
            cmd: &DumpLinkModes,
        },
    );

    let reply = genl_sock
        .request(&ResolveFamily {
            name: DEVLINK_GENL_NAME,
        })
        .expect("devlink family resolution failed");
    let family_id = parse_family_id(reply).expect("failed to parse family id");
    eprintln!("devlink family_id: {family_id}");
    capture(
        &mut genl_sock,
        &format!("{prefix}_devlink_port_dump"),
        &GenlMessage {
            family_id,
            cmd: &DumpDevlinkPorts,
        },
    );

    eprintln!("\nall fixtures written to testdata/");
}
