// Capture raw netlink responses to disk for use as test fixtures.
// Run with: cargo run --example capture -- <prefix>
// Example: cargo run --example capture -- desktop
// Requires root or CAP_NET_ADMIN.

use netlink_arena::protocol::devlink::port::DumpDevlinkPorts;
use netlink_arena::protocol::ethtool::ETHTOOL_GENL_NAME;
use netlink_arena::protocol::ethtool::link_mode::DumpLinkModes;
use netlink_arena::protocol::genetlink::ResolveFamily;
use netlink_arena::protocol::rtnetlink::bridge_vlan::DumpBridgeVlans;
use netlink_arena::protocol::rtnetlink::link::DumpLinks;
use netlink_arena::{Netlink, Request};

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
    let prefix = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: capture <prefix>");
        eprintln!("  e.g. `capture desktop` writes desktop_link_dump.fixture, etc.");
        std::process::exit(1);
    });

    std::fs::create_dir_all("testdata").unwrap();

    let mut nl = Netlink::new().expect("failed to open netlink sockets");
    capture(&mut nl, &format!("{prefix}_link_dump"), &DumpLinks);
    capture(
        &mut nl,
        &format!("{prefix}_bridge_vlan_dump"),
        &DumpBridgeVlans,
    );
    capture(
        &mut nl,
        &format!("{prefix}_genetlink_family"),
        &ResolveFamily {
            name: ETHTOOL_GENL_NAME,
        },
    );
    capture(
        &mut nl,
        &format!("{prefix}_ethtool_linkmodes"),
        &DumpLinkModes,
    );
    capture(
        &mut nl,
        &format!("{prefix}_devlink_port_dump"),
        &DumpDevlinkPorts,
    );

    eprintln!("\nall fixtures written to testdata/");
}
