// Test-fixture tool: save raw kernel replies to testdata/ so the test
// suite can parse them without a kernel. For normal use, see
// interfaces.rs.
// Run with: cargo run --example capture -- <prefix>
// Example: cargo run --example capture -- desktop
// Needs no privileges: every request is a dump or a get.

use netlink_arena::devlink::port::DumpDevlinkPorts;
use netlink_arena::ethtool::ETHTOOL_GENL_NAME;
use netlink_arena::ethtool::link_mode::DumpLinkModes;
use netlink_arena::genetlink::ResolveFamily;
use netlink_arena::rtnetlink::bridge_vlan::DumpBridgeVlans;
use netlink_arena::rtnetlink::link::DumpLinks;
use netlink_arena::{Netlink, Request};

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
    let prefix = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: capture <prefix>");
        eprintln!("  e.g. `capture desktop` writes desktop_link_dump.fixture, etc.");
        std::process::exit(1);
    });

    std::fs::create_dir_all("testdata").unwrap();

    let mut netlink = Netlink::new().expect("failed to open netlink sockets");
    capture(&mut netlink, &format!("{prefix}_link_dump"), &DumpLinks);
    capture(
        &mut netlink,
        &format!("{prefix}_bridge_vlan_dump"),
        &DumpBridgeVlans,
    );
    capture(
        &mut netlink,
        &format!("{prefix}_genetlink_family"),
        &ResolveFamily {
            name: ETHTOOL_GENL_NAME,
        },
    );
    capture(
        &mut netlink,
        &format!("{prefix}_ethtool_linkmodes"),
        &DumpLinkModes,
    );
    capture(
        &mut netlink,
        &format!("{prefix}_devlink_port_dump"),
        &DumpDevlinkPorts,
    );

    eprintln!("\nall fixtures written to testdata/");
}
