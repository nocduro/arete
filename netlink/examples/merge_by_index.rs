// Join the link, ethtool link-mode and bridge VLAN dumps into one line
// per interface. Every dump is sorted by interface index, so each join
// is a `by_index` binary search; a link's bridge comes from the same
// link dump through `master_of`.
//
// Run with: cargo run --example merge_by_index
// Dumps need no privileges.

use netlink_arena::protocol::ethtool::link_mode::DumpLinkModes;
use netlink_arena::protocol::rtnetlink::bridge_vlan::DumpBridgeVlans;
use netlink_arena::protocol::rtnetlink::link::DumpLinks;
use netlink_arena::{Bump, Netlink};

fn main() -> Result<(), netlink_arena::error::Error> {
    let mut netlink = Netlink::new()?;
    let arena = Bump::new();

    let links = netlink.get(&arena, &DumpLinks)?;
    let modes = netlink.get(&arena, &DumpLinkModes)?;
    let vlans = netlink.get(&arena, &DumpBridgeVlans)?;

    for link in links.interfaces.iter() {
        let master = links.master_of(link).map_or("-", |m| m.name);
        let speed = modes
            .by_index(link.index)
            .and_then(|m| m.speed)
            .map_or("-".to_string(), |s| format!("{s} Mb/s"));
        let vids: Vec<u16> = vlans
            .by_index(link.index)
            .map_or(&[][..], |e| e.vlans)
            .iter()
            .map(|v| v.vid)
            .collect();
        println!(
            "{:>4} {:<16} master={:<10} speed={:<12} vlans={:?}",
            link.index, link.name, master, speed, vids
        );
    }
    Ok(())
}
