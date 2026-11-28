// Join the link, ethtool link-mode and bridge VLAN dumps into one line
// per interface. Every dump is sorted by interface index, so each join
// is a `by_index` binary search; a link's bridge comes from the same
// link dump through `master_of`.
//
// Run with: cargo run --example merge_by_index
// Dumps need no privileges.

use netlink_arena::ethtool::link_mode::{DumpLinkModes, EthtoolLinkModeDump};
use netlink_arena::rtnetlink::bridge_vlan::{BridgeVlanDump, DumpBridgeVlans};
use netlink_arena::rtnetlink::link::{DumpLinks, LinkDump};
use netlink_arena::{Bump, Netlink};

fn main() -> Result<(), netlink_arena::error::Error> {
    let mut netlink = Netlink::new()?;
    let arena = Bump::new();

    let links: LinkDump = netlink.get(&arena, &DumpLinks)?;
    let modes: EthtoolLinkModeDump = netlink.get(&arena, &DumpLinkModes)?;
    let vlans: BridgeVlanDump = netlink.get(&arena, &DumpBridgeVlans)?;

    for link in &links {
        let master = links.master_of(link).map_or("-", |m| m.name);
        let speed = modes
            .by_index(link.index)
            .and_then(|m| m.speed)
            .map_or("-".to_string(), |s| format!("{s} Mb/s"));
        // Links with no bridge VLANs have no entry.
        let vids: Vec<u16> = match vlans.by_index(link.index) {
            Some(entry) => entry.vlans.iter().map(|v| v.vid).collect(),
            None => Vec::new(),
        };
        println!(
            "{:>4} {:<16} master={:<10} speed={:<12} vlans={:?}",
            link.index, link.name, master, speed, vids
        );
    }
    Ok(())
}
