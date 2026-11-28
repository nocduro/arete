// Print each interface's current speed and the speeds it supports and
// advertises for autonegotiation, from ethtool.
//
// Interfaces without ethtool link modes (loopback, most virtual links)
// aren't in the reply.
//
// Run with: cargo run --example speeds
// Needs no privileges.

use netlink_arena::ethtool::link_mode::{DumpLinkModes, EthtoolLinkModeDump};
use netlink_arena::{Bump, Netlink};

/// Format a list of speeds in Mb/s, e.g. "1000 10000", or "-" if empty.
fn speeds(list: &[u32]) -> String {
    if list.is_empty() {
        return "-".to_string();
    }
    list.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

fn main() -> Result<(), netlink_arena::error::Error> {
    let mut netlink = Netlink::new()?;
    let arena = Bump::new();

    let modes: EthtoolLinkModeDump = netlink.get(&arena, &DumpLinkModes)?;

    for port in &modes {
        // `speed` is None while the link is down or the speed is unknown.
        let current = port.speed.map_or("-".to_string(), |s| s.to_string());
        println!("{}", port.dev_name);
        println!("  speed:      {current} Mb/s ({:?} duplex)", port.duplex);
        println!("  autoneg:    {}", if port.autoneg { "on" } else { "off" });
        println!("  supported:  {}", speeds(port.supported_speeds));
        println!("  advertised: {}", speeds(port.advertised_speeds));
    }
    Ok(())
}
