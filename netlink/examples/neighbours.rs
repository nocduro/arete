// Print the neighbour table: the IP to MAC mappings learned by ARP (IPv4)
// and neighbour discovery (IPv6), with each entry's state. Like
// `ip neigh`, but this also lists NOARP entries (multicast and the like),
// which `ip neigh` hides by default.
//
// Run with: cargo run --example neighbours
// Needs no privileges.

use netlink_arena::rtnetlink::link::{DumpLinks, LinkDump};
use netlink_arena::rtnetlink::neighbour::{
    DumpNeighbours, NUD_DELAY, NUD_FAILED, NUD_INCOMPLETE, NUD_NOARP, NUD_PERMANENT, NUD_PROBE,
    NUD_REACHABLE, NUD_STALE, NeighInfo,
};
use netlink_arena::types::Mac;
use netlink_arena::{Bump, Netlink};

/// Name a neighbour state, as `ip neigh` does.
fn state_name(state: u16) -> &'static str {
    match state {
        // Recently confirmed reachable.
        NUD_REACHABLE => "REACHABLE",
        // Not confirmed lately; checked again before the next use.
        NUD_STALE => "STALE",
        NUD_DELAY => "DELAY",
        NUD_PROBE => "PROBE",
        // Resolution in progress, no MAC yet.
        NUD_INCOMPLETE => "INCOMPLETE",
        NUD_FAILED => "FAILED",
        // Configured by hand; never expires.
        NUD_PERMANENT => "PERMANENT",
        // Needs no resolution (e.g. loopback, point-to-point).
        NUD_NOARP => "NOARP",
        _ => "OTHER",
    }
}

fn main() -> Result<(), netlink_arena::error::Error> {
    let mut netlink = Netlink::new()?;
    let arena = Bump::new();

    let links: LinkDump = netlink.get(&arena, &DumpLinks)?;
    let neighbours: &[NeighInfo] = netlink.get(&arena, &DumpNeighbours)?;

    for n in neighbours {
        let Some(ip) = n.dst else { continue };
        let dev = links.by_index(n.ifindex).map_or("?", |l| l.name);
        let mac = n.lladdr.map_or("-".to_string(), |m| Mac(m).to_string());
        println!(
            "{ip:<40} dev {dev:<12} lladdr {mac:<17} {}",
            state_name(n.state)
        );
    }
    Ok(())
}
