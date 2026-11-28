// Print every IP address with the name of its interface.
//
// Addresses carry an interface index, not a name, so this dumps the links
// too and looks each index up with `by_index`.
//
// Run with: cargo run --example addresses
// Needs no privileges.

use netlink_arena::rtnetlink::address::{AddrInfo, DumpAddrs};
use netlink_arena::rtnetlink::link::{DumpLinks, LinkDump};
use netlink_arena::{Bump, Netlink};

fn main() -> Result<(), netlink_arena::error::Error> {
    let mut netlink = Netlink::new()?;
    let arena = Bump::new();

    let links: LinkDump = netlink.get(&arena, &DumpLinks)?;
    let addrs: &[AddrInfo] = netlink.get(&arena, &DumpAddrs)?;

    for addr in addrs {
        let name = links.by_index(addr.index).map_or("?", |l| l.name);
        // On point-to-point links `address` is the peer and `local` is
        // ours; elsewhere they are the same, and `local` may be absent.
        let Some(ip) = addr.local.or(addr.address) else {
            continue;
        };
        println!("{name:<16} {ip}/{}", addr.prefix_len);
    }
    Ok(())
}
