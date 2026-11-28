// Print every interface with its IP addresses.
//
// Addresses carry an interface index, not a name, so this dumps the links
// too and lists each link's addresses under it. (The kernel's address dump
// comes grouped by family, IPv4 then IPv6, not by interface.)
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

    for link in &links {
        println!("{}", link.name);
        for addr in addrs.iter().filter(|a| a.index == link.index) {
            // On point-to-point links `address` is the peer and `local` is
            // ours; elsewhere they are the same, and `local` may be absent.
            let Some(ip) = addr.local.or(addr.address) else {
                continue;
            };
            println!("    {ip}/{}", addr.prefix_len);
        }
    }
    Ok(())
}
