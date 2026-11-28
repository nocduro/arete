// List the network interfaces: index, name, state, MTU and MAC.
// Start here if you're new to the crate; interfaces_short.rs is the same
// program written the way you'd normally write it.
//
// Type annotations on what `get` returns are for readers; the compiler
// infers them.
//
// Run with: cargo run --example interfaces
// Needs no privileges.

use netlink_arena::rtnetlink::link::{DumpLinks, IFF_UP, LinkDump, LinkInfo};
use netlink_arena::{Bump, Netlink};

fn main() -> Result<(), netlink_arena::error::Error> {
    // One handle for every request. It opens the netlink sockets once and
    // can be kept for the life of the program.
    let mut netlink = Netlink::new()?;

    // Parsed replies are stored in an arena: one block of memory that is
    // freed all at once when `arena` goes out of scope. Names in the
    // reply below borrow from it.
    let arena = Bump::new();

    // A "dump" asks the kernel for every object of one kind; DumpLinks
    // asks for every interface. `get` sends the request and returns the
    // parsed reply.
    let links: LinkDump = netlink.get(&arena, &DumpLinks)?;
    let interfaces: &[LinkInfo] = links.as_slice();

    for link in interfaces {
        // Admin state is what you set (`ip link set up`); operational
        // state is what the link is actually doing (e.g. no cable: Down).
        let admin = if link.flags & IFF_UP != 0 {
            "up"
        } else {
            "down"
        };
        let mac: String = link.mac.map_or("-".to_string(), |m| m.to_string());
        println!(
            "{:>3} {:<16} admin={:<4} oper={:<14} mtu={:<5} mac={}",
            link.index,
            link.name,
            admin,
            link.oper_state.to_string(),
            link.mtu,
            mac
        );
    }
    Ok(())
}
