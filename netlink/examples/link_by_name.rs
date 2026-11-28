// Look up one interface by name and print what the kernel reports for it.
//
// Run with: cargo run --example link_by_name -- eth0
// Needs no privileges.

use netlink_arena::rtnetlink::link::{GetLink, IFF_UP, LinkInfo};
use netlink_arena::{Bump, Netlink};

fn main() -> Result<(), netlink_arena::error::Error> {
    let name = std::env::args().nth(1).unwrap_or_else(|| "lo".to_string());

    let mut netlink = Netlink::new()?;
    let arena = Bump::new();

    // A single-interface get returns None when no interface has that name.
    let link: Option<LinkInfo> = netlink.get(&arena, &GetLink::by_name(&name))?;
    let Some(link) = link else {
        println!("no interface named {name}");
        return Ok(());
    };

    println!("name:   {}", link.name);
    println!("index:  {}", link.index);
    println!(
        "admin:  {}",
        if link.flags & IFF_UP != 0 {
            "up"
        } else {
            "down"
        }
    );
    println!("oper:   {}", link.oper_state);
    println!("mtu:    {}", link.mtu);
    if let Some(mac) = link.mac {
        println!("mac:    {mac}");
    }
    if let Some(kind) = link.link_kind {
        println!("kind:   {kind}");
    }
    if let Some(stats) = link.stats {
        println!(
            "rx:     {} bytes, {} packets",
            stats.rx_bytes, stats.rx_packets
        );
        println!(
            "tx:     {} bytes, {} packets",
            stats.tx_bytes, stats.tx_packets
        );
    }
    Ok(())
}
