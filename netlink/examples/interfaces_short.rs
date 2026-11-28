// interfaces.rs without the explanations. See interfaces.rs for detail.

use netlink_arena::rtnetlink::link::{DumpLinks, IFF_UP};
use netlink_arena::{Bump, Netlink};

fn main() -> Result<(), netlink_arena::error::Error> {
    let mut netlink = Netlink::new()?;
    let arena = Bump::new();
    let links = netlink.get(&arena, &DumpLinks)?;

    for link in links.interfaces {
        let admin = if link.flags & IFF_UP != 0 {
            "up"
        } else {
            "down"
        };
        let mac = link.mac.map_or("-".to_string(), |m| m.to_string());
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
