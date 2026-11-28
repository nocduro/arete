// Print the main routing table: destination, gateway and interface.
//
// The route dump covers every table (main, local, policy-routing tables);
// this keeps the main one, which is what `ip route` shows. Routes carry an
// output interface index, so the link dump supplies the names.
//
// Run with: cargo run --example routes
// Needs no privileges.

use netlink_arena::rtnetlink::link::{DumpLinks, LinkDump};
use netlink_arena::rtnetlink::route::{DumpRoutes, RT_TABLE_MAIN, RouteInfo};
use netlink_arena::{Bump, Netlink};

fn main() -> Result<(), netlink_arena::error::Error> {
    let mut netlink = Netlink::new()?;
    let arena = Bump::new();

    let links: LinkDump = netlink.get(&arena, &DumpLinks)?;
    let routes: &[RouteInfo] = netlink.get(&arena, &DumpRoutes)?;

    for route in routes.iter().filter(|r| r.table == RT_TABLE_MAIN) {
        // No destination means the default route (0.0.0.0/0 or ::/0).
        let dst = match route.dst {
            Some(ip) => format!("{ip}/{}", route.dst_len),
            None => "default".to_string(),
        };
        // No gateway means the destination is directly on the link.
        let via = route
            .gateway
            .map_or("directly connected".to_string(), |gw| format!("via {gw}"));
        let dev = route
            .oif
            .and_then(|index| links.by_index(index))
            .map_or("-", |l| l.name);
        println!("{dst:<44} {via:<26} dev {dev}");
    }
    Ok(())
}
