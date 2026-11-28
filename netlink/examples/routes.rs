// Print the main routing table, IPv4 then IPv6: destination, gateway and
// interface, like `ip route` and `ip -6 route`.
//
// The route dump covers every table (main, local, policy-routing tables);
// this keeps the main one. Routes carry an output interface index, so the
// link dump supplies the names.
//
// Run with: cargo run --example routes
// Needs no privileges.

use netlink_arena::rtnetlink::link::{DumpLinks, LinkDump};
use netlink_arena::rtnetlink::route::{DumpRoutes, RT_TABLE_MAIN, RTN_UNICAST, RouteInfo};
use netlink_arena::sys::{AF_INET, AF_INET6};
use netlink_arena::{Bump, Netlink};

fn main() -> Result<(), netlink_arena::error::Error> {
    let mut netlink = Netlink::new()?;
    let arena = Bump::new();

    let links: LinkDump = netlink.get(&arena, &DumpLinks)?;
    let routes: &[RouteInfo] = netlink.get(&arena, &DumpRoutes)?;

    for (family, title) in [(AF_INET, "IPv4"), (AF_INET6, "IPv6")] {
        println!("{title}:");
        // Unicast routes forward traffic; the other types (blackhole,
        // unreachable, ...) drop it and have no gateway or interface.
        let main = routes
            .iter()
            .filter(|r| r.family == family && r.table == RT_TABLE_MAIN)
            .filter(|r| r.route_type == RTN_UNICAST);
        for route in main {
            print_route(route, &links);
        }
    }
    Ok(())
}

/// Print one route as "destination via gateway dev interface".
fn print_route(route: &RouteInfo, links: &LinkDump) {
    // No destination means the default route (0.0.0.0/0 or ::/0).
    let dst = match route.dst {
        Some(ip) => format!("{ip}/{}", route.dst_len),
        None => "default".to_string(),
    };
    let via = match (route.gateway, route.oif) {
        (Some(gw), _) => format!("via {gw}"),
        // An interface and no gateway: the destination is on that link.
        (None, Some(_)) => "directly connected".to_string(),
        // Neither: a multipath route, whose next hops aren't parsed.
        (None, None) => "multipath".to_string(),
    };
    let dev = route
        .oif
        .and_then(|index| links.by_index(index))
        .map_or("-", |l| l.name);
    println!("  {dst:<44} {via:<26} dev {dev}");
}
