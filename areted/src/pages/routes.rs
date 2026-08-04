use maud::html;
use netlink_arena::{BVec, Bump, protocol::rtnetlink::route::RT_TABLE_MAIN};
use salvo::{Depot, Response, handler};

use crate::{page::Page, state::SharedSwitch};

#[handler]
pub async fn html(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut sw = switch.lock().await;
    let manager = &mut sw.kernel.manager;
    let arena = Bump::new();

    let routes = manager
        .dump_routes(&arena)
        .unwrap_or_else(|_| BVec::new_in(&arena));

    let mut entries: Vec<(String, String, String)> = Vec::new();
    for route in routes.iter().filter(|r| r.table == RT_TABLE_MAIN) {
        let link_msg = route
            .oif
            .and_then(|idx| manager.get_link(&arena, idx).ok())
            .flatten();
        let if_name = link_msg.map(|lm| lm.name).unwrap_or("");

        let dst = match route.dst {
            Some(ip) => format!("{ip}/{}", route.dst_len),
            None => "default".to_string(),
        };
        let via = match route.gateway {
            Some(gw) => format!("via {gw}"),
            None => "directly connected".to_string(),
        };

        entries.push((dst, via, if_name.to_string()));
    }

    let content = html! {
        h2 { "Routes" }
        @for (dst, via, dev) in &entries {
            p { (dst) " " (via) " " (dev) }
        }
    };
    res.render(Page::new("Routes", content).with_banner(super::confirm::page_banner(depot)));
}
