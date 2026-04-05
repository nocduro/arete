use maud::html;
use rtnetlink::packet_route::route::RouteHeader;
use salvo::{Depot, Response, handler};

use crate::{
    api::{
        LinkMessageExt,
        interfaces::interface_id,
        routes::{RouteMessageExt, all_routes},
    },
    page::Page,
};

#[handler]
pub async fn html(depot: &mut Depot, res: &mut Response) {
    let handle = depot.obtain::<rtnetlink::Handle>().unwrap();
    let routes: Vec<_> = all_routes(handle).await.unwrap_or_default();

    let mut entries: Vec<(String, String, String)> = Vec::new();
    for route in routes
        .iter()
        .filter(|r| r.header.table == RouteHeader::RT_TABLE_MAIN)
    {
        let link_msg = match route.oif() {
            Some(idx) => interface_id(handle, idx).await,
            None => None,
        };
        let if_name = link_msg.as_ref().and_then(|lm| lm.if_name()).unwrap_or("");

        let dst = match route.destination_ip() {
            Some(ip) => format!("{ip}/{}", route.header.destination_prefix_length),
            None => "default".to_string(),
        };
        let via = match route.gateway_ip() {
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
    res.render(Page::new("Routes", content));
}
