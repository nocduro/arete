use maud::html;
use netlink_arena::Bump;
use salvo::{Depot, Response, handler};

use crate::{config::daemon::SharedSwitch, page::Page};

#[handler]
pub async fn index(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut sw = switch.lock().await;
    let arena = Bump::new();
    let eth0_mac = sw
        .manager
        .get_link_by_name(&arena, "eth0")
        .ok()
        .flatten()
        .and_then(|i| i.mac)
        .map(|m| m.to_string())
        .unwrap_or_else(|| "not found".to_string());

    let body = html! {
        h2 { "System" }
        table {
            tr {
                td { "eth0 MAC" }
                td { code { (eth0_mac) } }
            }
        }
        ul {
            li { a href="/interfaces" { "interfaces" } }
            li { a href="/routes" { "routes" } }
            li { a href="/bridge" { "bridge" } }
            li { a href="/stats" { "stats" } }
            li { a href="/debug" { "debug" } }
        }
    };

    res.render(Page::new("Dashboard", body));
}
