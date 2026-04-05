use maud::html;
use salvo::{Depot, Response, handler};

use crate::{api::interfaces, page::Page};

#[handler]
pub async fn index(depot: &mut Depot, res: &mut Response) {
    let handle = depot.obtain::<rtnetlink::Handle>().unwrap();

    let eth0_mac = interfaces::get_interface_name_mac(handle, "eth0")
        .await
        .unwrap_or_else(|| "not found".into());

    let body = html! {
        h2 { "System" }
        table {
            tr {
                td { "eth0 MAC" }
                td { code { (eth0_mac) } }
            }
        }
        ul {
            li { a href="/htmx" { "htmx demo" } }
            li { a href="/interfaces" { "interfaces" } }
            li { a href="/routes" { "routes" } }
            li { a href="/bridge" { "bridge" } }
        }
    };

    res.render(Page::new("Dashboard", body));
}
