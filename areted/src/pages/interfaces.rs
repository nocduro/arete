use maud::html;
use salvo::{Depot, Response, handler};

use crate::{
    api::interfaces::{LinkMessageExt, all_interfaces, format_mac},
    page::Page,
};

#[handler]
pub async fn interfaces(depot: &mut Depot, res: &mut Response) {
    let handle = depot.obtain::<rtnetlink::Handle>().unwrap();
    let ints: Vec<_> = all_interfaces(handle).await.unwrap_or_default();

    let content = html! {
        h2 { "Interfaces" }
        @for int in ints.iter().filter(|i| i.is_physical()) {
            h3 { (int.if_name().unwrap_or_else(|| "unknown")) }
            p { (int.mac().map(format_mac).as_deref().unwrap_or_else(|| "unknown mac")) }
            pre { (format!("{int:#?}")) }
        }
    };
    res.render(Page::new("Interfaces", content));
}
