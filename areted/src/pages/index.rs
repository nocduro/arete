use maud::html;
use salvo::{Depot, Response, handler};

use crate::{page::Page, pages::system_visualization, telemetry::Telemetry};

#[handler]
pub async fn index(depot: &mut Depot, res: &mut Response) {
    let telemetry = depot.obtain::<Telemetry>().unwrap();
    let panel = system_visualization::content(telemetry).await;
    let body = html! {
        (panel)
        h2 { "System" }
        ul {
            li { a href="/interfaces" { "interfaces" } }
            li { a href="/routes" { "routes" } }
            li { a href="/settings" { "settings" } }
            li { a href="/stats" { "stats" } }
            li { a href="/debug" { "debug" } }
        }
    };

    let mut page = Page::new("Dashboard", body).with_banner(super::confirm::page_banner(depot));
    page.head_extra = Some(system_visualization::head_script());
    res.render(page);
}
