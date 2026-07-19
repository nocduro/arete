use maud::html;
use salvo::{Depot, Response, handler};

use crate::{config::daemon::SharedSwitch, page::Page, pages::system_visualization};

#[handler]
pub async fn index(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut sw = switch.lock().await;

    let panel = system_visualization::content(&mut sw);
    let body = html! {
        (panel)
        h2 { "System" }
        ul {
            li { a href="/interfaces" { "interfaces" } }
            li { a href="/routes" { "routes" } }
            li { a href="/bridge" { "bridge" } }
            li { a href="/stats" { "stats" } }
            li { a href="/debug" { "debug" } }
        }
    };

    let mut page = Page::new("Dashboard", body);
    page.head_extra = Some(system_visualization::head_script());
    res.render(page);
}
