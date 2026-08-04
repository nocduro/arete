use maud::html;
use salvo::prelude::*;

use crate::{page::Page, state::SharedSwitch};

#[handler]
pub async fn html(depot: &mut Depot, res: &mut Response) {
    let content = html! {
        h2 { "Debug" }

        section {
            h3 { "Reconcile config" }
            form action="/debug/reconcile_all" method="POST" {
                button type="submit" { "Reconcile all" }
            }
        }
    };
    res.render(Page::new("Debug", content).with_banner(super::confirm::page_banner(depot)));
}

#[handler]
pub async fn reconcile_all(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut guard = switch.lock().await;
    let sw = &mut *guard;

    // The operator clicked a button; the outcome goes to them, not
    // only to the log — a silent redirect reads as success.
    if let Err(e) = sw.store.reapply(&mut sw.kernel) {
        tracing::error!("Applying config: {e}");
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(format!("reconcile failed: {e}"));
        return;
    }
    tracing::info!("applied desired config");
    res.render(Redirect::other("/debug"));
}
