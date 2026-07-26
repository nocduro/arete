use maud::html;
use salvo::prelude::*;

use crate::{page::Page, state::SharedSwitch};

#[handler]
pub async fn html(res: &mut Response) {
    let content = html! {
        h2 { "Debug" }

        section {
            h3 { "Reconcile config" }
            form action="/debug/reconcile_all" method="POST" {
                button type="submit" { "Reconcile all" }
            }
        }
    };
    res.render(Page::new("Debug", content));
}

#[handler]
pub async fn reconcile_all(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut guard = switch.lock().await;
    let sw = &mut *guard;

    match sw.store.reapply(&mut sw.manager) {
        Ok(_) => tracing::info!("applied desired config"),
        Err(e) => {
            tracing::error!("Applying config: {e}")
        }
    }

    res.render(Redirect::other("/debug"));
}
