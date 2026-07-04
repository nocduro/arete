use maud::html;
use salvo::prelude::*;

use crate::{config::daemon::SharedSwitch, page::Page};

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

        section {
            h3 { "Bridge" }
            form action="/bridge/reconcile" method="POST" {
                button type="submit" { "Reconcile default bridge" }
            }
            form action="/bridge/delete" method="POST" {
                button type="submit" { "Delete default bridge" }
            }
            form action="/bridge/add_port" method="POST" {
                label for="port_name" { "Port name:" }
                input type="text" id="port_name" name="port_name";

                button type="submit" { "Add" }
            }
        }

        section {
            h3 { "Interfaces" }
            form action="/interfaces/reconcile" method="POST" {
                button type="submit" { "Reconcile all interfaces" }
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

    match sw.dataplane.apply(&mut sw.manager) {
        Ok(_) => tracing::info!("applied desired config"),
        Err(e) => {
            tracing::error!("Applying config: {e}")
        }
    }

    res.render(Redirect::other("/debug"));
}
