//! Read-only view of the kernel's bridges.
//!
//! The delete/add-port/reconcile buttons that used to live here wrote
//! kernel state directly, bypassing the config store — so the desired
//! config stopped matching the kernel and the next reconcile silently
//! undid them. Bridge membership is desired state now: edit a port on
//! /interfaces and commit applies it.

use maud::html;
use salvo::{Depot, Response, handler};

use crate::{api, page::Page, state::SharedSwitch};

#[handler]
pub async fn html(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut sw = switch.lock().await;
    let bridges: Vec<_> = api::bridge::read_kernel(&mut sw.manager).unwrap_or_default();

    let content = html! {
        h2 { "Bridges" }
        @for bridge in bridges.iter() {
            pre { (format!("{bridge:#?}")) }
        }
    };
    res.render(Page::new("Bridges", content));
}
