use maud::html;
use salvo::prelude::*;
use salvo::{Depot, Response, handler};

use crate::{api, config::daemon::SharedSwitch, config::dataplane::BridgeConfig, page::Page};

#[handler]
pub async fn html(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut manager = switch.lock().await;
    let bridges: Vec<_> = api::bridge::read_kernel(&mut manager).unwrap_or_default();

    let content = html! {
        h2 { "Bridges" }
        @for bridge in bridges.iter() {
            pre { (format!("{bridge:#?}")) }
        }
        section{
            h2 { "Debug" }
            form action="/bridge/reconcile" method="POST" {
                button post="/bridge/reconcile" {
                    "Reconcile default bridge"
                }
            }
            form action="/bridge/delete" method="POST" {
                button post="/bridge/delete" {
                    "Delete default bridge"
                }
            }
            form action="/bridge/add_port" method="POST" {
                label for="port_name" { "Port name:" }
                input type="text" id="port_name" name="port_name";

                button type="submit" { "Add" }
            }
        }
    };
    res.render(Page::new("Bridges", content));
}

#[handler]
pub async fn reconcile(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut manager = switch.lock().await;
    let current_bridge_state = match api::bridge::read_kernel(&mut manager) {
        Ok(state) => state,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(format!("{e}"));
            return;
        }
    };

    let bridge_config = BridgeConfig::default();
    if let Err(e) = api::bridge::reconcile(&mut manager, &bridge_config, &current_bridge_state) {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(format!("{e}"));
        return;
    }

    res.render(Redirect::other("/bridge"));
}

#[handler]
pub async fn delete(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut manager = switch.lock().await;
    let bridge_config = BridgeConfig::default();
    if let Err(e) = api::bridge::delete(&mut manager, &bridge_config.name) {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(format!("{e}"));
        return;
    }

    res.render(Redirect::other("/bridge"));
}

#[handler]
pub async fn add_port(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut manager = switch.lock().await;
    let port_name: String = match req.form("port_name").await {
        Some(n) => n,
        None => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render("no port_name");
            return;
        }
    };
    let bridge_config = BridgeConfig::default();
    if let Err(e) = api::bridge::add_port_name(&mut manager, &bridge_config.name, &port_name) {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(format!("{e}"));
        return;
    }

    res.render(Redirect::other("/bridge"));
}
