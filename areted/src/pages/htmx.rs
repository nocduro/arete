use std::sync::Mutex;

use maud::html;
use salvo::{Request, Response, handler, http::StatusCode};

use crate::fragments::ports::{self, Port};
use crate::page::{Fragment, Page};

// Mock port data — replace with rtnetlink queries later.
fn mock_ports() -> &'static Mutex<Vec<Port>> {
    use std::sync::OnceLock;
    static PORTS: OnceLock<Mutex<Vec<Port>>> = OnceLock::new();
    PORTS.get_or_init(|| {
        Mutex::new(vec![
            Port {
                name: "eth0".into(),
                up: true,
                description: "Management".into(),
            },
            Port {
                name: "swp1".into(),
                up: true,
                description: "Uplink to spine01".into(),
            },
            Port {
                name: "swp2".into(),
                up: true,
                description: String::new(),
            },
            Port {
                name: "swp3".into(),
                up: false,
                description: "Decommissioned".into(),
            },
        ])
    })
}

fn hx_toast(res: &mut Response, message: &str, level: &str) {
    let val = format!(r#"{{"showToast":{{"message":"{message}","level":"{level}"}}}}"#);
    res.headers_mut().insert("HX-Trigger", val.parse().unwrap());
}

// --- Full page ---

#[handler]
pub async fn htmx_page(res: &mut Response) {
    let ports = mock_ports().lock().unwrap();
    let content = html! {
        style {
            "#port-table td, #port-table th { padding: 0.25rem 0.5rem; }"
            "#port-table button:not(dialog button) { padding: 0.2rem 0.5rem; margin: 0; font-size: 0.85rem; }"
        }
        section {
            h2 { "Ports" }
            p { "Status refreshes every 5s. Click a description to edit inline." }
            table role="grid" id="port-table" {
                thead {
                    tr {
                        th { "Port" }
                        th { "Status" }
                        th { "Description" }
                        th { "Actions" }
                    }
                }
                (ports::port_table_body(&ports))
            }
        }
        section {
            h2 { "Error demo" }
            p { "Try toggling a port that doesn't exist:" }
            button
                hx-post="/api/ports/eth99/disable"
                hx-swap="none"
            {
                "Disable eth99"
            }
        }
    };
    res.render(Page::new("htmx demo", content));
}

// --- API handlers ---

#[handler]
pub async fn list_ports(res: &mut Response) {
    let ports = mock_ports().lock().unwrap();
    res.render(Fragment(ports::port_table_body(&ports)));
}

#[handler]
pub async fn get_port(req: &mut Request, res: &mut Response) {
    let name: String = req.param("name").unwrap_or_default();
    let ports = mock_ports().lock().unwrap();
    match ports.iter().find(|p| p.name == name) {
        Some(port) => res.render(Fragment(ports::port_row(port))),
        None => {
            tracing::warn!(port = name, "Port not found");
            res.status_code(StatusCode::NOT_FOUND);
        }
    }
}

#[handler]
pub async fn enable_port(req: &mut Request, res: &mut Response) {
    let name: String = req.param("name").unwrap_or_default();
    let mut ports = mock_ports().lock().unwrap();
    match ports.iter_mut().find(|p| p.name == name) {
        Some(port) => {
            port.up = true;
            tracing::info!(port = port.name, "Port enabled");
            hx_toast(res, &format!("{} enabled", port.name), "success");
            res.render(Fragment(ports::port_row(port)));
        }
        None => {
            tracing::warn!(port = name, "Attempted to enable nonexistent port");
            res.status_code(StatusCode::NOT_FOUND);
        }
    }
}

#[handler]
pub async fn disable_port(req: &mut Request, res: &mut Response) {
    let name: String = req.param("name").unwrap_or_default();
    let mut ports = mock_ports().lock().unwrap();
    match ports.iter_mut().find(|p| p.name == name) {
        Some(port) => {
            port.up = false;
            tracing::info!(port = port.name, "Port disabled");
            hx_toast(res, &format!("{} disabled", port.name), "success");
            res.render(Fragment(ports::port_row(port)));
        }
        None => {
            tracing::warn!(port = name, "Attempted to disable nonexistent port");
            res.status_code(StatusCode::NOT_FOUND);
        }
    }
}

#[handler]
pub async fn edit_description_form(req: &mut Request, res: &mut Response) {
    let name: String = req.param("name").unwrap_or_default();
    let ports = mock_ports().lock().unwrap();
    match ports.iter().find(|p| p.name == name) {
        Some(port) => res.render(Fragment(ports::edit_description_form(
            &port.name,
            &port.description,
        ))),
        None => {
            res.status_code(StatusCode::NOT_FOUND);
        }
    }
}

#[handler]
pub async fn update_description(req: &mut Request, res: &mut Response) {
    let name: String = req.param("name").unwrap_or_default();
    let description: String = req.form("description").await.unwrap_or_default();
    let mut ports = mock_ports().lock().unwrap();
    match ports.iter_mut().find(|p| p.name == name) {
        Some(port) => {
            port.description = description;
            tracing::info!(
                port = port.name,
                desc = port.description,
                "Description updated"
            );
            hx_toast(res, "Description saved", "success");
            res.render(Fragment(ports::port_row(port)));
        }
        None => {
            tracing::warn!(
                port = name,
                "Attempted to update description of nonexistent port"
            );
            res.status_code(StatusCode::NOT_FOUND);
        }
    }
}
