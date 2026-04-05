use std::sync::Mutex;

use salvo::{Request, Response, handler, http::StatusCode, prelude::Json};

use serde::Serialize;

use crate::api::{Format, hx_toast};
use crate::fragments::ports;
use crate::page::Fragment;

#[derive(Serialize)]
pub struct Port {
    pub name: String,
    pub up: bool,
    pub description: String,
}

impl Port {
    pub fn status_text(&self) -> &str {
        if self.up { "Up" } else { "Down" }
    }

    pub fn status_color(&self) -> &str {
        if self.up { "#2e7d32" } else { "#c62828" }
    }
}

// Mock port data — replace with rtnetlink queries later.
pub fn mock_ports() -> &'static Mutex<Vec<Port>> {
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

#[handler]
pub async fn list_ports(req: &mut Request, res: &mut Response) {
    let fmt = Format::from_request(req);
    let ports = mock_ports().lock().unwrap();
    match fmt {
        Format::Json => res.render(Json(&*ports)),
        Format::Html => res.render(Fragment(ports::port_table_body(&ports))),
    }
}

#[handler]
pub async fn get_port(req: &mut Request, res: &mut Response) {
    let fmt = Format::from_request(req);
    let name: String = req.param("name").unwrap_or_default();
    let ports = mock_ports().lock().unwrap();
    match ports.iter().find(|p| p.name == name) {
        Some(port) => match fmt {
            Format::Json => res.render(Json(port)),
            Format::Html => res.render(Fragment(ports::port_row(port))),
        },
        None => {
            tracing::warn!(port = name, "Port not found");
            res.status_code(StatusCode::NOT_FOUND);
        }
    }
}

#[handler]
pub async fn enable_port(req: &mut Request, res: &mut Response) {
    let fmt = Format::from_request(req);
    let name: String = req.param("name").unwrap_or_default();
    let mut ports = mock_ports().lock().unwrap();
    match ports.iter_mut().find(|p| p.name == name) {
        Some(port) => {
            port.up = true;
            tracing::info!(port = port.name, "Port enabled");
            match fmt {
                Format::Json => res.render(Json(&*port)),
                Format::Html => {
                    hx_toast(res, &format!("{} enabled", port.name), "success");
                    res.render(Fragment(ports::port_row(port)));
                }
            }
        }
        None => {
            tracing::warn!(port = name, "Attempted to enable nonexistent port");
            res.status_code(StatusCode::NOT_FOUND);
        }
    }
}

#[handler]
pub async fn disable_port(req: &mut Request, res: &mut Response) {
    let fmt = Format::from_request(req);
    let name: String = req.param("name").unwrap_or_default();
    let mut ports = mock_ports().lock().unwrap();
    match ports.iter_mut().find(|p| p.name == name) {
        Some(port) => {
            port.up = false;
            tracing::info!(port = port.name, "Port disabled");
            match fmt {
                Format::Json => res.render(Json(&*port)),
                Format::Html => {
                    hx_toast(res, &format!("{} disabled", port.name), "success");
                    res.render(Fragment(ports::port_row(port)));
                }
            }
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
    let fmt = Format::from_request(req);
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
            match fmt {
                Format::Json => res.render(Json(&*port)),
                Format::Html => {
                    hx_toast(res, "Description saved", "success");
                    res.render(Fragment(ports::port_row(port)));
                }
            }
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
