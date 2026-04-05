use maud::html;
use salvo::{Response, handler};

use crate::api::htmx_ports::mock_ports;
use crate::fragments::ports;
use crate::page::Page;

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
