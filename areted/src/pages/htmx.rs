use maud::html;
use salvo::{Response, handler};

use crate::page::Page;

#[handler]
pub async fn htmx(res: &mut Response) {
    let content = html! {
        section {
            // Port row with disable button that opens a confirmation dialog
            table {
                tr {
                    td { "eth0" }
                    td { "Up" }
                    td {
                        button
                            onclick="document.getElementById('confirm-eth0').showModal()" {
                            "Disable"
                        }
                        dialog id="confirm-eth0" {
                            article {
                                h3 { "Disable eth0?" }
                                p { "This will drop all traffic on this port." }
                                footer {
                                    button.secondary onclick="this.closest('dialog').close()" { "Cancel" }
                                    button
                                        hx-post="/api/ports/eth0/disable"
                                        hx-target="closest tr"
                                        hx-swap="outerHTML"
                                        onclick="this.closest('dialog').close()" {
                                        "Disable"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    let page = Page::new("htmx testing", content);
    res.render(page);
}
