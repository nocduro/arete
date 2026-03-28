use maud::{Markup, html};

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

/// Full port table body — used for initial render and polling refresh.
pub fn port_table_body(ports: &[Port]) -> Markup {
    html! {
        tbody
            id="port-list"
            hx-get="/api/ports"
            hx-trigger="every 5s [!document.querySelector('dialog[open], #port-list input')]"
            hx-swap="outerHTML"
        {
            @for port in ports {
                (port_row(port))
            }
        }
    }
}

/// Single port table row — returned after toggle/edit actions.
pub fn port_row(port: &Port) -> Markup {
    let toggle_action = if port.up { "disable" } else { "enable" };
    let toggle_label = if port.up { "Disable" } else { "Enable" };
    let dialog_id = format!("confirm-{}", port.name);

    html! {
        tr id=(format!("port-{}", port.name)) {
            td { code { (port.name) } }
            td {
                span style=(format!("color:{}", port.status_color())) {
                    (port.status_text())
                }
            }
            td.description-cell {
                span
                    hx-get=(format!("/api/ports/{}/edit-description", port.name))
                    hx-target="closest .description-cell"
                    hx-swap="innerHTML"
                    style="cursor:pointer; border-bottom:1px dashed var(--pico-muted-border-color)"
                {
                    @if port.description.is_empty() {
                        em { "click to edit" }
                    } @else {
                        (port.description)
                    }
                }
            }
            td {
                button.secondary.outline
                    onclick=(format!("document.getElementById('{dialog_id}').showModal()"))
                {
                    (toggle_label)
                }
                dialog id=(dialog_id) {
                    article {
                        h3 { (toggle_label) " " (port.name) "?" }
                        @if port.up {
                            p { "This will drop all traffic on this port." }
                        }
                        footer {
                            button.secondary
                                onclick="this.closest('dialog').close()"
                            { "Cancel" }
                            button
                                hx-post=(format!("/api/ports/{}/{toggle_action}", port.name))
                                hx-target=(format!("#port-{}", port.name))
                                hx-swap="outerHTML"
                                onclick="this.closest('dialog').close()"
                            { (toggle_label) }
                        }
                    }
                }
            }
        }
    }
}

/// Inline edit form for port description — swapped into the description cell.
pub fn edit_description_form(name: &str, current: &str) -> Markup {
    html! {
        form
            hx-put=(format!("/api/ports/{name}/description"))
            hx-target=(format!("#port-{name}"))
            hx-swap="outerHTML"
            style="display:flex; gap:0.5rem; margin:0"
        {
            input
                type="text"
                name="description"
                value=(current)
                style="margin:0"
                autofocus;
            button type="submit" style="margin:0; width:auto" { "Save" }
            button.secondary.outline
                type="button"
                style="margin:0; width:auto"
                hx-get=(format!("/api/ports/{name}"))
                hx-target=(format!("#port-{name}"))
                hx-swap="outerHTML"
            { "Cancel" }
        }
    }
}
