use std::cmp::Ordering;

use maud::{Markup, html};
use netlink::{Bump, FullInterface};
use salvo::prelude::*;
use serde::Deserialize;

use crate::{
    api,
    config::{
        daemon::SharedSwitch,
        dataplane::{BridgeConfig, PortConfig, PortFec, PortSpeed},
    },
    page::{Fragment, Page},
    pages::{VLAN_MAX, VLAN_MIN, format_vlan_list, parse_vlan_list},
};

#[derive(Debug, Deserialize, Extractible)]
#[salvo(extract(default_source(from = "body")))]
struct EditForm {
    #[serde(default)]
    enabled: String,
    mtu: String,
    #[serde(default)]
    vlans: String,
    #[serde(default)]
    native_vlan: String,
}

#[derive(Default)]
struct FieldErrors {
    mtu: Option<String>,
    vlans: Option<String>,
    native_vlan: Option<String>,
}

impl FieldErrors {
    fn has_errors(&self) -> bool {
        self.mtu.is_some() || self.vlans.is_some() || self.native_vlan.is_some()
    }
}

#[derive(Debug)]
#[allow(unused)]
struct ValidatedEdit {
    enabled: bool,
    mtu: u16,
    vlans: Vec<u16>,
    native_vlan: Option<u16>,
}

fn validate_edit(form: &EditForm) -> Result<ValidatedEdit, FieldErrors> {
    let mut errors = FieldErrors::default();

    let enabled = form.enabled == "on";

    let mtu = match form.mtu.parse::<u16>() {
        Ok(v) if v >= 1280 => Some(v),
        Ok(_) => {
            errors.mtu = Some("MTU must be at least 1280".into());
            None
        }
        Err(_) => {
            errors.mtu = Some("invalid MTU value".into());
            None
        }
    };

    let vlans = match parse_vlan_list(&form.vlans) {
        Ok(v) => Some(v),
        Err(e) => {
            errors.vlans = Some(e);
            None
        }
    };

    // Only validate native_vlan against the allowed list if vlans parsed successfully
    let native_vlan = {
        let nv = form.native_vlan.trim();
        if nv.is_empty() {
            None
        } else {
            match nv.parse::<u16>() {
                Ok(v) if !(VLAN_MIN..=VLAN_MAX).contains(&v) => {
                    errors.native_vlan =
                        Some(format!("VLAN {v} out of range ({VLAN_MIN}-{VLAN_MAX})"));
                    None
                }
                Ok(v) => {
                    if let Some(ref allowed) = vlans
                        && !allowed.contains(&v)
                    {
                        errors.native_vlan =
                            Some(format!("native VLAN {v} is not in the allowed VLAN list"));
                    }
                    Some(v)
                }
                Err(_) => {
                    errors.native_vlan = Some("invalid VLAN ID".into());
                    None
                }
            }
        }
    };

    if errors.has_errors() {
        Err(errors)
    } else {
        Ok(ValidatedEdit {
            enabled,
            mtu: mtu.unwrap(),
            vlans: vlans.unwrap(),
            native_vlan,
        })
    }
}

fn nat_cmp(a: &str, b: &str) -> Ordering {
    fn nat_key(s: &str) -> (&str, u32) {
        let i = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
        (&s[..i], s[i..].parse().unwrap_or(0))
    }
    nat_key(a).cmp(&nat_key(b))
}

#[handler]
pub async fn interfaces(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut manager = switch.lock().await;
    let start = std::time::Instant::now();

    let arena = Bump::new();
    let ifaces = match manager.dump_interfaces(&arena) {
        Ok(i) => i,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(format!("netlink read: {e}"));
            return;
        }
    };
    let timing = start.elapsed();

    let mut ports: Vec<_> = ifaces
        .iter()
        .filter(|p| p.name.starts_with("swp") || p.name.starts_with("eth"))
        .collect();
    ports.sort_unstable_by(|a, b| nat_cmp(a.name, b.name));

    let content = html! {
        h2 { "Interfaces" }
        p { "Loaded " (ports.len()) " ports in " (format!("{:?}", timing)) }

        table {
            thead {
                tr {
                    th { "Name" }
                    th { "Admin" }
                    th { "State" }
                    th { "MTU" }
                    th { "Speed" }
                    th { "Allowed VLANs" }
                    th { "Native VLAN" }
                    th { "Controller" }
                    th {}
                }
            }
            tbody {
                @for port in ports.iter() {
                    (port_row(port))
                }
            }
        }

        // Close open dialogs when the server signals a successful edit
        script { "document.addEventListener('closeDialog', () => document.querySelectorAll('dialog[open]').forEach(d => d.close()));" }
    };
    res.render(Page::new("Interfaces", content));
}

fn port_row(port: &FullInterface) -> Markup {
    let native = port.vlans.iter().find(|v| v.is_pvid()).map(|v| v.vid);
    let vlan_list = format_vlan_list(port.vlans);
    html! {
        tr id=(format!("row-{}", port.name)) {
            td { (port.name) }
            td { @if port.is_admin_up() { "enabled" } @else { "disabled" } }
            td { (port.oper_state) }
            td { (port.mtu) }
            td { (port.speed.and_then(|val| PortSpeed::from_kernel(val).map(|sp| sp.to_string())).unwrap_or_default()) }
            td { (vlan_list) }
            td { (native.map(|v| v.to_string()).unwrap_or_default()) }
            td { (port.master_name.unwrap_or("")) }
            td {
                button.secondary
                    onclick=(format!("document.getElementById('dialog-{}').showModal()", port.name))
                    style="padding: 0.25rem 0.5rem"
                {
                    "🖊"
                }
                dialog id=(format!("dialog-{}", port.name)) {
                    article {
                        (edit_dialog_content(
                            port.name,
                            port.is_admin_up(),
                            &port.mtu.to_string(),
                            &vlan_list,
                            &native.map(|vid| vid.to_string()).unwrap_or_default(),
                            &FieldErrors::default(),
                        ))
                    }
                }
            }
        }
    }
}

fn edit_dialog_content(
    name: &str,
    enabled: bool,
    mtu: &str,
    vlans: &str,
    native_vlan: &str,
    errors: &FieldErrors,
) -> Markup {
    html! {
        h3 { "Edit " (name) }
        form id=(format!("editform-{}", name)) {
            fieldset {
                label for="enabled" {
                    input
                        type="checkbox"
                        id="enabled"
                        name="enabled"
                        value="on"
                        role="switch"
                        checked[enabled];
                    "Admin up"
                }
            }

            label for="mtu" {
                "MTU"
                input
                    type="number"
                    id="mtu"
                    name="mtu"
                    value=(mtu)
                    aria-invalid=[errors.mtu.as_ref().map(|_| "true")];
                @if let Some(err) = &errors.mtu {
                    small { (err) }
                }
            }

            label for="vlans" {
                "Allowed VLANs"
                input
                    type="text"
                    id="vlans"
                    name="vlans"
                    value=(vlans)
                    placeholder="e.g. 1-100,200,300-400"
                    aria-invalid=[errors.vlans.as_ref().map(|_| "true")];
                @if let Some(err) = &errors.vlans {
                    small { (err) }
                }
            }

            label for="native_vlan" {
                "Native VLAN"
                input
                    type="number"
                    id="native_vlan"
                    name="native_vlan"
                    value=(native_vlan)
                    aria-invalid=[errors.native_vlan.as_ref().map(|_| "true")];
                @if let Some(err) = &errors.native_vlan {
                    small { (err) }
                }
            }
        }

        footer {
            button.secondary
                onclick="this.closest('dialog').close()"
            { "Cancel" }
            button
                hx-put=(format!("/interfaces/edit/{}", name))
                hx-include=(format!("#editform-{}", name))
                hx-target=(format!("#dialog-{} article", name))
                hx-swap="innerHTML"
                hx-disabled-elt="this, previous button"
            {
                span.htmx-indicator aria-busy="true" {}
                span.htmx-label { "Submit" }
            }
        }
    }
}

#[handler]
pub async fn reconcile(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut manager = switch.lock().await;

    let arena = Bump::new();
    let bridge_id = manager
        .get_link_by_name(&arena, &BridgeConfig::default().name)
        .unwrap()
        .unwrap()
        .index;

    let mut actual_ports = api::ports::read_kernel(&mut manager).unwrap();
    if let Err(e) = api::ports::reconcile_all(&mut manager, bridge_id, &mut [], &mut actual_ports) {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(format!("{e:?}"));
        return;
    }
    res.render(Redirect::other("/interfaces"));
}

#[handler]
pub async fn edit_interface(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut manager = switch.lock().await;

    let port_name: String = match req.param("name") {
        Some(n) => n,
        None => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render("missing path param: name");
            return;
        }
    };

    let form = match req.extract::<EditForm>(depot).await {
        Ok(f) => f,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(format!("invalid form: {e}"));
            return;
        }
    };

    let validated = match validate_edit(&form) {
        Ok(v) => v,
        Err(errors) => {
            res.render(Fragment(edit_dialog_content(
                &port_name,
                form.enabled == "on",
                &form.mtu,
                &form.vlans,
                &form.native_vlan,
                &errors,
            )));
            return;
        }
    };

    let mut actual_ports = match api::ports::read_kernel(&mut manager) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(format!("read kernel: {e}"));
            return;
        }
    };

    let actual = match actual_ports.iter_mut().find(|p| p.name == port_name) {
        Some(a) => a,
        None => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(format!("port not found: {port_name}"));
            return;
        }
    };

    let mut desired = PortConfig {
        name: actual.name.clone(),
        description: String::new(),
        admin_up: validated.enabled,
        mtu: validated.mtu as u32,
        speed: actual.speed.unwrap_or(PortSpeed::Auto),
        fec: actual.fec.unwrap_or(PortFec::Auto),
        allowed_vlans: validated.vlans,
        native_vlan: validated.native_vlan,
        controller: actual.controller,
        breakout: actual.breakout,
    };

    let plan = api::ports::plan_port(&mut desired, actual);
    tracing::info!(%plan);

    if let Err(e) = api::ports::apply_plan(&mut manager, &plan) {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(format!("apply: {e}"));
        return;
    }

    let arena = Bump::new();
    let port = match manager.get_full_interface_by_name(&arena, &port_name) {
        Ok(Some(p)) => p,
        Ok(None) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(format!("port disappeared after apply: {port_name}"));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(format!("re-read: {e}"));
            return;
        }
    };

    res.headers_mut().insert(
        "HX-Retarget",
        format!("#row-{}", port_name).parse().unwrap(),
    );
    res.headers_mut()
        .insert("HX-Reswap", "outerHTML".parse().unwrap());
    res.headers_mut()
        .insert("HX-Trigger", "closeDialog".parse().unwrap());
    res.render(Fragment(port_row(&port)));
}
