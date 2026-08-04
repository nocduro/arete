use maud::{Markup, html};
use netlink_arena::{Bump, FullInterface};
use salvo::prelude::*;
use serde::Deserialize;

use crate::{
    config::{
        CommitError, Config,
        dataplane::{Controller, DataplaneError, MTU_MAX, MTU_MIN, PortConfig, PortSpeed},
    },
    page::{Fragment, Page},
    state::SharedSwitch,
    util::nat_cmp,
    vlan::{VLAN_MAX, VLAN_MIN, VlanList},
};

#[derive(Debug, Deserialize, Extractible)]
#[salvo(extract(default_source(from = "body")))]
struct EditForm {
    #[serde(default)]
    enabled: String,
    mtu: String,
    #[serde(default)]
    speed: String,
    #[serde(default)]
    vlans: String,
    #[serde(default)]
    native_vlan: String,
    #[serde(default)]
    confirm_required: String,
    #[serde(default)]
    confirm_window: String,
}

#[derive(Default)]
struct FieldErrors {
    mtu: Option<String>,
    speed: Option<String>,
    vlans: Option<String>,
    native_vlan: Option<String>,
    confirm_window: Option<String>,
}

impl FieldErrors {
    fn has_errors(&self) -> bool {
        self.mtu.is_some()
            || self.speed.is_some()
            || self.vlans.is_some()
            || self.native_vlan.is_some()
            || self.confirm_window.is_some()
    }
}

#[derive(Debug)]
struct ValidatedEdit {
    enabled: bool,
    mtu: u32,
    speed: PortSpeed,
    vlans: VlanList,
    native_vlan: Option<u16>,
}

fn validate_edit(form: &EditForm) -> Result<ValidatedEdit, FieldErrors> {
    let mut errors = FieldErrors::default();

    let enabled = form.enabled == "on";

    let mtu = match form.mtu.parse::<u32>() {
        Ok(v) if (MTU_MIN..=MTU_MAX).contains(&v) => Some(v),
        Ok(_) => {
            errors.mtu = Some(format!("MTU must be between {MTU_MIN} and {MTU_MAX}"));
            None
        }
        Err(_) => {
            errors.mtu = Some("invalid MTU value".into());
            None
        }
    };

    let speed = if form.speed.is_empty() {
        Some(PortSpeed::Auto)
    } else {
        match form.speed.parse::<PortSpeed>() {
            Ok(s) => Some(s),
            Err(()) => {
                errors.speed = Some("invalid speed".into());
                None
            }
        }
    };

    let vlans = match form.vlans.parse::<VlanList>() {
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
            speed: speed.unwrap(),
            vlans: vlans.unwrap(),
            native_vlan,
        })
    }
}

#[handler]
pub async fn interfaces(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut sw = switch.lock().await;
    let start = std::time::Instant::now();

    let arena = Bump::new();
    let ifaces = match sw.kernel.manager.dump_interfaces(&arena) {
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
        // Failure states an operator must not have to grep logs for:
        // both mean "what you see running is not what survives".
        @if sw.store.needs_reapply() {
            mark { "A rollback failed: the switch may not match the running config. Editing any port (or Reconcile all on the debug page) re-applies it." }
        }
        @if sw.store.unsaved() {
            mark { "The running config is not saved to disk and will be lost on reboot. Re-submit your last edit to retry the save." }
        }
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
                    (port_row(port, sw.store.running().dataplane.ports.iter().find(|c| c.name == port.name)))
                }
            }
        }

        // Close open dialogs when the server signals a successful edit
        script { "document.addEventListener('closeDialog', () => document.querySelectorAll('dialog[open]').forEach(d => d.close()));" }
    };
    res.render(Page::new("Interfaces", content).with_banner(super::confirm::page_banner(depot)));
}

/// Speed column: "Auto" (negotiating, no link), "Auto (25G)" (negotiated),
/// or "25G" (forced). Link state lives in the State column.
fn speed_cell(port: &FullInterface, cfg: Option<&PortConfig>) -> String {
    // No ethtool link modes and no config entry: nothing to say.
    if port.autoneg.is_none() && cfg.is_none() {
        return String::new();
    }
    let oper = port.speed.and_then(PortSpeed::from_kernel);
    match (configured_speed(port, cfg), oper) {
        (PortSpeed::Auto, Some(oper)) => format!("Auto ({oper})"),
        (PortSpeed::Auto, None) => "Auto".to_string(),
        (forced, _) => forced.to_string(),
    }
}

/// The speed to preselect in the edit dialog: the desired config when the
/// port has one, otherwise a best-effort read of the kernel state (a
/// forced speed on a down link reads as unknown → Auto).
fn configured_speed(port: &FullInterface, cfg: Option<&PortConfig>) -> PortSpeed {
    if let Some(cfg) = cfg {
        return cfg.speed;
    }
    PortSpeed::infer(port.autoneg, port.advertised_speeds, port.speed).unwrap_or(PortSpeed::Auto)
}

/// Selectable speeds: Auto plus everything the hardware reports.
fn speed_options(port: &FullInterface) -> Vec<PortSpeed> {
    std::iter::once(PortSpeed::Auto)
        .chain(
            port.supported_speeds
                .iter()
                .filter_map(|&mbps| PortSpeed::from_kernel(mbps)),
        )
        .collect()
}

fn port_row(port: &FullInterface, cfg: Option<&PortConfig>) -> Markup {
    let native = port.vlans.iter().find(|v| v.is_pvid()).map(|v| v.vid);
    let vlan_list = port
        .vlans
        .iter()
        .map(|v| v.vid)
        .collect::<VlanList>()
        .to_string();
    html! {
        tr id=(format!("row-{}", port.name)) {
            td { (port.name) }
            td { @if port.is_admin_up() { "enabled" } @else { "disabled" } }
            td { (port.oper_state) }
            td { (port.mtu) }
            td { (speed_cell(port, cfg)) }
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
                            &configured_speed(port, cfg).to_string(),
                            &speed_options(port),
                            &vlan_list,
                            &native.map(|vid| vid.to_string()).unwrap_or_default(),
                            false,
                            "",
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
    speed: &str,
    speed_options: &[PortSpeed],
    vlans: &str,
    native_vlan: &str,
    confirm_checked: bool,
    confirm_window: &str,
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

            label for="speed" {
                "Speed"
                select
                    id="speed"
                    name="speed"
                    aria-invalid=[errors.speed.as_ref().map(|_| "true")]
                {
                    @for option in speed_options {
                        @let value = option.to_string();
                        option value=(value) selected[value == speed] { (value) }
                    }
                }
                @if let Some(err) = &errors.speed {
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

            // A port edit can sever in-band management, so the same
            // opt-in as the management form — just defaulted off.
            (super::confirm::confirm_controls(
                confirm_checked,
                confirm_window,
                errors.confirm_window.as_deref(),
            ))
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
pub async fn edit_interface(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut guard = switch.lock().await;
    let sw = &mut *guard;

    if !sw.store.manages_dataplane() {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(DataplaneError::ManagementDisabled.to_string());
        return;
    }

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

    let (validated, window) = match (
        validate_edit(&form),
        super::confirm::parse_window(&form.confirm_window),
    ) {
        (Ok(v), Ok(window)) => (v, window),
        (validated, window) => {
            let mut errors = validated.err().unwrap_or_default();
            errors.confirm_window = window.err();
            // Re-read the port for the speed options; on failure fall back
            // to just the submitted value so the form stays usable.
            let arena = Bump::new();
            let speed_opts = match sw
                .kernel
                .manager
                .get_full_interface_by_name(&arena, &port_name)
            {
                Ok(Some(port)) => speed_options(&port),
                _ => form
                    .speed
                    .parse::<PortSpeed>()
                    .map(|s| vec![s])
                    .unwrap_or_else(|()| vec![PortSpeed::Auto]),
            };
            res.render(Fragment(edit_dialog_content(
                &port_name,
                form.enabled == "on",
                &form.mtu,
                &form.speed,
                &speed_opts,
                &form.vlans,
                &form.native_vlan,
                !form.confirm_required.is_empty(),
                &form.confirm_window,
                &errors,
            )));
            return;
        }
    };

    // The URL names the port; prove it exists before it enters the
    // config. The reconcile skips configured-but-missing ports (they're
    // usually transient), so without this check a port that vanished
    // between page render and submit — a breakout change, a pulled
    // module — would be committed and persisted as a phantom entry.
    {
        let arena = Bump::new();
        match sw
            .kernel
            .manager
            .get_full_interface_by_name(&arena, &port_name)
        {
            Ok(Some(_)) => {}
            Ok(None) => {
                res.status_code(StatusCode::NOT_FOUND);
                res.render(format!("no such port: {port_name}"));
                return;
            }
            Err(e) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(format!("netlink read: {e}"));
                return;
            }
        }
    }

    // Edit the desired config, not the kernel — commit below applies it
    // and persists on success. The candidate is the whole config; commit
    // sees only the dataplane section changed and leaves the system
    // section alone.
    let mut new_config: Config = sw.store.running().clone();
    let dp = &mut new_config.dataplane;
    let port = match dp.ports.iter_mut().find(|p| p.name == port_name) {
        Some(port) => port,
        None => {
            let bridge = crate::config::BRIDGE_NAME.to_string();
            dp.ports.push(PortConfig {
                name: port_name.clone(),
                controller: Some(Controller::Bridge(bridge)),
                ..PortConfig::default()
            });
            dp.ports.last_mut().unwrap()
        }
    };
    port.admin_up = validated.enabled;
    port.mtu = validated.mtu;
    port.speed = validated.speed;
    port.allowed_vlans = validated.vlans;
    port.native_vlan = validated.native_vlan;

    let result = if form.confirm_required.is_empty() {
        sw.store.commit(new_config, &mut sw.kernel).map(|()| None)
    } else {
        sw.store
            .commit_confirmed(new_config, window, None, &mut sw.kernel)
            .map(|p| Some((p.id().clone(), p.deadline())))
    };
    let armed = match result {
        Ok(armed) => armed,
        // Four very different outcomes hide behind one error type; the
        // operator needs to know which happened, not just that one did.
        Err(e) => {
            let (status, msg) = match &e {
                // Rejected up front: nothing was applied or written.
                CommitError::System { .. }
                | CommitError::Dataplane { .. }
                | CommitError::Cross { .. } => (StatusCode::BAD_REQUEST, format!("invalid: {e}")),
                CommitError::NotManaged | CommitError::BootstrapChanged => {
                    (StatusCode::FORBIDDEN, e.to_string())
                }
                // Also rejected up front: another change is mid-window.
                CommitError::ConfirmPending { .. } => (StatusCode::CONFLICT, e.to_string()),
                // Applied and live, only the save failed — the opposite of
                // "nothing happened", which is what a bare 500 reads as.
                CommitError::Persist { .. } => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!(
                        "applied, but saving failed — the change is live now and will be LOST on reboot; re-submit to retry the save: {e}"
                    ),
                ),
                CommitError::RolledBack { .. } | CommitError::RollbackFailed { .. } => {
                    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                }
            };
            res.status_code(status);
            res.render(msg);
            return;
        }
    };

    let arena = Bump::new();
    let port = match sw
        .kernel
        .manager
        .get_full_interface_by_name(&arena, &port_name)
    {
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
    let trigger = if armed.is_some() {
        let msg = format!(
            "applied — confirm within {} s or the port reverts",
            window.as_secs()
        );
        serde_json::json!({
            "closeDialog": {},
            "showToast": { "message": msg, "level": "success" },
            "pendingChanged": {}
        })
        .to_string()
    } else {
        "closeDialog".to_string()
    };
    res.headers_mut()
        .insert("HX-Trigger", trigger.parse().unwrap());
    let cfg = sw
        .store
        .running()
        .dataplane
        .ports
        .iter()
        .find(|c| c.name == port_name);
    res.render(Fragment(port_row(&port, cfg)));

    drop(guard);
    if let Some((id, deadline)) = armed {
        super::confirm::spawn_revert_timer(switch, id, deadline);
    }
}
