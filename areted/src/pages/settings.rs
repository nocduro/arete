//! /settings: the box's identity and credentials.
//!
//! The first config-mutating page outside /interfaces; the handler
//! follows the same shape as `edit_interface` — extract, accumulate
//! field errors, re-render the fragment at 200 on validation failure,
//! clone `running()`, `commit()`, map `CommitError` to a status.
//!
//! Bootstrap settings are shown read-only: they were consumed at
//! startup and commit refuses changes to them, so the page says how to
//! change them (edit the file, restart) instead of pretending a form
//! could.

use std::net::{IpAddr, Ipv4Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use itertools::Itertools;
use maud::{Markup, html};
use salvo::prelude::*;
use serde::Deserialize;
use sha_crypt::{Sha512Params, sha512_simple};

use crate::config::CommitError;
use crate::config::bootstrap::BootConfig;
use crate::config::system::{
    Addressing, Ipv4Mode, Ipv6Mode, OobIface, SystemConfig, valid_domain, valid_hostname,
};
use crate::page::{Fragment, Page};
use crate::state::SharedSwitch;

#[derive(Debug, Deserialize, Extractible)]
#[salvo(extract(default_source(from = "body")))]
struct SettingsForm {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    root_password: String,
    #[serde(default)]
    confirm_required: String,
    #[serde(default)]
    confirm_window: String,
}

#[derive(Default)]
struct FieldErrors {
    hostname: Option<String>,
    domain: Option<String>,
    confirm_window: Option<String>,
}

impl FieldErrors {
    fn has_errors(&self) -> bool {
        self.hostname.is_some() || self.domain.is_some() || self.confirm_window.is_some()
    }
}

/// Field-level checks, using the exact predicates `validate()` uses at
/// commit, so the form can't accept what the store would refuse.
fn validate(hostname: &str, domain: &str) -> FieldErrors {
    let mut errors = FieldErrors::default();
    if !valid_hostname(hostname) {
        errors.hostname = Some(
            "must be a single DNS label: 1-63 characters of a-z, 0-9 and -, \
             not starting or ending with -"
                .into(),
        );
    }
    if !valid_domain(domain) {
        errors.domain = Some("must be a DNS domain like example.net, or empty for none".into());
    }
    errors
}

#[handler]
pub async fn settings(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let sw = switch.lock().await;
    let running = sw.store.running();

    let content = html! {
        h2 { "Settings" }
        // The same two failure banners /interfaces shows: both mean
        // "what you see running is not what survives".
        @if sw.store.needs_reapply() {
            mark { "A rollback failed: the switch may not match the running config. Committing any change (or Reconcile all on the debug page) re-applies it." }
        }
        @if sw.store.unsaved() {
            mark { "The running config is not saved to disk and will be lost on reboot. Re-submit your last edit to retry the save." }
        }
        article id="identity" {
            (identity_form(
                &running.system.hostname,
                &running.system.domain,
                sw.store.manages_system(),
                false,
                "",
                &FieldErrors::default(),
            ))
        }
        article id="management" {
            (management_form(
                &MgmtValues::from_config(running.system.management.oob.as_ref()),
                !running.system.management.is_empty(),
                sw.store.manages_system(),
                &MgmtErrors::default(),
            ))
        }
        (bootstrap_section(&running.bootstrap))
    };
    res.render(Page::new("Settings", content).with_banner(super::confirm::page_banner(depot)));
}

fn identity_form(
    hostname: &str,
    domain: &str,
    manages_system: bool,
    confirm_checked: bool,
    confirm_window: &str,
    errors: &FieldErrors,
) -> Markup {
    let fqdn = SystemConfig {
        hostname: hostname.to_string(),
        domain: domain.to_string(),
        ..SystemConfig::default()
    }
    .fqdn();
    html! {
        h3 { "Identity" }
        form id="settings-form" {
            label for="hostname" {
                "Hostname"
                input
                    type="text"
                    id="hostname"
                    name="hostname"
                    value=(hostname)
                    aria-invalid=[errors.hostname.as_ref().map(|_| "true")];
                @if let Some(err) = &errors.hostname {
                    small { (err) }
                }
            }

            label for="domain" {
                "Domain"
                input
                    type="text"
                    id="domain"
                    name="domain"
                    value=(domain)
                    placeholder="empty for none"
                    aria-invalid=[errors.domain.as_ref().map(|_| "true")];
                @if let Some(err) = &errors.domain {
                    small { (err) }
                }
            }

            p { small { "Web identity: " code { (fqdn) } " — used for the TLS certificate and as the mDNS name (" code { (hostname) ".local" } ")." } }

            label for="root_password" {
                "Root password"
                input
                    type="password"
                    id="root_password"
                    name="root_password"
                    autocomplete="new-password"
                    placeholder="unchanged"
                    disabled[!manages_system];
                @if manages_system {
                    small { "Sets the OS root account (SSH/console). Leave empty to keep the current password." }
                } @else {
                    small { "Managed only when bootstrap.manage_system is on; this box's /etc is not areted's to write." }
                }
            }

            (super::confirm::confirm_controls(
                confirm_checked,
                confirm_window,
                errors.confirm_window.as_deref(),
            ))
        }

        button
            hx-put="/settings"
            hx-include="#settings-form"
            hx-target="#identity"
            hx-swap="innerHTML"
            hx-disabled-elt="this"
        {
            span.htmx-indicator aria-busy="true" {}
            span.htmx-label { "Save" }
        }
    }
}

fn bootstrap_section(boot: &BootConfig) -> Markup {
    let on_off = |b: bool| if b { "on" } else { "off" };
    html! {
        h3 { "Bootstrap" }
        p { small {
            "Consumed once at startup and read-only while the daemon runs — edit "
            code { "/etc/areted/config.json" }
            " and restart areted to change these."
        } }
        table {
            tbody {
                tr { td { "listen" } td { code { (boot.listen) } " — https :" (boot.https_port) ", http :" (boot.http_port) } }
                tr { td { "certs_dir" } td { code { (boot.certs_dir) } } }
                @if !boot.sans.is_empty() {
                    tr { td { "extra TLS SANs" } td { code { (boot.sans.join(", ")) } } }
                }
                tr { td { "mDNS" } td { (on_off(boot.mdns)) @if boot.mdns { " on " code { (boot.mdns_iface) } } } }
                tr { td { "manage_dataplane" } td { (on_off(boot.manage_dataplane)) } }
                tr { td { "manage_system" } td { (on_off(boot.manage_system)) } }
                tr { td { "manage_sensors" } td { (on_off(boot.manage_sensors)) } }
            }
        }
    }
}

#[handler]
pub async fn edit(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let form = match req.extract::<SettingsForm>(depot).await {
        Ok(f) => f,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(format!("bad form: {e}"));
            return;
        }
    };
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut guard = switch.lock().await;
    let sw = &mut *guard;

    // Hostnames and domains are case-insensitive; store the canonical
    // lowercase so config.json, mDNS, and the TLS SANs all agree.
    let hostname = form.hostname.trim().to_ascii_lowercase();
    let domain = form.domain.trim().to_ascii_lowercase();

    let mut errors = validate(&hostname, &domain);
    let window = match super::confirm::parse_window(&form.confirm_window) {
        Ok(window) => window,
        Err(e) => {
            errors.confirm_window = Some(e);
            std::time::Duration::ZERO
        }
    };
    if errors.has_errors() {
        // 200 with the fragment re-rendered in place: a validation
        // failure is a page state, not a protocol error.
        res.render(Fragment(identity_form(
            &hostname,
            &domain,
            sw.store.manages_system(),
            !form.confirm_required.is_empty(),
            &form.confirm_window,
            &errors,
        )));
        return;
    }

    let mut new_config = sw.store.running().clone();
    new_config.system.hostname = hostname;
    new_config.system.domain = domain;
    if !form.root_password.is_empty() {
        // Default cost (5000 rounds), same as passwd(1) produces.
        match sha512_simple(&form.root_password, &Sha512Params::default()) {
            Ok(hash) => new_config.system.root_password_hash = Some(hash),
            Err(e) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(format!("hashing failed: {e:?}"));
                return;
            }
        }
    }

    let result = if form.confirm_required.is_empty() {
        sw.store.commit(new_config, &mut sw.kernel).map(|()| None)
    } else {
        sw.store
            .commit_confirmed(new_config, window, None, &mut sw.kernel)
            .map(|p| Some((p.id().clone(), p.deadline())))
    };
    let armed = match result {
        Ok(armed) => armed,
        Err(e) => {
            let (status, msg) = match &e {
                CommitError::System { .. }
                | CommitError::Dataplane { .. }
                | CommitError::Cross { .. } => (StatusCode::BAD_REQUEST, format!("invalid: {e}")),
                CommitError::NotManaged | CommitError::BootstrapChanged => {
                    (StatusCode::FORBIDDEN, e.to_string())
                }
                // Also rejected up front: another change is mid-window.
                CommitError::ConfirmPending { .. } => (StatusCode::CONFLICT, e.to_string()),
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

    let trigger = if armed.is_some() {
        let msg = format!(
            "applied — confirm within {} s or the settings revert",
            window.as_secs()
        );
        serde_json::json!({ "showToast": { "message": msg, "level": "success" }, "pendingChanged": {} })
    } else {
        serde_json::json!({ "showToast": { "message": "settings saved", "level": "success" } })
    };
    res.headers_mut()
        .insert("HX-Trigger", trigger.to_string().parse().unwrap());

    let running = sw.store.running();
    res.render(Fragment(identity_form(
        &running.system.hostname,
        &running.system.domain,
        sw.store.manages_system(),
        false,
        "",
        &FieldErrors::default(),
    )));

    drop(guard);
    if let Some((id, deadline)) = armed {
        super::confirm::spawn_revert_timer(switch, id, deadline);
    }
}

/// The management form's raw values — kept as strings so a failed
/// validation re-renders exactly what was typed.
#[derive(Debug, Default, Deserialize, Extractible)]
#[salvo(extract(default_source(from = "body")))]
struct MgmtValues {
    #[serde(default)]
    name: String,
    #[serde(default)]
    ipv4_mode: String,
    #[serde(default)]
    ipv4_address: String,
    #[serde(default)]
    ipv4_gateway: String,
    #[serde(default)]
    ipv6_mode: String,
    #[serde(default)]
    ipv6_address: String,
    #[serde(default)]
    dns: String,
    /// Checkbox: present ("on") when the operator wants a confirmation
    /// window. Defaults ON when rendered from config — this form is the
    /// lockout surface commit-confirmed exists for.
    #[serde(default)]
    confirm_required: String,
    #[serde(default)]
    confirm_window: String,
}

impl MgmtValues {
    fn from_config(m: Option<&OobIface>) -> Self {
        // No configured OOB slot renders an *empty* name, not an eth0
        // suggestion: on an in-band-only box a prefilled eth0 form is
        // indistinguishable from a real eth0 entry, and saving it
        // would invent an OOB interface the operator never configured.
        let Some(m) = m else {
            return Self {
                ipv4_mode: "dhcp".into(),
                ipv6_mode: "slaac".into(),
                confirm_required: "on".into(),
                ..Self::default()
            };
        };
        let (ipv4_mode, ipv4_address, ipv4_gateway) = match &m.addressing.ipv4 {
            Ipv4Mode::Dhcp => ("dhcp", String::new(), String::new()),
            Ipv4Mode::Static { address, gateway } => (
                "static",
                address.to_string(),
                gateway.map(|g| g.to_string()).unwrap_or_default(),
            ),
            Ipv4Mode::None => ("none", String::new(), String::new()),
        };
        let (ipv6_mode, ipv6_address) = match &m.addressing.ipv6 {
            Ipv6Mode::Slaac => ("slaac", String::new()),
            Ipv6Mode::Static { address } => ("static", address.to_string()),
            Ipv6Mode::None => ("none", String::new()),
        };
        Self {
            name: m.name.clone(),
            ipv4_mode: ipv4_mode.into(),
            ipv4_address,
            ipv4_gateway,
            ipv6_mode: ipv6_mode.into(),
            ipv6_address,
            dns: m.addressing.dns.iter().join(" "),
            confirm_required: "on".into(),
            confirm_window: String::new(),
        }
    }
}

#[derive(Debug, Default)]
struct MgmtErrors {
    name: Option<String>,
    ipv4_address: Option<String>,
    ipv4_gateway: Option<String>,
    ipv6_address: Option<String>,
    dns: Option<String>,
    confirm_window: Option<String>,
}

impl MgmtErrors {
    fn has_errors(&self) -> bool {
        self.name.is_some()
            || self.ipv4_address.is_some()
            || self.ipv4_gateway.is_some()
            || self.ipv6_address.is_some()
            || self.dns.is_some()
            || self.confirm_window.is_some()
    }
}

/// Build the typed OOB entry, accumulating field errors the same way
/// the interfaces edit does. Address fields are only consulted (and
/// only error) when their mode is Static. An empty interface name is
/// `Ok(None)`: no OOB slot — the one way the form can clear it.
// Boxed error: the accumulated field errors are ~6 pointers wide, and
// clippy rightly objects to every Ok paying for them inline.
fn build_management(v: &MgmtValues) -> Result<Option<OobIface>, Box<MgmtErrors>> {
    let mut errors = MgmtErrors::default();

    let name = v.name.trim().to_string();
    if name.is_empty() {
        return Ok(None);
    }
    if !crate::util::valid_ifname(&name) {
        errors.name = Some("must be an interface name like eth0 (1-15 characters)".into());
    } else if name == crate::config::BRIDGE_NAME
        || crate::config::system::parse_inband_link_name(&name).is_some()
    {
        // The same reservation validate() enforces at commit, surfaced
        // as a field error instead of a generic 400.
        errors.name =
            Some("reserved for in-band management (the bridge and its vlan links)".into());
    }

    let ipv4 = match v.ipv4_mode.as_str() {
        "static" => {
            let address = v
                .ipv4_address
                .trim()
                .parse::<Ipv4Net>()
                .ok()
                .filter(|a| a.prefix_len() >= 1);
            if address.is_none() {
                errors.ipv4_address = Some("must be address/prefix like 192.168.0.240/24".into());
            }
            let gateway = match v.ipv4_gateway.trim() {
                "" => None,
                gw => match gw.parse::<Ipv4Addr>() {
                    Ok(gw) => Some(gw),
                    Err(_) => {
                        errors.ipv4_gateway = Some("must be an IPv4 address".into());
                        None
                    }
                },
            };
            address.map(|address| Ipv4Mode::Static { address, gateway })
        }
        "none" => Some(Ipv4Mode::None),
        _ => Some(Ipv4Mode::Dhcp),
    };

    let ipv6 = match v.ipv6_mode.as_str() {
        "static" => {
            let address = v
                .ipv6_address
                .trim()
                .parse::<Ipv6Net>()
                .ok()
                .filter(|a| a.prefix_len() >= 1);
            if address.is_none() {
                errors.ipv6_address = Some("must be address/prefix like 2001:db8::2/64".into());
            }
            address.map(|address| Ipv6Mode::Static { address })
        }
        "none" => Some(Ipv6Mode::None),
        _ => Some(Ipv6Mode::Slaac),
    };

    let mut dns = Vec::new();
    for word in v.dns.replace(',', " ").split_whitespace() {
        match word.parse::<IpAddr>() {
            Ok(server) => dns.push(server),
            Err(_) => {
                errors.dns = Some(format!("{word:?} is not an IP address"));
            }
        }
    }

    if errors.has_errors() {
        Err(Box::new(errors))
    } else {
        Ok(Some(OobIface {
            name,
            addressing: Addressing {
                ipv4: ipv4.unwrap(),
                ipv6: ipv6.unwrap(),
                dns,
            },
        }))
    }
}

fn management_form(
    v: &MgmtValues,
    owned: bool,
    manages_system: bool,
    errors: &MgmtErrors,
) -> Markup {
    html! {
        h3 { "Management addressing" }
        @if !owned {
            p { small { "Not yet managed by areted — the seeded or shipped " code { "dhcpcd.conf" } " governs. Saving takes ownership." } }
        }
        @if !manages_system {
            p { small { "manage_system is off on this box: changes are saved to config.json but /etc is not touched." } }
        }
        form id="mgmt-form" {
            label for="mgmt_name" {
                "Interface"
                input
                    type="text"
                    id="mgmt_name"
                    name="name"
                    value=(v.name)
                    placeholder="eth0 — empty for no OOB interface"
                    aria-invalid=[errors.name.as_ref().map(|_| "true")];
                @if let Some(err) = &errors.name {
                    small { (err) }
                }
            }

            label for="ipv4_mode" {
                "IPv4"
                select id="ipv4_mode" name="ipv4_mode" {
                    option value="dhcp" selected[v.ipv4_mode == "dhcp"] { "DHCP" }
                    option value="static" selected[v.ipv4_mode == "static"] { "Static" }
                    option value="none" selected[v.ipv4_mode == "none"] { "Disabled" }
                }
            }
            label for="ipv4_address" {
                "IPv4 address/prefix"
                input
                    type="text"
                    id="ipv4_address"
                    name="ipv4_address"
                    value=(v.ipv4_address)
                    placeholder="192.168.0.240/24 (Static only)"
                    aria-invalid=[errors.ipv4_address.as_ref().map(|_| "true")];
                @if let Some(err) = &errors.ipv4_address {
                    small { (err) }
                }
            }
            label for="ipv4_gateway" {
                "IPv4 gateway"
                input
                    type="text"
                    id="ipv4_gateway"
                    name="ipv4_gateway"
                    value=(v.ipv4_gateway)
                    placeholder="192.168.0.1 (Static only, optional)"
                    aria-invalid=[errors.ipv4_gateway.as_ref().map(|_| "true")];
                @if let Some(err) = &errors.ipv4_gateway {
                    small { (err) }
                }
            }

            label for="ipv6_mode" {
                "IPv6"
                select id="ipv6_mode" name="ipv6_mode" {
                    option value="slaac" selected[v.ipv6_mode == "slaac"] { "SLAAC" }
                    option value="static" selected[v.ipv6_mode == "static"] { "Static" }
                    option value="none" selected[v.ipv6_mode == "none"] { "Disabled" }
                }
            }
            label for="ipv6_address" {
                "IPv6 address/prefix"
                input
                    type="text"
                    id="ipv6_address"
                    name="ipv6_address"
                    value=(v.ipv6_address)
                    placeholder="2001:db8::2/64 (Static only; default route comes from RA)"
                    aria-invalid=[errors.ipv6_address.as_ref().map(|_| "true")];
                @if let Some(err) = &errors.ipv6_address {
                    small { (err) }
                }
            }

            label for="dns" {
                "DNS servers"
                input
                    type="text"
                    id="dns"
                    name="dns"
                    value=(v.dns)
                    placeholder="10.0.0.53 2001:db8::53 — overrides lease/RA DNS"
                    aria-invalid=[errors.dns.as_ref().map(|_| "true")];
                @if let Some(err) = &errors.dns {
                    small { (err) }
                }
            }

            (super::confirm::confirm_controls(
                !v.confirm_required.is_empty(),
                &v.confirm_window,
                errors.confirm_window.as_deref(),
            ))
        }

        p { small { "Applying reconfigures the management interface — allow ~10 seconds. If the address changes, reconnect at the new one." } }
        button
            hx-put="/settings/management"
            hx-include="#mgmt-form"
            hx-target="#management"
            hx-swap="innerHTML"
            hx-disabled-elt="this"
        {
            span.htmx-indicator aria-busy="true" {}
            span.htmx-label { "Save addressing" }
        }
    }
}

#[handler]
pub async fn edit_management(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let values = match req.extract::<MgmtValues>(depot).await {
        Ok(v) => v,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(format!("bad form: {e}"));
            return;
        }
    };
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut guard = switch.lock().await;
    let sw = &mut *guard;
    let owned = !sw.store.running().system.management.is_empty();

    let (entry, window) = match (
        build_management(&values),
        super::confirm::parse_window(&values.confirm_window),
    ) {
        (Ok(entry), Ok(window)) => (entry, window),
        (entry, window) => {
            let mut errors = entry.err().map(|b| *b).unwrap_or_default();
            errors.confirm_window = window.err();
            res.render(Fragment(management_form(
                &values,
                owned,
                sw.store.manages_system(),
                &errors,
            )));
            return;
        }
    };

    // The form edits the OOB slot only; a configured in-band slot is a
    // separate field and rides along untouched. An empty name clears
    // the slot.
    let mut new_config = sw.store.running().clone();
    new_config.system.management.oob = entry;

    // With confirmation requested the commit arms a revert window
    // instead of saving; the timer spawned below is what enforces it.
    let result = if values.confirm_required.is_empty() {
        sw.store.commit(new_config, &mut sw.kernel).map(|()| None)
    } else {
        sw.store
            .commit_confirmed(new_config, window, None, &mut sw.kernel)
            .map(|p| Some((p.id().clone(), p.deadline())))
    };
    let armed = match result {
        Ok(armed) => armed,
        Err(e) => {
            let (status, msg) = match &e {
                CommitError::System { .. }
                | CommitError::Dataplane { .. }
                | CommitError::Cross { .. } => (StatusCode::BAD_REQUEST, format!("invalid: {e}")),
                CommitError::NotManaged | CommitError::BootstrapChanged => {
                    (StatusCode::FORBIDDEN, e.to_string())
                }
                // Also rejected up front: another change is mid-window.
                CommitError::ConfirmPending { .. } => (StatusCode::CONFLICT, e.to_string()),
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

    let toast = if armed.is_some() {
        format!(
            "applied — confirm within {} s or the addressing reverts; the interface reconfigures for a few seconds",
            window.as_secs()
        )
    } else {
        "management addressing saved — the interface reconfigures for a few seconds".into()
    };
    // pendingChanged makes the banner slot repopulate without a page
    // reload; only meaningful when a window was armed.
    let trigger = if armed.is_some() {
        serde_json::json!({ "showToast": { "message": toast, "level": "success" }, "pendingChanged": {} })
    } else {
        serde_json::json!({ "showToast": { "message": toast, "level": "success" } })
    };
    res.headers_mut()
        .insert("HX-Trigger", trigger.to_string().parse().unwrap());

    let running = sw.store.running();
    res.render(Fragment(management_form(
        &MgmtValues::from_config(running.system.management.oob.as_ref()),
        !running.system.management.is_empty(),
        sw.store.manages_system(),
        &MgmtErrors::default(),
    )));

    drop(guard);
    if let Some((id, deadline)) = armed {
        super::confirm::spawn_revert_timer(switch, id, deadline);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(name: &str) -> MgmtValues {
        MgmtValues {
            name: name.into(),
            ipv4_mode: "dhcp".into(),
            ipv6_mode: "slaac".into(),
            ..MgmtValues::default()
        }
    }

    #[test]
    fn build_management_parses_the_static_matrix() {
        let mut v = values("eth0");
        v.ipv4_mode = "static".into();
        v.ipv4_address = "10.0.0.2/24".into();
        v.ipv4_gateway = "10.0.0.1".into();
        v.ipv6_mode = "static".into();
        v.ipv6_address = "2001:db8::2/64".into();
        v.dns = "10.0.0.53, 2001:db8::53".into();

        let m = build_management(&v).unwrap().unwrap();
        assert_eq!(m.name, "eth0");
        assert_eq!(
            m.addressing.ipv4,
            Ipv4Mode::Static {
                address: "10.0.0.2/24".parse().unwrap(),
                gateway: Some("10.0.0.1".parse().unwrap()),
            }
        );
        assert_eq!(
            m.addressing.ipv6,
            Ipv6Mode::Static {
                address: "2001:db8::2/64".parse().unwrap()
            }
        );
        assert_eq!(m.addressing.dns.len(), 2);
    }

    #[test]
    fn build_management_collects_field_errors() {
        let mut v = values("not a name");
        v.ipv4_mode = "static".into();
        v.ipv4_address = "10.0.0.2".into(); // missing /prefix
        v.dns = "10.0.0.53 nonsense".into();

        let errors = build_management(&v).unwrap_err();
        assert!(errors.name.is_some());
        assert!(errors.ipv4_address.is_some());
        assert!(errors.dns.is_some());
    }

    /// A round trip through the form values loses nothing the form
    /// edits — the shape the PUT handler relies on when it re-renders
    /// from the committed config.
    #[test]
    fn form_values_round_trip() {
        let mut v = values("eth1");
        v.ipv4_mode = "static".into();
        v.ipv4_address = "10.0.0.2/24".into();
        v.dns = "10.0.0.53".into();

        let built = build_management(&v).unwrap().unwrap();
        let rendered = MgmtValues::from_config(Some(&built));
        assert_eq!(rendered.name, "eth1");
        assert_eq!(rendered.ipv4_mode, "static");
        assert_eq!(rendered.ipv4_address, "10.0.0.2/24");
        assert_eq!(rendered.dns, "10.0.0.53");
    }

    /// An empty interface name is the form's way to say "no OOB slot"
    /// — the only path that can clear it — and the way an in-band-only
    /// box renders: nothing prefilled, so saving the form as shown
    /// can't invent an eth0 entry.
    #[test]
    fn empty_name_clears_the_oob_slot() {
        let mut v = values("");
        // Whatever is in the addressing fields is moot with no
        // interface to put it on.
        v.ipv4_address = "garbage".into();
        assert_eq!(build_management(&v).unwrap(), None);

        let rendered = MgmtValues::from_config(None);
        assert_eq!(rendered.name, "");
        assert_eq!(rendered.ipv4_mode, "dhcp");
    }

    /// The same reservation validate() enforces at commit, surfaced as
    /// a field error the operator can read instead of a generic 400
    /// (htmx swallows non-2xx bodies).
    #[test]
    fn reserved_inband_names_are_field_errors() {
        for reserved in ["bridge", "bridge.40"] {
            let errors = build_management(&values(reserved)).unwrap_err();
            assert!(errors.name.is_some(), "{reserved} must be rejected");
        }
    }
}
