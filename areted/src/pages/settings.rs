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

use maud::{Markup, html};
use salvo::prelude::*;
use serde::Deserialize;
use sha_crypt::{Sha512Params, sha512_simple};

use crate::config::CommitError;
use crate::config::bootstrap::BootConfig;
use crate::config::system::{SystemConfig, valid_domain, valid_hostname};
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
}

#[derive(Default)]
struct FieldErrors {
    hostname: Option<String>,
    domain: Option<String>,
}

impl FieldErrors {
    fn has_errors(&self) -> bool {
        self.hostname.is_some() || self.domain.is_some()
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
                &FieldErrors::default(),
            ))
        }
        (bootstrap_section(&running.bootstrap))
    };
    res.render(Page::new("Settings", content));
}

fn identity_form(
    hostname: &str,
    domain: &str,
    manages_system: bool,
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

    let errors = validate(&hostname, &domain);
    if errors.has_errors() {
        // 200 with the fragment re-rendered in place: a validation
        // failure is a page state, not a protocol error.
        res.render(Fragment(identity_form(
            &hostname,
            &domain,
            sw.store.manages_system(),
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

    if let Err(e) = sw.store.commit(new_config, &mut sw.kernel) {
        let (status, msg) = match &e {
            CommitError::System { .. } | CommitError::Dataplane { .. } => {
                (StatusCode::BAD_REQUEST, format!("invalid: {e}"))
            }
            CommitError::NotManaged
            | CommitError::SystemNotManaged
            | CommitError::BootstrapChanged => (StatusCode::FORBIDDEN, e.to_string()),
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

    let running = sw.store.running();
    res.headers_mut().insert(
        "HX-Trigger",
        r#"{"showToast":{"message":"settings saved","level":"success"}}"#
            .parse()
            .unwrap(),
    );
    res.render(Fragment(identity_form(
        &running.system.hostname,
        &running.system.domain,
        sw.store.manages_system(),
        &FieldErrors::default(),
    )));
}
