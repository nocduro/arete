//! Commit-confirmed: the site-wide pending banner, the Confirm/Cancel
//! actions, and the expiry timer.
//!
//! The banner renders on every page from the lock-free
//! [`PendingReader`] snapshot — a pending window is exactly the moment
//! the operator may be reconnecting from a new address, so whatever
//! page they land on must show it. The countdown is client-side
//! cosmetics; the authoritative deadline lives in the store and the
//! timer spawned next to it.

use maud::{Markup, html};
use salvo::prelude::*;
use serde::Deserialize;

use crate::config::{CommitId, ConfirmError, RevertError};
use crate::page::Fragment;
use crate::state::{PendingReader, PendingView, SharedSwitch};

/// The banner slot for the current pending state — empty when idle.
/// Lock-free: reads the published view, never the switch mutex.
pub fn page_banner(depot: &Depot) -> Markup {
    let pending = depot.obtain::<PendingReader>().unwrap().load();
    banner_markup(pending.as_ref().as_ref())
}

fn banner_markup(pending: Option<&PendingView>) -> Markup {
    let Some(p) = pending else {
        return html! {};
    };
    let secs = p
        .deadline
        .saturating_duration_since(std::time::Instant::now())
        .as_secs();
    html! {
        mark {
            "Unconfirmed change — reverts in "
            span id="commit-countdown" data-remaining=(secs) { (secs) }
            " s unless confirmed. A reboot also reverts it. "
            button hx-post="/commit/confirm" hx-vals=(id_vals(&p.id))
                hx-target="#commit-banner" hx-swap="innerHTML" { "Confirm" }
            " "
            button .secondary hx-post="/commit/cancel" hx-vals=(id_vals(&p.id))
                hx-target="#commit-banner" hx-swap="innerHTML" { "Cancel" }
        }
        // Cosmetic countdown; at zero the store's timer has reverted,
        // so a full reload both clears the banner and un-stales every
        // form on the page. htmx executes scripts in swapped fragments,
        // so this runs for the pendingChanged refresh too.
        script {
            (maud::PreEscaped(r#"
            (() => {
                const el = document.getElementById('commit-countdown');
                let n = +el.dataset.remaining;
                const t = setInterval(() => {
                    if (--n <= 0) { clearInterval(t); location.reload(); }
                    else el.textContent = n;
                }, 1000);
            })();
            "#))
        }
    }
}

fn id_vals(id: &CommitId) -> String {
    // The id is store-generated ("web-N") or a validated gNMI id, but
    // encode defensively anyway.
    serde_json::json!({ "id": id.0 }).to_string()
}

#[handler]
pub async fn banner(depot: &mut Depot, res: &mut Response) {
    res.render(Fragment(page_banner(depot)));
}

#[derive(Debug, Deserialize, Extractible)]
#[salvo(extract(default_source(from = "body")))]
struct IdForm {
    #[serde(default)]
    id: String,
}

fn toast(res: &mut Response, message: &str, level: &str) {
    let json = serde_json::json!({ "showToast": { "message": message, "level": level } });
    res.headers_mut()
        .insert("HX-Trigger", json.to_string().parse().unwrap());
}

#[handler]
pub async fn confirm(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let Ok(form) = req.extract::<IdForm>(depot).await else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render("bad form");
        return;
    };
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut guard = switch.lock().await;

    // All outcomes are 200 with a re-rendered banner: htmx swallows
    // non-2xx bodies, and the banner correcting itself is the point.
    match guard.store.confirm(&CommitId(form.id)) {
        Ok(()) => toast(res, "change confirmed and saved", "success"),
        Err(e @ (ConfirmError::NoPending | ConfirmError::WrongId { .. })) => {
            toast(res, &e.to_string(), "error");
        }
        Err(e @ ConfirmError::Persist { .. }) => {
            // Confirmed but not durable — same state and wording as a
            // plain commit whose save failed; the unsaved banner backs
            // this up on the next page load.
            toast(
                res,
                &format!(
                    "confirmed, but saving failed — the change is live now and will \
                     be LOST on reboot; re-submit any edit to retry the save: {e}"
                ),
                "error",
            );
        }
    }
    drop(guard);
    res.render(Fragment(page_banner(depot)));
}

#[handler]
pub async fn cancel(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let Ok(form) = req.extract::<IdForm>(depot).await else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render("bad form");
        return;
    };
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut guard = switch.lock().await;
    let sw = &mut *guard;

    match sw.store.revert(&CommitId(form.id), &mut sw.kernel) {
        Ok(()) => {
            // A full reload: the banner disappears and the reverted
            // values reappear in every form, with no fragment
            // bookkeeping per page.
            res.headers_mut()
                .insert("HX-Refresh", "true".parse().unwrap());
            return;
        }
        Err(e @ (RevertError::NoPending | RevertError::WrongId { .. })) => {
            toast(res, &e.to_string(), "error");
        }
        Err(e @ RevertError::Apply { .. }) => {
            // The window is gone either way; needs_reapply is set and
            // its banner takes over on the next page load.
            toast(
                res,
                &format!("{e}; use Reconcile all on the debug page"),
                "error",
            );
        }
    }
    drop(guard);
    res.render(Fragment(page_banner(depot)));
}

pub const DEFAULT_WINDOW_SECS: u64 = 120;
pub const MIN_WINDOW_SECS: u64 = 5;
pub const MAX_WINDOW_SECS: u64 = 3600;

/// Parse a form's confirm-window field: empty means the default,
/// otherwise whole seconds within the allowed range.
pub fn parse_window(raw: &str) -> Result<std::time::Duration, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(std::time::Duration::from_secs(DEFAULT_WINDOW_SECS));
    }
    match raw.parse::<u64>() {
        Ok(n) if (MIN_WINDOW_SECS..=MAX_WINDOW_SECS).contains(&n) => {
            Ok(std::time::Duration::from_secs(n))
        }
        _ => Err(format!(
            "must be whole seconds, {MIN_WINDOW_SECS}–{MAX_WINDOW_SECS}"
        )),
    }
}

/// The per-form opt-in pair, named uniformly (`confirm_required`,
/// `confirm_window`) so every handler extracts and re-renders the same
/// way. `checked`/`window` are the raw form values so a failed
/// validation re-renders exactly what was typed.
pub fn confirm_controls(checked: bool, window: &str, error: Option<&str>) -> Markup {
    html! {
        fieldset {
            label {
                input type="checkbox" name="confirm_required" checked[checked];
                "Require confirmation — the change reverts automatically unless confirmed"
            }
            label {
                "Confirmation window (seconds)"
                input type="number" name="confirm_window" value=(window)
                    min=(MIN_WINDOW_SECS) max=(MAX_WINDOW_SECS)
                    placeholder=(DEFAULT_WINDOW_SECS)
                    aria-invalid=[error.map(|_| "true")];
                @if let Some(err) = error {
                    small { (err) }
                }
            }
        }
    }
}

/// Auto-revert at `deadline` unless the window was resolved first.
/// Spawned once per armed window; the id check under the lock is the
/// cancellation mechanism, so a timer that lost the race to a confirm,
/// cancel, or (impossible today) a replacement window is a no-op.
pub fn spawn_revert_timer(switch: SharedSwitch, id: CommitId, deadline: std::time::Instant) {
    tokio::spawn(async move {
        tokio::time::sleep_until(deadline.into()).await;
        let mut guard = switch.lock().await;
        let sw = &mut *guard;
        match sw.store.revert(&id, &mut sw.kernel) {
            Ok(()) => tracing::warn!("commit {id} not confirmed in time; reverted"),
            Err(RevertError::NoPending | RevertError::WrongId { .. }) => {}
            Err(e @ RevertError::Apply { .. }) => {
                tracing::error!("auto-revert of {id} failed: {e}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_window_defaults_bounds_and_rejects() {
        assert_eq!(
            parse_window("").unwrap().as_secs(),
            DEFAULT_WINDOW_SECS,
            "empty means default"
        );
        assert_eq!(parse_window(" 300 ").unwrap().as_secs(), 300);
        assert_eq!(parse_window("5").unwrap().as_secs(), MIN_WINDOW_SECS);
        assert_eq!(parse_window("3600").unwrap().as_secs(), MAX_WINDOW_SECS);
        for bad in ["4", "3601", "-1", "1.5", "soon", "120s"] {
            assert!(parse_window(bad).is_err(), "{bad:?} must be rejected");
        }
    }
}
