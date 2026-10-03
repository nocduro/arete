pub mod confirm;
pub mod debug;
#[cfg(debug_assertions)]
pub mod debug_panels;
pub mod index;
pub mod interfaces;
pub mod login;
pub mod routes;
pub mod settings;
pub mod stats;
pub mod system_visualization;

use std::convert::Infallible;
use std::sync::Arc;

use futures_util::stream::unfold;
use maud::Markup;
use salvo::Response;
use salvo_extra::sse::{self, SseEvent};
use tokio::sync::watch;

/// Stream one SSE event named `name` per new sample from `rx`, with the
/// body `render` gives; a `None` from `render` sends nothing for that
/// sample. Ends when the client disconnects.
pub(crate) fn sample_events<T, F>(
    res: &mut Response,
    rx: watch::Receiver<Option<Arc<T>>>,
    name: &'static str,
    render: F,
) where
    T: Send + Sync + 'static,
    F: FnMut(Arc<T>) -> Option<Markup> + Send + 'static,
{
    let events = unfold((rx, render), move |(mut rx, mut render)| async move {
        loop {
            if rx.changed().await.is_err() {
                return None;
            }
            let Some(sample) = rx.borrow_and_update().clone() else {
                continue;
            };
            if let Some(body) = render(sample) {
                let event = SseEvent::default().name(name).text(body.into_string());
                return Some((Ok::<_, Infallible>(event), (rx, render)));
            }
        }
    });
    sse::stream(res, events);
}

const DEFAULT_REDIRECT: &str = "/";

/// A local path to redirect to, or `/`. Rejects protocol-relative
/// (`//host`) and absolute (`scheme://`) URLs — open-redirect guard.
pub fn safe_redirect(next: Option<&str>) -> &str {
    match next {
        Some(path) if path.starts_with('/') && !path.starts_with("//") && !path.contains("://") => {
            path
        }
        _ => DEFAULT_REDIRECT,
    }
}
