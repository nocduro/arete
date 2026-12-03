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
use url::{Position, Url};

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

/// Placeholder origin that `next` is resolved against. Only the
/// resolved path and query are kept, so the name never reaches a client.
const REDIRECT_BASE: &str = "https://areted.invalid/";

/// Resolve `next` against our own origin the way a browser would, and
/// return its path and query. Returns `/` if it resolves to another origin.
pub fn safe_redirect(next: Option<&str>) -> String {
    let base = Url::parse(REDIRECT_BASE).expect("REDIRECT_BASE is a valid URL");
    match next.and_then(|n| base.join(n).ok()) {
        Some(url) if url.origin() == base.origin() => {
            url[Position::BeforePath..Position::AfterQuery].to_string()
        }
        _ => DEFAULT_REDIRECT.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::safe_redirect;

    #[test]
    fn local_paths_are_kept() {
        assert_eq!(safe_redirect(Some("/interfaces")), "/interfaces");
        assert_eq!(
            safe_redirect(Some("/settings?tab=system")),
            "/settings?tab=system"
        );
        assert_eq!(safe_redirect(None), "/");
    }

    #[test]
    fn other_origins_fall_back_to_root() {
        for next in [
            "//evil.com",
            "/\\evil.com",
            "\\\\evil.com",
            "/\t/evil.com",
            " //evil.com",
            "https://evil.com/",
            "javascript:alert(1)",
            "data:text/html,x",
        ] {
            assert_eq!(safe_redirect(Some(next)), "/", "{next:?}");
        }
    }

    #[test]
    fn output_is_normalised() {
        assert_eq!(safe_redirect(Some("/a/../b")), "/b");
        assert_eq!(safe_redirect(Some("/a b")), "/a%20b");
        assert_eq!(safe_redirect(Some("/x#frag")), "/x");
        // Same-scheme without "//" is a relative path, not another host.
        assert_eq!(safe_redirect(Some("https:evil.com")), "/evil.com");
    }
}
