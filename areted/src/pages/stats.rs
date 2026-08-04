//! Live throughput page and its SSE stream.
//!
//! The page ships an empty table; a browser `EventSource` connects to
//! `/stats/stream` and each pushed `throughput` event carries a server-rendered
//! `<tr>` set that replaces the table body. Rendering stays on the server (Maud),
//! so the client side is a few lines of glue rather than a templating engine.

use std::convert::Infallible;

use futures_util::stream::unfold;
use maud::{Markup, PreEscaped, html};
use salvo::prelude::*;
use salvo_extra::sse::{self, SseEvent};
use tokio::sync::broadcast::error::RecvError;

use crate::page::Page;
use crate::stats::{Sample, SampleSubscriber};

#[handler]
pub async fn stats(depot: &mut Depot, res: &mut Response) {
    let body = html! {
        h2 { "Throughput" }
        p { "Live per-port rates from the kernel byte counters." }
        table {
            thead {
                tr {
                    th { "Interface" }
                    th style="text-align:right" { "RX Mbps" }
                    th style="text-align:right" { "TX Mbps" }
                }
            }
            tbody id="tput-body" {
                tr { td colspan="3" { "Connecting…" } }
            }
        }
        script { (PreEscaped(STREAM_JS)) }
    };
    res.render(Page::new("Throughput", body).with_banner(super::confirm::page_banner(depot)));
}

const STREAM_JS: &str = r#"
(() => {
  const body = document.getElementById('tput-body');
  const es = new EventSource('/stats/stream');
  es.addEventListener('throughput', (e) => { body.innerHTML = e.data; });
  // EventSource reconnects on its own after a drop; nothing to do here.
})();
"#;

#[handler]
pub async fn stream(depot: &mut Depot, res: &mut Response) {
    let sub = depot.obtain::<SampleSubscriber>().unwrap().clone();
    let rx = sub.subscribe();

    // Adapt the broadcast receiver into an SSE event stream. A lagged receiver
    // (slow client that fell behind the channel capacity) drops the missed
    // snapshots and resumes with the next one instead of erroring out.
    let events = unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(sample) => {
                    let event = SseEvent::default()
                        .name("throughput")
                        .text(render_rows(&sample).into_string());
                    return Some((Ok::<_, Infallible>(event), rx));
                }
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return None,
            }
        }
    });

    sse::stream(res, events);
}

fn render_rows(sample: &Sample) -> Markup {
    html! {
        @if sample.ports.is_empty() {
            tr { td colspan="3" { "No switch ports found" } }
        } @else {
            @for p in sample.ports.iter() {
                tr {
                    td { (p.name) }
                    td style="text-align:right" { (format!("{:.2}", p.rx_mbps)) }
                    td style="text-align:right" { (format!("{:.2}", p.tx_mbps)) }
                }
            }
        }
    }
}
