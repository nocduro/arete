//! Live throughput page and its SSE stream.
//!
//! The page ships an empty table whose body subscribes to `/stats/stream`
//! through the htmx SSE extension; each `throughput` event carries a
//! server-rendered `<tr>` set that replaces the rows.

use std::sync::Arc;

use maud::{Markup, html};
use salvo::prelude::*;

use crate::page::Page;
use crate::telemetry::{Counters, Telemetry, Throughput, throughput};
use crate::util::nat_cmp;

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
            tbody hx-ext="sse" sse-connect="/stats/stream" sse-swap="throughput" {
                tr { td colspan="3" { "Connecting…" } }
            }
        }
    };
    res.render(Page::new("Throughput", body).with_banner(super::confirm::page_banner(depot)));
}

#[handler]
pub async fn stream(depot: &mut Depot, res: &mut Response) {
    let rx = depot.obtain::<Telemetry>().unwrap().counters.subscribe();
    // A rate needs two samples. If the source is already running for
    // another viewer, its newest sample is the first of the pair.
    let mut prev: Option<Arc<Counters>> = rx.borrow().clone();
    super::sample_events(res, rx, "throughput", move |cur| {
        let last = prev.replace(cur.clone())?;
        let mut rates = throughput(&last, &cur);
        rates.sort_unstable_by(|a, b| nat_cmp(a.name, b.name));
        Some(render_rows(&rates))
    });
}

fn render_rows(rates: &[Throughput]) -> Markup {
    html! {
        @if rates.is_empty() {
            tr { td colspan="3" { "No switch ports found" } }
        } @else {
            @for p in rates {
                tr {
                    td { (p.name) }
                    td style="text-align:right" { (format!("{:.2}", p.rx_mbps)) }
                    td style="text-align:right" { (format!("{:.2}", p.tx_mbps)) }
                }
            }
        }
    }
}
