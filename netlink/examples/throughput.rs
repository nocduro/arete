// Print each interface's receive and transmit rate in Mb/s, refreshing
// the table in place every `INTERVAL` (250 ms).
//
// The kernel doesn't report a rate. It reports byte counters that only
// grow, so the rate is the difference between two readings divided by
// the time between them.
//
// Type annotations on what `get` returns are for readers; the compiler
// infers them.
//
// Run with: cargo run --example throughput
// Needs no privileges. Ctrl+C to quit.

use std::collections::HashMap;
use std::io::{self, Write};
use std::thread;
use std::time::{Duration, Instant};

use netlink_arena::rtnetlink::link::{DumpLinks, LinkDump, LinkInfo};
use netlink_arena::types::LinkStats;
use netlink_arena::{Bump, Netlink};

const INTERVAL: Duration = Duration::from_millis(250);

fn main() -> Result<(), netlink_arena::error::Error> {
    let mut netlink = Netlink::new()?;

    // Previous counters, keyed by interface index.
    let mut prev: HashMap<u32, LinkStats> = HashMap::new();
    let mut prev_time = Instant::now();

    // One arena, cleared with reset() after each reading so its memory is
    // reused instead of allocated again.
    let mut arena = Bump::new();
    let mut lines_printed = 0;

    loop {
        let links: LinkDump = netlink.get(&arena, &DumpLinks)?;
        let interfaces: &[LinkInfo] = links.interfaces;
        let now = Instant::now();
        let seconds = now.duration_since(prev_time).as_secs_f64();

        // Move the cursor up over the previous table and clear it, so the
        // new table prints in the same place.
        let mut out = io::stdout().lock();
        if lines_printed > 0 {
            write!(out, "\x1b[{lines_printed}A\x1b[J").unwrap();
        }
        writeln!(
            out,
            "{:<16} {:>10} {:>10}",
            "interface", "rx Mb/s", "tx Mb/s"
        )
        .unwrap();
        lines_printed = 1;

        for link in interfaces {
            // Interfaces without counters (rare) have no stats.
            let Some(stats) = link.stats else { continue };
            // The first reading of an interface has nothing to compare to.
            if let Some(old) = prev.get(&link.index) {
                // saturating_sub: counters reset when a driver reloads;
                // treat that as zero rather than a huge negative rate.
                let rx = stats.rx_bytes.saturating_sub(old.rx_bytes);
                let tx = stats.tx_bytes.saturating_sub(old.tx_bytes);
                let rx_mbps = rx as f64 * 8.0 / seconds / 1e6;
                let tx_mbps = tx as f64 * 8.0 / seconds / 1e6;
                writeln!(out, "{:<16} {:>10.2} {:>10.2}", link.name, rx_mbps, tx_mbps).unwrap();
                lines_printed += 1;
            }
            prev.insert(link.index, stats);
        }
        out.flush().unwrap();

        prev_time = now;
        // Free this reading's memory for the next one; `links` can't be
        // used after this.
        arena.reset();
        thread::sleep(INTERVAL);
    }
}
