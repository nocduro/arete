// Example: sample IFLA_STATS64 on a loop and print per-interface throughput
// in Mbps, refreshing the terminal in place every 2 seconds.
//
// Netlink doesn't expose a "current speed" value — you get cumulative byte
// counters. To turn those into a rate, dump the link table, wait a bit,
// dump again, and divide the byte delta by the wall-clock elapsed time.
//
// In-place refresh uses ANSI escape codes: "\x1b[{n}A" moves the cursor up
// N lines and "\x1b[J" clears from there to end of screen, so the next
// print overwrites the previous table.
//
// Run with: cargo run --example throughput
// Requires root or CAP_NET_ADMIN. Ctrl+C to quit.

use std::collections::HashMap;
use std::io::{self, Write};
use std::thread;
use std::time::{Duration, Instant};

use bumpalo::Bump;

use netlink_arena::error::ParseError;
use netlink_arena::protocol::netlink::*;
use netlink_arena::protocol::rtnetlink::link::{
    IFINFOMSG_SIZE, IFLA_IFNAME, IFLA_STATS64, IfInfoMsg, RTM_NEWLINK, build_link_dump_request,
};
use netlink_arena::transport::sync_socket::NetlinkSocket;
use netlink_arena::visitor::{AttributeVisitor, walk_attributes};

const INTERVAL: Duration = Duration::from_millis(250);

/// Subset of `struct rtnl_link_stats64` we actually use.
/// The kernel struct starts: rx_packets(u64), tx_packets(u64),
/// rx_bytes(u64), tx_bytes(u64), then a long tail of error/drop counters.
#[derive(Clone, Copy)]
struct Stats {
    rx_bytes: u64,
    tx_bytes: u64,
}

struct Sample<'a> {
    name: &'a str,
    stats: Stats,
}

#[derive(Default)]
struct SampleBuilder<'a> {
    name: Option<&'a str>,
    stats: Option<Stats>,
}

struct SampleVisitor<'a> {
    arena: &'a Bump,
    builder: SampleBuilder<'a>,
}

impl<'a> AttributeVisitor for SampleVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            IFLA_IFNAME => {
                self.builder.name = Some(attr_str_arena(self.arena, data)?);
            }
            IFLA_STATS64 => {
                // Fields are native-endian u64s. We only need rx_bytes (offset
                // 16) and tx_bytes (offset 24). Guard on length since the
                // struct has grown over kernel versions.
                if data.len() >= 32 {
                    self.builder.stats = Some(Stats {
                        rx_bytes: u64::from_ne_bytes(data[16..24].try_into().unwrap()),
                        tx_bytes: u64::from_ne_bytes(data[24..32].try_into().unwrap()),
                    });
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn dump_and_parse<'a>(sock: &mut NetlinkSocket, arena: &'a Bump) -> Vec<Sample<'a>> {
    let seq = sock.next_seq();
    sock.send_buf.clear();
    build_link_dump_request(&mut sock.send_buf, seq);
    let raw = sock.execute().expect("link dump failed");

    let mut out = Vec::new();
    for_each_message(raw, |header, payload| {
        if header.r#type != RTM_NEWLINK {
            return Ok(());
        }
        let _ifinfo = IfInfoMsg::read_from(payload)?;
        let attr_data = &payload[IFINFOMSG_SIZE..];

        let mut v = SampleVisitor {
            arena,
            builder: SampleBuilder::default(),
        };
        walk_attributes(attr_data, &mut v)?;

        if let (Some(name), Some(stats)) = (v.builder.name, v.builder.stats) {
            out.push(Sample { name, stats });
        }
        Ok(())
    })
    .expect("parse failed");
    out
}

fn main() {
    let mut sock = NetlinkSocket::new(netlink_arena::sys::NETLINK_ROUTE)
        .expect("failed to create socket (need root?)");

    // Prior sample keyed by name. Owned String so it outlives the arena,
    // which is reset (not dropped) each iteration. Keys are reused across
    // iterations, so we only allocate one when a new interface appears.
    let mut prev: HashMap<String, Stats> = HashMap::new();
    let mut t_prev = Instant::now();

    // Allocate the arena's backing chunk once and reuse it every iteration
    // via reset(), instead of mallocing/freeing a fresh chunk each pass.
    let mut arena = Bump::new();

    // Prime with the first dump. No output yet — we need two samples to
    // compute a rate.
    for s in dump_and_parse(&mut sock, &arena) {
        prev.insert(s.name.to_string(), s.stats);
    }
    arena.reset();

    let mut lines_printed = 0usize;
    loop {
        thread::sleep(INTERVAL);

        let cur = dump_and_parse(&mut sock, &arena);
        let t_cur = Instant::now();
        let elapsed = t_cur.duration_since(t_prev).as_secs_f64();

        // Rewind to the top of the previous table and clear everything below
        // so stale rows (e.g. an interface that disappeared) don't linger.
        let mut out = io::stdout().lock();
        if lines_printed > 0 {
            write!(out, "\x1b[{lines_printed}A\x1b[J").unwrap();
        }

        writeln!(
            out,
            "{:<16} {:>12} {:>12}",
            "interface", "rx Mbps", "tx Mbps"
        )
        .unwrap();
        let mut n = 1;
        for s in &cur {
            let Some(p) = prev.get(s.name) else { continue };
            // saturating_sub: if an interface was reset between samples, clamp
            // to 0 instead of underflowing to ~18 exabytes/s.
            let rx = s.stats.rx_bytes.saturating_sub(p.rx_bytes);
            let tx = s.stats.tx_bytes.saturating_sub(p.tx_bytes);
            let rx_mbps = (rx as f64 * 8.0) / elapsed / 1_000_000.0;
            let tx_mbps = (tx as f64 * 8.0) / elapsed / 1_000_000.0;
            writeln!(out, "{:<16} {:>12.2} {:>12.2}", s.name, rx_mbps, tx_mbps).unwrap();
            n += 1;
        }
        out.flush().unwrap();
        lines_printed = n;

        // Roll current into prev for the next iteration. Update existing
        // entries in place (lookup by &str, no allocation) and only allocate
        // a key for an interface we haven't seen before. A disappeared
        // interface leaves a stale entry, which is harmless: prev is only
        // ever read for names present in the current dump.
        for s in &cur {
            match prev.get_mut(s.name) {
                Some(slot) => *slot = s.stats,
                None => {
                    prev.insert(s.name.to_string(), s.stats);
                }
            }
        }
        t_prev = t_cur;

        // cur and its arena-borrowed name slices are done; rewind the bump
        // pointer for the next pass, keeping the backing chunk allocated.
        arena.reset();
    }
}
