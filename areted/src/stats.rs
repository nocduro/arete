//! Live interface throughput sampling.
//!
//! A dedicated OS thread owns its own netlink socket and periodically dumps the
//! `IFLA_STATS64` byte counters twice, a short window apart, turning the byte
//! delta into a per-interface Mbps rate (netlink exposes cumulative counters,
//! not a "current speed" — see `netlink/examples/throughput.rs`). Each snapshot
//! is pushed to all connected SSE subscribers over a broadcast channel.
//!
//! The thread parks on the wake channel whenever there are no subscribers, so
//! an idle box does zero netlink work; `SampleSubscriber::subscribe` nudges it
//! awake when the first listener connects.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

use netlink::Bump;
use netlink::protocol::rtnetlink::link::{LinkDump, build_link_dump_request, parse_link_dump};
use netlink::transport::sync_socket::NetlinkSocket;

/// One interface's throughput over the most recent sample window.
#[derive(Clone)]
pub struct PortThroughput {
    pub name: Box<str>,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
}

/// A throughput snapshot broadcast to every subscriber. The port list sits
/// behind an `Arc` so fanning out to N receivers is a refcount bump, not N
/// deep copies of the vec.
#[derive(Clone)]
pub struct Sample {
    pub ports: Arc<[PortThroughput]>,
}

impl Sample {
    fn empty() -> Self {
        Sample {
            ports: Arc::from([]),
        }
    }
}

#[derive(Clone)]
pub struct SampleSubscriber {
    tx: tokio::sync::broadcast::Sender<Sample>,
    // SyncSender (not Sender) so the whole struct stays `Sync` and can live in
    // the Salvo `Depot`. Bound of 1 + try_send coalesces duplicate wakeups.
    wake: SyncSender<()>,
}

impl SampleSubscriber {
    /// Subscribe to the broadcast channel, nudging the broadcaster awake in
    /// case it was parked waiting for its first listener.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<Sample> {
        let rx = self.tx.subscribe();
        // Err just means a wake is already queued (full) or the worker is gone
        // — either way nothing useful to do here.
        let _ = self.wake.try_send(());
        rx
    }
}

/// Owns the sampling loop. Runs on a blocking OS thread (blocking netlink I/O
/// plus `thread::sleep`), never on the tokio runtime.
pub struct SampleBroadcaster {
    tx: tokio::sync::broadcast::Sender<Sample>,
    wake_rx: Receiver<()>,
}

impl SampleBroadcaster {
    pub fn worker(
        self,
        mut socket: NetlinkSocket,
        broadcast_interval: Duration,
        sample_interval: Duration,
    ) {
        assert!(sample_interval < broadcast_interval);
        loop {
            // No listeners: park until someone subscribes, rather than polling
            // netlink for nobody. Err => every subscriber (and its wake sender)
            // is gone for good, so the thread can exit.
            if self.tx.receiver_count() == 0 {
                if self.wake_rx.recv().is_err() {
                    return;
                }
                continue;
            }

            let sample = collect(&mut socket, sample_interval);
            // Err only means "no receivers", which the next iteration handles.
            let _ = self.tx.send(sample);

            // Pace the next broadcast, but wake early if a fresh subscriber
            // joins so it doesn't wait a whole interval for first data.
            match self.wake_rx.recv_timeout(broadcast_interval) {
                Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

/// Dump links twice `sample_interval` apart and compute per-port Mbps from the
/// byte-counter delta. Switch ports (`swp*`) and management (`eth*`) only.
fn collect(socket: &mut NetlinkSocket, sample_interval: Duration) -> Sample {
    // One arena holds both dumps: the second `execute()` overwrites the socket
    // recv buffer, but `parse_link_dump` copies everything it needs (names) into
    // the arena, so `first` stays valid after the second dump.
    let arena = Bump::new();

    let first = match dump(socket, &arena) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("stats: first link dump failed: {e}");
            return Sample::empty();
        }
    };
    let t0 = Instant::now();
    std::thread::sleep(sample_interval);
    let second = match dump(socket, &arena) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("stats: second link dump failed: {e}");
            return Sample::empty();
        }
    };
    let elapsed = t0.elapsed().as_secs_f64();

    let mut ports: Vec<PortThroughput> = Vec::new();
    for link in second.interfaces.iter() {
        if !(link.name.starts_with("swp") || link.name.starts_with("eth")) {
            continue;
        }
        // Match the prior sample by index (stable across the window, O(log n)
        // binary search). Skip anything without stats on either end.
        let (Some(cur), Some(prev)) =
            (link.stats, first.by_index(link.index).and_then(|p| p.stats))
        else {
            continue;
        };
        // saturating_sub: if a counter was reset (or the iface re-created)
        // between samples, clamp to 0 instead of underflowing to ~18 Eb/s.
        let rx = cur.rx_bytes.saturating_sub(prev.rx_bytes);
        let tx = cur.tx_bytes.saturating_sub(prev.tx_bytes);
        ports.push(PortThroughput {
            name: link.name.into(),
            rx_mbps: to_mbps(rx, elapsed),
            tx_mbps: to_mbps(tx, elapsed),
        });
    }
    ports.sort_unstable_by(|a, b| crate::util::nat_cmp(&a.name, &b.name));
    Sample {
        ports: ports.into(),
    }
}

fn to_mbps(bytes: u64, secs: f64) -> f64 {
    if secs <= 0.0 {
        return 0.0;
    }
    (bytes as f64 * 8.0) / secs / 1_000_000.0
}

fn dump<'a>(socket: &mut NetlinkSocket, arena: &'a Bump) -> Result<LinkDump<'a>, String> {
    let seq = socket.next_seq();
    socket.send_buf.clear();
    build_link_dump_request(&mut socket.send_buf, seq);
    let raw = socket.execute().map_err(|e| format!("{e:?}"))?;
    parse_link_dump(arena, raw).map_err(|e| format!("{e:?}"))
}

pub fn sample_channel(capacity: usize) -> (SampleBroadcaster, SampleSubscriber) {
    let (tx, _) = tokio::sync::broadcast::channel(capacity);
    let (wake_tx, wake_rx) = std::sync::mpsc::sync_channel(1);
    (
        SampleBroadcaster {
            tx: tx.clone(),
            wake_rx,
        },
        SampleSubscriber { tx, wake: wake_tx },
    )
}
