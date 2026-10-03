//! Live hardware telemetry: one sampling thread per source, one shared
//! handle.
//!
//! Sources:
//! - `counters` — the rtnetlink link dump, keeping the cumulative
//!   `IFLA_STATS64` counters of every switch (`swp*`) and management
//!   (`eth*`) port.
//! - `panel` — link state and ethtool speed of the same ports, plus the
//!   hwmon platform sensors.
//!
//! Each source runs on its own OS thread with its own netlink sockets and
//! publishes into a [`Slot`], a `tokio::sync::watch` channel holding the
//! newest sample. A subscriber reads the newest sample or awaits the next
//! one; there is no backlog, so a slow reader only ever sees the latest.
//! Threads never take the switch mutex, so sampling never queues behind a
//! commit and a commit never waits on a firmware read.
//!
//! A thread parks while its slot has no subscribers and clears the slot
//! on the way in, so an idle box does no sampling; a permanent subscriber
//! such as an exporter keeps its source running. `subscribe` nudges the
//! thread awake; a subscriber arriving mid-interval reads the slot and
//! waits for the next tick, so the cadence never shifts. A subscriber may
//! briefly see the last sample of a source that is about to park, and
//! `None` from a source that has woken but not yet sampled.
//!
//! Ticks are scheduled by deadline, not by sleeping an interval: the next
//! deadline is the previous one plus the interval, and a read that
//! overruns skips forward to the next boundary instead of firing late and
//! bunching up. Overruns are logged.
//!
//! A tick whose reads fail publishes nothing: the slot keeps the last good
//! sample and subscribers see a gap. Sensor reads are best-effort inside
//! [`hwmon`] and never fail a tick.
//!
//! Samples carry cumulative counters; [`throughput`] derives rates.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant, SystemTime};

use netlink_arena::error::TransportError;
use netlink_arena::protocol::ethtool::ETHTOOL_GENL_NAME;
use netlink_arena::protocol::rtnetlink::link::IFF_UP;
use netlink_arena::types::{LinkStats, OperState};
use netlink_arena::{Bump, NetlinkGenericSocket, NetlinkRouteSocket};
use tokio::sync::watch;

use crate::config::device_map::SwitchModel;
use crate::hwmon::{self, PlatformStatus};

pub const COUNTERS_INTERVAL: Duration = Duration::from_secs(1);
pub const PANEL_INTERVAL: Duration = Duration::from_secs(2);

/// One port's cumulative counters.
#[derive(Debug)]
pub struct PortCounters {
    pub name: Box<str>,
    pub index: u32,
    pub stats: LinkStats,
}

/// Counters of every switch and management port at one instant, in
/// interface index order as the kernel dumps them.
#[derive(Debug)]
pub struct Counters {
    /// Monotonic, for rate math.
    pub at: Instant,
    /// Wall clock, for export.
    pub time: SystemTime,
    pub ports: Box<[PortCounters]>,
}

impl Counters {
    pub fn by_index(&self, index: u32) -> Option<&PortCounters> {
        let pos = self.ports.binary_search_by_key(&index, |p| p.index).ok()?;
        self.ports.get(pos)
    }
}

/// One port's link state as the faceplate draws it.
#[derive(Debug)]
pub struct PortLink {
    pub name: Box<str>,
    pub admin_up: bool,
    pub oper_state: OperState,
    pub carrier: bool,
    /// Link speed in Mb/s from ethtool; `None` when down or unknown.
    pub speed: Option<u32>,
}

/// Everything the dashboard faceplate shows, at one instant.
pub struct Panel {
    /// Switch and management ports, in interface index order.
    pub ports: Box<[PortLink]>,
    pub platform: PlatformStatus,
}

/// One port's bit rate over the window between two counter samples.
#[derive(Debug, PartialEq)]
pub struct Throughput<'a> {
    pub name: &'a str,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
}

/// Per-port bit rates over the window from `prev` to `cur`, in `cur`'s
/// index order. Ports missing from either sample are skipped. A counter
/// that went backwards reads as zero.
pub fn throughput<'a>(prev: &Counters, cur: &'a Counters) -> Vec<Throughput<'a>> {
    let secs = cur.at.saturating_duration_since(prev.at).as_secs_f64();
    if secs <= 0.0 {
        return Vec::new();
    }
    cur.ports
        .iter()
        .filter_map(|c| {
            let p = prev.by_index(c.index)?;
            Some(Throughput {
                name: &c.name,
                rx_mbps: mbps(c.stats.rx_bytes.saturating_sub(p.stats.rx_bytes), secs),
                tx_mbps: mbps(c.stats.tx_bytes.saturating_sub(p.stats.tx_bytes), secs),
            })
        })
        .collect()
}

fn mbps(bytes: u64, secs: f64) -> f64 {
    (bytes as f64 * 8.0) / secs / 1_000_000.0
}

/// The newest sample of one source, `None` while it has none.
/// Subscribing wakes the source's thread.
pub struct Slot<T> {
    tx: watch::Sender<Option<Arc<T>>>,
    /// Nudges the parked thread. Capacity 1; extra nudges are dropped.
    wake: SyncSender<()>,
    interval: Duration,
}

impl<T> Clone for Slot<T> {
    fn clone(&self) -> Self {
        Slot {
            tx: self.tx.clone(),
            wake: self.wake.clone(),
            interval: self.interval,
        }
    }
}

impl<T> Slot<T> {
    /// Subscribe to new samples and wake the source if it is parked. The
    /// source keeps sampling for as long as the receiver is alive.
    pub fn subscribe(&self) -> watch::Receiver<Option<Arc<T>>> {
        let rx = self.tx.subscribe();
        // Err means a wake is already queued.
        let _ = self.wake.try_send(());
        rx
    }

    /// The newest sample, waking the source and waiting for its first
    /// sample if it is parked. `None` if nothing arrives within two
    /// intervals.
    pub async fn current(&self) -> Option<Arc<T>> {
        let mut rx = self.subscribe();
        let wait = rx.wait_for(|v| v.is_some());
        match tokio::time::timeout(2 * self.interval, wait).await {
            Ok(Ok(sample)) => sample.clone(),
            _ => None,
        }
    }
}

/// Handle to every source.
#[derive(Clone)]
pub struct Telemetry {
    pub model: SwitchModel,
    pub counters: Slot<Counters>,
    pub panel: Slot<Panel>,
}

/// Open the netlink sockets and spawn one sampling thread per source.
pub fn start(model: SwitchModel) -> Result<Telemetry, TransportError> {
    let counters = CountersSource {
        route: NetlinkRouteSocket::new()?,
    };
    let mut genl = NetlinkGenericSocket::new()?;
    let ethtool_family = genl.resolve_family(ETHTOOL_GENL_NAME)?;
    let panel = PanelSource {
        route: NetlinkRouteSocket::new()?,
        genl,
        ethtool_family,
        model,
    };
    Ok(Telemetry {
        model,
        counters: spawn("telemetry-counters", counters, COUNTERS_INTERVAL),
        panel: spawn("telemetry-panel", panel, PANEL_INTERVAL),
    })
}

/// Something a sampling thread reads on every tick.
trait Source: Send + 'static {
    type Sample: Send + Sync + 'static;
    /// Read one sample. `None` when the reads failed and there is nothing
    /// to publish.
    fn sample(&mut self) -> Option<Self::Sample>;
}

fn spawn<S: Source>(name: &'static str, source: S, interval: Duration) -> Slot<S::Sample> {
    let (tx, _) = watch::channel(None);
    let (wake_tx, wake_rx) = std::sync::mpsc::sync_channel(1);
    let worker = Worker {
        name,
        source,
        tx: tx.clone(),
        wake: wake_rx,
        interval,
    };
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || worker.run())
        .unwrap_or_else(|e| panic!("spawn {name}: {e}"));
    Slot {
        tx,
        wake: wake_tx,
        interval,
    }
}

struct Worker<S: Source> {
    name: &'static str,
    source: S,
    tx: watch::Sender<Option<Arc<S::Sample>>>,
    wake: Receiver<()>,
    interval: Duration,
}

impl<S: Source> Worker<S> {
    fn run(mut self) {
        let mut deadline = Instant::now();
        loop {
            // No subscribers: clear the slot and park. Err means every Slot
            // handle is gone, so the thread can exit.
            if self.tx.receiver_count() == 0 {
                self.tx.send_replace(None);
                if self.wake.recv().is_err() {
                    return;
                }
                deadline = Instant::now();
                continue;
            }

            let start = Instant::now();
            if let Some(sample) = self.source.sample() {
                self.tx.send_replace(Some(Arc::new(sample)));
            }

            let (next, missed) = next_deadline(deadline, self.interval, Instant::now());
            if missed > 0 {
                tracing::warn!(
                    "{}: sample took {:?}, skipping {missed} tick(s)",
                    self.name,
                    start.elapsed()
                );
            }
            deadline = next;

            // Wait out the rest of the interval; wakes are ignored here.
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                match self.wake.recv_timeout(left) {
                    Ok(()) => continue,
                    Err(RecvTimeoutError::Timeout) => break,
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        }
    }
}

/// The first deadline after `now` on the `interval` grid anchored at
/// `deadline`, and how many grid points were skipped to get there.
fn next_deadline(deadline: Instant, interval: Duration, now: Instant) -> (Instant, u32) {
    let mut next = deadline + interval;
    let mut missed = 0;
    while next <= now {
        next += interval;
        missed += 1;
    }
    (next, missed)
}

/// Switch ports and management ports; everything else (bridge, vlans, lo)
/// is not a physical port.
fn is_port(name: &str) -> bool {
    name.starts_with("swp") || name.starts_with("eth")
}

struct CountersSource {
    route: NetlinkRouteSocket,
}

impl Source for CountersSource {
    type Sample = Counters;

    fn sample(&mut self) -> Option<Counters> {
        let at = Instant::now();
        let time = SystemTime::now();
        let arena = Bump::new();
        let dump = self
            .route
            .dump_links(&arena)
            .inspect_err(|e| tracing::warn!("telemetry: link dump failed: {e:?}"))
            .ok()?;
        let ports = dump
            .interfaces
            .iter()
            .filter(|l| is_port(l.name))
            .filter_map(|l| {
                Some(PortCounters {
                    name: l.name.into(),
                    index: l.index,
                    stats: l.stats?,
                })
            })
            .collect::<Box<[_]>>();
        debug_assert!(ports.is_sorted_by_key(|p| p.index));
        Some(Counters { at, time, ports })
    }
}

struct PanelSource {
    route: NetlinkRouteSocket,
    genl: NetlinkGenericSocket,
    ethtool_family: u16,
    model: SwitchModel,
}

impl Source for PanelSource {
    type Sample = Panel;

    fn sample(&mut self) -> Option<Panel> {
        let arena = Bump::new();
        let dump = self
            .route
            .dump_links(&arena)
            .inspect_err(|e| tracing::warn!("telemetry: link dump failed: {e:?}"))
            .ok()?;
        let modes = self
            .genl
            .dump_ethtool_linkmodes(&arena, self.ethtool_family)
            .inspect_err(|e| tracing::warn!("telemetry: ethtool dump failed: {e:?}"))
            .ok()?;
        let ports = dump
            .interfaces
            .iter()
            .filter(|l| is_port(l.name))
            .map(|l| PortLink {
                name: l.name.into(),
                admin_up: l.flags & IFF_UP != 0,
                oper_state: l.oper_state,
                carrier: l.carrier == Some(1),
                speed: modes.by_index(l.index).and_then(|m| m.speed),
            })
            .collect();
        Some(Panel {
            ports,
            platform: hwmon::read_platform(self.model),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    const TICK: Duration = Duration::from_millis(10);

    /// Counts ticks; sleeps `delay` per tick; fails every tick listed in
    /// `fail_on`; drops `alive` when the thread exits.
    struct Mock {
        ticks: Arc<AtomicU32>,
        delay: Duration,
        fail_on: &'static [u32],
        _alive: std::sync::mpsc::Sender<()>,
    }

    impl Source for Mock {
        type Sample = u32;
        fn sample(&mut self) -> Option<u32> {
            let n = self.ticks.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.delay);
            (!self.fail_on.contains(&n)).then_some(n)
        }
    }

    /// A running mock source: its slot, tick counter, and a receiver that
    /// disconnects when the thread exits.
    fn mock(
        delay: Duration,
        fail_on: &'static [u32],
    ) -> (Slot<u32>, Arc<AtomicU32>, std::sync::mpsc::Receiver<()>) {
        let ticks = Arc::new(AtomicU32::new(0));
        let (alive, exited) = std::sync::mpsc::channel();
        let slot = spawn(
            "telemetry-test",
            Mock {
                ticks: ticks.clone(),
                delay,
                fail_on,
                _alive: alive,
            },
            TICK,
        );
        (slot, ticks, exited)
    }

    /// Poll `cond` every millisecond for up to fifty ticks.
    fn eventually(mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + 50 * TICK;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        false
    }

    #[tokio::test]
    async fn source_parks_until_subscribed_and_parks_again_after() {
        let (slot, ticks, _exited) = mock(Duration::ZERO, &[]);
        std::thread::sleep(5 * TICK);
        assert_eq!(
            ticks.load(Ordering::SeqCst),
            0,
            "sampled with no subscriber"
        );
        assert!(slot.tx.borrow().is_none());

        let mut rx = slot.subscribe();
        let first = rx.wait_for(|v| v.is_some()).await.unwrap().clone().unwrap();
        assert_eq!(*first, 0);
        assert!(slot.current().await.is_some());

        drop(rx);
        assert!(
            eventually(|| slot.tx.borrow().is_none()),
            "slot never cleared"
        );
        let parked_at = ticks.load(Ordering::SeqCst);
        std::thread::sleep(5 * TICK);
        assert_eq!(
            ticks.load(Ordering::SeqCst),
            parked_at,
            "sampled while parked"
        );
    }

    #[tokio::test]
    async fn failed_ticks_publish_nothing_and_keep_the_last_sample() {
        let (slot, _ticks, _exited) = mock(Duration::ZERO, &[1, 2]);
        let mut rx = slot.subscribe();
        let first = rx.wait_for(|v| v.is_some()).await.unwrap().clone().unwrap();
        assert_eq!(*first, 0);
        // Ticks 1 and 2 fail, so the next value observed is at least 3.
        rx.changed().await.unwrap();
        assert!(*rx.borrow_and_update().clone().unwrap() >= 3);
    }

    #[test]
    fn slow_ticks_keep_sampling() {
        // A read three ticks long at a one-tick cadence overruns every
        // time; the worker must keep going, paced by the read itself.
        let (slot, ticks, _exited) = mock(3 * TICK, &[]);
        let _rx = slot.subscribe();
        assert!(eventually(|| ticks.load(Ordering::SeqCst) >= 3));
        let t = Instant::now();
        let n = ticks.load(Ordering::SeqCst);
        assert!(eventually(|| ticks.load(Ordering::SeqCst) >= n + 2));
        // Two more reads of three ticks each; the first may be mid-read.
        assert!(t.elapsed() >= 3 * TICK);
    }

    #[tokio::test]
    async fn dropping_every_slot_exits_the_thread() {
        let (slot, _ticks, exited) = mock(Duration::ZERO, &[]);
        let slot2 = slot.clone();
        drop(slot);
        drop(slot2);
        assert_eq!(
            exited.recv_timeout(50 * TICK),
            Err(RecvTimeoutError::Disconnected),
            "thread still alive after every slot dropped"
        );
    }

    fn counters(at: Instant, ports: &[(&str, u32, u64, u64)]) -> Counters {
        Counters {
            at,
            time: SystemTime::UNIX_EPOCH,
            ports: ports
                .iter()
                .map(|&(name, index, rx_bytes, tx_bytes)| PortCounters {
                    name: name.into(),
                    index,
                    stats: LinkStats {
                        rx_bytes,
                        tx_bytes,
                        ..LinkStats::default()
                    },
                })
                .collect(),
        }
    }

    #[test]
    fn throughput_is_bits_per_second_over_the_window() {
        let t0 = Instant::now();
        let prev = counters(t0, &[("swp1", 3, 1_000, 0)]);
        // 1_000_000 bytes in 2 s = 4 Mbit/s.
        let cur = counters(
            t0 + Duration::from_secs(2),
            &[("swp1", 3, 1_001_000, 500_000)],
        );
        assert_eq!(
            throughput(&prev, &cur),
            vec![Throughput {
                name: "swp1",
                rx_mbps: 4.0,
                tx_mbps: 2.0,
            }]
        );
    }

    #[test]
    fn throughput_matches_ports_by_index_and_skips_strangers() {
        let t0 = Instant::now();
        let prev = counters(t0, &[("swp1", 3, 100, 100), ("swp2", 4, 0, 0)]);
        // swp2 was re-created under a new index; swp3 is new.
        let cur = counters(
            t0 + Duration::from_secs(1),
            &[
                ("swp1", 3, 200, 100),
                ("swp3", 5, 1, 1),
                ("swp2", 9, 50, 50),
            ],
        );
        let rates = throughput(&prev, &cur);
        assert_eq!(rates.len(), 1);
        assert_eq!(rates[0].name, "swp1");
    }

    #[test]
    fn throughput_clamps_a_counter_that_went_backwards() {
        let t0 = Instant::now();
        let prev = counters(t0, &[("swp1", 3, 5_000, 5_000)]);
        let cur = counters(t0 + Duration::from_secs(1), &[("swp1", 3, 10, 6_000)]);
        let rates = throughput(&prev, &cur);
        assert_eq!(rates[0].rx_mbps, 0.0);
        assert_eq!(rates[0].tx_mbps, 0.008);
    }

    #[test]
    fn throughput_over_an_empty_window_is_empty() {
        let t0 = Instant::now();
        let a = counters(t0, &[("swp1", 3, 0, 0)]);
        let b = counters(t0, &[("swp1", 3, 1, 1)]);
        assert!(throughput(&a, &b).is_empty());
        // Samples in the wrong order have no window either.
        let later = counters(t0 + Duration::from_secs(1), &[("swp1", 3, 1, 1)]);
        assert!(throughput(&later, &a).is_empty());
    }

    #[test]
    fn next_deadline_stays_on_grid_and_counts_skipped_ticks() {
        let t0 = Instant::now();
        let iv = Duration::from_secs(1);
        // On time: next grid point, nothing skipped.
        assert_eq!(
            next_deadline(t0, iv, t0 + Duration::from_millis(20)),
            (t0 + iv, 0)
        );
        // A 2.5 s read at a 1 s cadence lands on t0+3s, skipping 2 ticks.
        assert_eq!(
            next_deadline(t0, iv, t0 + Duration::from_millis(2_500)),
            (t0 + 3 * iv, 2)
        );
        // Exactly on the boundary counts as missed: firing then would be late.
        assert_eq!(next_deadline(t0, iv, t0 + iv), (t0 + 2 * iv, 1));
    }
}
