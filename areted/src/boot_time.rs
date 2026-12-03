//! Boot-time events for `arete-boot-time`.
//!
//! Each event is a line `<uptime> event <name>` appended to
//! /run/arete-boot-time, a tmpfs file that lasts until the next boot.
//! The report keeps only the first line of each name, so an areted
//! restart that writes an event again changes nothing. Writing is best
//! effort: a failure is ignored, because timings never matter more than
//! the daemon.

use std::fs::OpenOptions;
use std::io::Write;
use std::time::{Duration, Instant};

const LOG: &str = "/run/arete-boot-time";

/// How long to wait for the first switch port to come up.
const PORT_WAIT: Duration = Duration::from_secs(300);

/// Append the event `name` at the current uptime.
pub fn mark(name: &str) {
    let Ok(uptime) = std::fs::read_to_string("/proc/uptime") else {
        return;
    };
    let Some(seconds) = uptime.split_whitespace().next() else {
        return;
    };
    if let Ok(mut log) = OpenOptions::new().append(true).create(true).open(LOG) {
        let _ = writeln!(log, "{seconds} event {name}");
    }
}

/// Start a thread that marks `first-port-up` when any switch port is up,
/// or gives up after five minutes.
pub fn mark_first_port_up() {
    std::thread::spawn(|| {
        let deadline = Instant::now() + PORT_WAIT;
        while Instant::now() < deadline {
            if any_port_up() {
                mark("first-port-up");
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
}

/// Report whether any swp interface has operstate up.
fn any_port_up() -> bool {
    let Ok(dir) = std::fs::read_dir("/sys/class/net") else {
        return false;
    };
    dir.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("swp"))
            && std::fs::read_to_string(entry.path().join("operstate"))
                .is_ok_and(|s| s.trim() == "up")
    })
}
