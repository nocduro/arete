//! Boot-time config binary: default config.json, arete-config.txt seed,
//! system apply.
//!
//! A thin main over [`areted::seed`], which owns the whole flow and its
//! tests. Run every boot by the arete-config service before
//! hostname, networking, dhcpcd and sshd; ARETE_ROOT prefixes every path
//! for manual testing against a scratch directory.

use areted::seed::{Outcome, SeedPaths, boot};

fn main() {
    let paths = match std::env::var("ARETE_ROOT") {
        Ok(root) if !root.is_empty() => SeedPaths::under(root),
        _ => SeedPaths::live(),
    };
    match boot(&paths) {
        Ok((outcome, log)) => {
            for line in &log {
                println!("boot-config: {line}");
            }
            // The log file records changes, not every routine boot.
            if outcome == Outcome::Applied || log.len() > 1 {
                append_log(&paths, &log);
            }
        }
        Err(e) => {
            eprintln!("boot-config: ERROR: {e}");
            append_log(&paths, &[format!("ERROR: {e}")]);
            std::process::exit(1);
        }
    }
}

/// Best-effort append to the on-partition log — the same audit trail
/// the shell script kept. Failure to log must not fail the seed.
fn append_log(paths: &SeedPaths, lines: &[String]) {
    use std::io::Write;
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths.log_file())
    else {
        return;
    };
    for line in lines {
        let _ = writeln!(file, "{line}");
    }
}
