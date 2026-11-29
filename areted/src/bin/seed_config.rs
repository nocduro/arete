//! First-boot seed binary: apply /mnt/config/arete-config.txt.
//!
//! A thin main over [`areted::seed`], which owns the whole flow and its
//! tests. Run by the arete-firstboot service before hostname,
//! networking and dhcpcd; ARETE_ROOT prefixes every path for manual
//! testing against a scratch directory.

use areted::seed::{Outcome, SeedPaths, ensure_config, run};

fn main() {
    let paths = match std::env::var("ARETE_ROOT") {
        Ok(root) if !root.is_empty() => SeedPaths::under(root),
        _ => SeedPaths::live(),
    };
    match ensure_config(&paths) {
        Ok(true) => {
            let line = "config.json copied from the image default".to_string();
            println!("seed: {line}");
            append_log(&paths, &[line]);
        }
        Ok(false) => {}
        Err(e) => {
            eprintln!("seed: ERROR: {e}");
            append_log(&paths, &[format!("ERROR: {e}")]);
            std::process::exit(1);
        }
    }
    match run(&paths) {
        Ok((Outcome::NoSeedFile, _)) => {}
        Ok((Outcome::Applied, log)) => {
            for line in &log {
                println!("seed: {line}");
            }
            append_log(&paths, &log);
        }
        Err(e) => {
            eprintln!("seed: ERROR: {e}");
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
