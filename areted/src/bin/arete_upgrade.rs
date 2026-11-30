//! arete-upgrade: write a signed installer .bin into the slot that is
//! not running and boot it once; roll back; report.
//!
//! A thin main over [`areted::upgrade::stage`].

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use areted::upgrade::image::{self, Trust};
use areted::upgrade::keys::{self, TrustedKey};
use areted::upgrade::slot::State;
use areted::upgrade::stage::{self, StageError, UpgradePaths};

const USAGE: &str = "\
usage: arete-upgrade [--dangerous-skip-signature] FILE
       arete-upgrade --confirm | --rollback | --cancel | --status
       arete-upgrade --check [--dangerous-skip-signature] FILE

FILE, an onie-installer-arete-*.bin, is checked and written into the slot
that is not running, and the next boot tries it once: reboot when ready.
Until the trial is confirmed with --confirm, any reboot returns to the
current slot. --rollback makes the next boot try the image already in the other slot.
--cancel drops a pending trial. --check only checks FILE. --status shows
where the switch stands.

--dangerous-skip-signature  accept an image no trusted key signed. The
                            file is still checked against its sha256.

exit codes:
  0  done
  1  usage
  2  refused: nothing was changed (the message says why)
  3  failed part-way: the other slot is erased, or written but not armed
";

/// What the command line asks for.
enum Mode {
    Upgrade(PathBuf),
    Check(PathBuf),
    Confirm,
    Rollback,
    Cancel,
    Status,
}

/// Parse the arguments; `None` is a usage error.
fn parse(args: &[String]) -> Option<(Mode, bool)> {
    let skip = args.iter().any(|a| a == "--dangerous-skip-signature");
    let rest: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| *a != "--dangerous-skip-signature")
        .collect();
    let mode = match rest.as_slice() {
        [file] if !file.starts_with('-') => Mode::Upgrade(file.into()),
        ["--check", file] if !file.starts_with('-') => Mode::Check(file.into()),
        ["--confirm"] if !skip => Mode::Confirm,
        ["--rollback"] if !skip => Mode::Rollback,
        ["--cancel"] if !skip => Mode::Cancel,
        ["--status"] if !skip => Mode::Status,
        _ => return None,
    };
    Some((mode, skip))
}

/// Return 3 when `error` came after the other slot was erased, else 2.
fn exit_code(error: &StageError) -> u8 {
    match error {
        StageError::Erased { .. } | StageError::NotArmed { .. } => 3,
        _ => 2,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let Some((mode, skip)) = parse(&args) else {
        eprint!("{USAGE}");
        return ExitCode::from(1);
    };
    let paths = UpgradePaths::live();
    let keys = keys::built_in();
    let result = match mode {
        Mode::Status => return run_status(&paths),
        Mode::Check(file) => match image::verify(&file, trust(&keys, &file, skip)) {
            Ok(image) => {
                println!(
                    "{}: build {}, {}",
                    file.display(),
                    image.build_id,
                    signed(&image.signed_by)
                );
                return ExitCode::SUCCESS;
            }
            Err(source) => Err(StageError::Image { source }),
        },
        Mode::Upgrade(file) => {
            println!("Checking {} and writing it into the other slot...", file.display());
            stage::upgrade(&paths, &file, trust(&keys, &file, skip)).map(|up| {
                format!(
                    "wrote build {} ({}) into {}; the next boot tries it once",
                    up.build_id,
                    signed(&up.signed_by),
                    up.slot
                )
            })
        }
        Mode::Confirm => stage::confirm(&paths)
            .map(|slot| format!("kept {slot}: it is the active slot now")),
        Mode::Rollback => stage::rollback(&paths)
            .map(|slot| format!("the next boot tries the image in {slot} once")),
        Mode::Cancel => stage::cancel(&paths).map(|armed| {
            if armed {
                "the next boot no longer tries the other slot".into()
            } else {
                "no trial was set".into()
            }
        }),
    };
    report(&paths, &args, result)
}

/// Return whose signatures to accept, warning when none is checked.
fn trust<'a>(keys: &'a [TrustedKey], file: &Path, skip_signature: bool) -> Trust<'a> {
    if skip_signature {
        eprintln!("WARNING: not checking the signature of {}", file.display());
        Trust::SkipSignature
    } else {
        Trust::Keys(keys)
    }
}

fn signed(by: &Option<String>) -> String {
    match by {
        Some(key) => format!("signed by key {key}"),
        None => "signature not checked".into(),
    }
}

/// Print how the command ended, and append it to the upgrade log unless
/// it was refused with nothing changed. Return the exit code.
fn report(paths: &UpgradePaths, args: &[String], result: Result<String, StageError>) -> ExitCode {
    let (line, code) = match result {
        Ok(message) => {
            println!("{message}");
            (format!("ok: {message}"), 0)
        }
        Err(e) => {
            eprintln!("arete-upgrade: {e}");
            let code = exit_code(&e);
            if code == 2 {
                return ExitCode::from(2);
            }
            (format!("failed: {e}"), code)
        }
    };
    let line = format!("arete-upgrade {}: {line}", args.join(" "));
    if let Err(e) = stage::log(paths, &line) {
        eprintln!("warning: could not append to {}: {e}", paths.log().display());
    }
    ExitCode::from(code)
}

fn run_status(paths: &UpgradePaths) -> ExitCode {
    let status = match stage::status(paths) {
        Ok(status) => status,
        Err(e) => {
            eprintln!("arete-upgrade: {e}");
            return ExitCode::from(exit_code(&e));
        }
    };
    let other = status.booted.slot.other();
    println!("State:   {}", status.state);
    println!("{}: running", status.booted.slot);
    println!(
        "{other}: {}",
        if status.other_holds_image {
            "holds an image"
        } else {
            "no image"
        }
    );
    if matches!(status.state, State::Steady { .. }) && status.env.get("slot_try") == Some("") {
        println!("The last trial was not confirmed; the log says which build it was.");
    }
    if status.env.get("next_entry").is_some_and(|e| !e.is_empty()) {
        println!("The next boot goes to ONIE (arete-reinstall).");
    }
    match status.state {
        State::Steady { .. } | State::Armed { .. } => {
            println!("FILE:       would replace {other} and try it on the next boot");
            if status.other_holds_image {
                println!("--rollback: would try {other} on the next boot");
            }
        }
        State::Unconfirmed { booted, .. } => {
            println!("--confirm:  would keep {booted}");
            println!("FILE, --rollback: refused until then");
        }
    }
    let tail = stage::log_tail(paths, 5);
    if !tail.is_empty() {
        println!("Log ({}):", paths.log().display());
        for line in tail {
            println!("  {line}");
        }
    }
    ExitCode::SUCCESS
}
