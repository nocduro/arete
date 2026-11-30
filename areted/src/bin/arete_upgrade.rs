//! arete-upgrade: stage a signed installer .bin into the slot that is
//! not running, and boot it once.
//!
//! A thin main over [`areted::upgrade::stage`].

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use areted::upgrade::image::{ImageError, Trust};
use areted::upgrade::keys;
use areted::upgrade::slot::Slot;
use areted::upgrade::stage::{
    self, Outcome, StageError, System, UpgradePaths, activate, write_outcome,
};
use areted::upgrade::state::State;

const USAGE: &str = "\
usage: arete-upgrade [--dangerous-skip-signature] [--reboot | --no-reboot] FILE
       arete-upgrade --activate
       arete-upgrade --check [--dangerous-skip-signature] FILE
       arete-upgrade --status

Checks FILE, an onie-installer-arete-*.bin, and writes its image into the
slot that is not running. Then asks whether to reboot into it; --reboot and
--no-reboot answer for scripts. --activate later reboots into a staged image. --check only checks FILE.
--status shows both slots and what each command would do now.
The new image boots once as a trial; until it is confirmed, the next reboot
returns to the current one.

--dangerous-skip-signature  accept an image no trusted key signed. Every
                            member is still checked against its sha256 in
                            the manifest.

exit codes:
  0  done              4  untrusted signer      8  staging failed
  1  usage             5  bad signature         9  not booted from a slot
  2  not an image      6  corrupt or changed   10  nothing staged
  3  incomplete file   7  manifest too new    11  refused in this state
";

/// The exit code for each way an upgrade can fail.
fn exit_code(error: &StageError) -> u8 {
    match error {
        StageError::Image { source } => match source {
            ImageError::Truncated { .. } => 3,
            ImageError::Untrusted { .. } => 4,
            ImageError::BadSignature { .. } => 5,
            ImageError::HashMismatch { .. }
            | ImageError::SizeMismatch { .. }
            | ImageError::TrailingData => 6,
            ImageError::UnknownFormat { .. } => 7,
            ImageError::Read { .. } => 8,
            _ => 2,
        },
        StageError::ChangedSinceVerify => 6,
        StageError::NotBootedFromSlot => 9,
        StageError::NothingStaged { .. } => 10,
        StageError::WrongState { .. } => 11,
        _ => 8,
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

enum Reboot {
    Ask,
    Yes,
    No,
}

fn main() -> ExitCode {
    let mut skip_signature = false;
    let mut reboot = Reboot::Ask;
    let mut activate_only = false;
    let mut check_only = false;
    let mut status_only = false;
    let mut file = None;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--dangerous-skip-signature" => skip_signature = true,
            "--reboot" => reboot = Reboot::Yes,
            "--no-reboot" => reboot = Reboot::No,
            "--activate" => activate_only = true,
            "--check" => check_only = true,
            "--status" => status_only = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            _ if arg.starts_with('-') || file.is_some() => {
                eprint!("{USAGE}");
                return ExitCode::from(1);
            }
            _ => file = Some(PathBuf::from(arg)),
        }
    }
    let paths = UpgradePaths::live();
    if status_only {
        return run_status(&paths);
    }
    match (activate_only, file) {
        (true, None) => run_activate(&paths),
        (false, Some(file)) if check_only => run_check(&file, skip_signature),
        (false, Some(file)) => {
            let code = run_stage(&paths, &file, skip_signature);
            if code != ExitCode::SUCCESS {
                return code;
            }
            let yes = match reboot {
                Reboot::Yes => true,
                Reboot::No => false,
                Reboot::Ask => std::io::stdin().is_terminal() && ask("Reboot into it now? [y/N] "),
            };
            if yes {
                run_activate(&paths)
            } else {
                println!("Not rebooting. Boot it later with: arete-upgrade --activate");
                ExitCode::SUCCESS
            }
        }
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(1)
        }
    }
}

fn ask(question: &str) -> bool {
    print!("{question}");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    let _ = std::io::stdin().lock().read_line(&mut answer);
    matches!(answer.trim(), "y" | "Y" | "yes")
}

fn run_status(paths: &UpgradePaths) -> ExitCode {
    let status = match stage::status(paths, &mut System) {
        Ok(status) => status,
        Err(e) => {
            eprintln!("arete-upgrade: {e}");
            return ExitCode::from(exit_code(&e));
        }
    };
    println!("State:   {}", status.state);
    for (slot, record) in [(Slot::A, &status.a), (Slot::B, &status.b)] {
        let mut notes = Vec::new();
        if status.booted.slot == slot {
            notes.push("running");
        }
        let active = status.env.get("slot_active") == Some("b");
        if (slot == Slot::B) == active {
            notes.push("active");
        }
        let held = match record {
            Some(r) => format!(
                "build {} ({})",
                r.build_id,
                r.signed_by
                    .as_deref()
                    .map_or("signature not checked".to_string(), |k| format!(
                        "signed by key {k}"
                    ))
            ),
            None => "no complete image".to_string(),
        };
        let notes = if notes.is_empty() {
            String::new()
        } else {
            format!(" [{}]", notes.join(", "))
        };
        println!("{slot}: {held}{notes}");
    }
    let other = status.booted.slot.other();
    let other_record = if other == Slot::A {
        &status.a
    } else {
        &status.b
    };
    match status.state {
        State::Steady { .. } | State::Armed { .. } => {
            println!(
                "FILE:    would replace {other}{}",
                other_record.as_ref().map_or(String::new(), |r| format!(
                    " (build {}, your rollback target)",
                    r.build_id
                ))
            );
            match other_record {
                Some(r) => println!(
                    "--activate: would boot {other} (build {}) once as a trial",
                    r.build_id
                ),
                None => println!("--activate: nothing to boot; stage an image first"),
            }
        }
        _ => println!("FILE, --activate: refused in this state"),
    }
    ExitCode::SUCCESS
}

fn run_check(file: &PathBuf, skip_signature: bool) -> ExitCode {
    let keys = keys::built_in();
    let trust = if skip_signature {
        eprintln!("WARNING: not checking the signature of {}", file.display());
        Trust::SkipSignature
    } else {
        Trust::Keys(&keys)
    };
    match areted::upgrade::image::verify(file, trust) {
        Ok(image) => {
            println!(
                "{}: build {}, {}",
                file.display(),
                image.manifest.build_id,
                match &image.signed_by {
                    Some(key) => format!("signed by key {key}"),
                    None => "signature not checked".into(),
                }
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("arete-upgrade: {}: {e}", file.display());
            ExitCode::from(exit_code(&StageError::Image { source: e }))
        }
    }
}

fn run_stage(paths: &UpgradePaths, file: &PathBuf, skip_signature: bool) -> ExitCode {
    let keys = keys::built_in();
    let trust = if skip_signature {
        eprintln!("WARNING: not checking the signature of {}", file.display());
        Trust::SkipSignature
    } else {
        Trust::Keys(&keys)
    };
    println!(
        "Checking {} and writing it into the other slot...",
        file.display()
    );
    let result = stage::stage(paths, &mut System, file, trust);
    let outcome = match &result {
        Ok(staged) => Outcome {
            action: "stage".into(),
            ok: true,
            message: format!(
                "staged build {} in {}{}",
                staged.record.build_id,
                staged.slot,
                if staged.record.signed_by.is_none() {
                    " (signature not checked)"
                } else {
                    ""
                }
            ),
            build_id: Some(staged.record.build_id.clone()),
            slot: Some(staged.slot.name().into()),
            signed_by: staged.record.signed_by.clone(),
            at_unix: now(),
        },
        Err(e) => failure("stage", e),
    };
    report(paths, &outcome);
    match result {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => ExitCode::from(exit_code(&e)),
    }
}

fn run_activate(paths: &UpgradePaths) -> ExitCode {
    let result = activate(paths, &mut System);
    let outcome = match &result {
        Ok(activated) => Outcome {
            action: "activate".into(),
            ok: true,
            message: format!(
                "rebooting from {} into build {} in {} for one trial boot",
                activated.from_build, activated.record.build_id, activated.slot
            ),
            build_id: Some(activated.record.build_id.clone()),
            slot: Some(activated.slot.name().into()),
            signed_by: activated.record.signed_by.clone(),
            at_unix: now(),
        },
        Err(e) => failure("activate", e),
    };
    report(paths, &outcome);
    match result {
        Ok(_) => match Command::new("reboot").status() {
            Ok(status) if status.success() => ExitCode::SUCCESS,
            _ => {
                eprintln!("reboot failed; the trial boot happens on the next reboot");
                ExitCode::from(8)
            }
        },
        Err(e) => ExitCode::from(exit_code(&e)),
    }
}

fn failure(action: &str, error: &StageError) -> Outcome {
    Outcome {
        action: action.into(),
        ok: false,
        message: error.to_string(),
        build_id: None,
        slot: None,
        signed_by: None,
        at_unix: now(),
    }
}

/// Print the outcome and record it in last.json.
fn report(paths: &UpgradePaths, outcome: &Outcome) {
    if outcome.ok {
        println!("{}", outcome.message);
    } else {
        eprintln!("arete-upgrade: {}", outcome.message);
    }
    if let Err(e) = write_outcome(paths, outcome) {
        eprintln!(
            "warning: could not record the outcome in {}: {e}",
            paths.last().display()
        );
    }
}
