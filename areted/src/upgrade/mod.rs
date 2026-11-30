//! A/B upgrades from the same signed `.bin` the ONIE installer uses.
//!
//! This is the design home for the upgrade path. The installer
//! (onie/install.sh), the boot menu (onie/grub.cfg), each slot's
//! /boot/slot.cfg and arete-reinstall follow the rules stated here.
//!
//! # The image
//!
//! There is one artifact per build: `onie-installer-arete-x86_64-<id>.bin`.
//! ONIE executes it; a running switch only ever reads it as data. Its
//! tar payload holds, in this order, `manifest.json`, `manifest.sig`,
//! `install.sh`, `grub.cfg` and `arete-rootfs.tar.gz` (see
//! onie/build-installer.sh). The manifest records the build and the
//! size and sha256 of the shell stub and every other member;
//! `manifest.sig` holds one `<key-id> <base64 Ed25519 signature>` line
//! per signing key. Nothing may follow the last member but zero blocks.
//!
//! Trust: an image is accepted when one of its signature lines is a
//! valid signature over `manifest.json` by a trusted key, and every
//! member matches the manifest. Checking the signature can be skipped
//! for a home-built image; the member hashes are always checked.
//! None of the file's code runs, and a slot is extracted from the open
//! file that passed both checks.
//!
//! # Storage
//!
//! | Fact | Where | Written by | Damaged or missing means |
//! |---|---|---|---|
//! | `slot_active` | grubenv on ARETE-BOOT | installer; confirming a trial (not built yet) | slot A |
//! | `slot_try` | grubenv | activate sets; GRUB clears before the trial boot; stage unsets | no trial |
//! | `next_entry` | grubenv | arete-reinstall (`grub-reboot`); GRUB clears | a normal boot |
//! | `arete.slot`, `arete.trial` | kernel command line, from grub.cfg via slot.cfg | GRUB | not an A/B boot: everything refuses |
//! | the slot holds a whole image | the slot's filesystem label, `ARETE-A` or `ARETE-B` | the installer (A); stage, as its last write | GRUB cannot find the slot; --activate refuses |
//! | log | `/mnt/config/arete-upgrade.log`, appended | arete-upgrade; the installer | nothing: report only |
//! | `onie_nos_mode` | ONIE's grubenv on ONIE-BOOT | installer | ONIE thinks no OS is installed |
//!
//! grubenv and the labels are the truth; the log is a report and is
//! never read to decide anything.
//!
//! # States
//!
//! [`state::derive`] names the state from the boot and grubenv; nothing
//! stores it. `arete-upgrade --status` prints it.
//!
//! | State | stage FILE | --activate |
//! |---|---|---|
//! | Steady: running the active slot | writes the other slot | boots the other slot once, if it has its label |
//! | Armed: the next boot tries the other slot | unsets `slot_try`, then writes | sets `slot_try` again |
//! | Trial: an unconfirmed trial boot | refused | refused |
//! | OffActive: running the inactive slot, not as a trial | refused | refused |
//! | ReinstallPending: the next boot goes to ONIE | refused | refused |
//!
//! Steady, stage: Steady with the other slot staged. activate: Armed.
//! reboot (GRUB clears `slot_try`): Trial. Any reboot of a Trial
//! returns to the old slot; confirming a trial, which makes it Steady
//! on the new slot, is not built yet. Rolling back is the same path
//! with the slots swapped.
//!
//! # Rules
//!
//! - **A label means a whole image.** Staging formats the target
//!   without a label and labels it only after the files are synced and
//!   unmounted. The installer formats slot B without one. GRUB and the
//!   kernel find a slot by its label, so a half-written slot is never
//!   booted.
//! - **grubenv last.** Every grubenv change is a whole-block atomic
//!   replace ([`grubenv::write`]), done after everything it points at.
//! - **The trial clears before it boots.** GRUB clears `slot_try`
//!   before booting the trial, so a trial that dies returns to the
//!   active slot.
//! - **One at a time.** stage, activate and arete-reinstall's grubenv
//!   write hold an flock on `/run/arete-upgrade.lock`.
//! - **Never write the slot the next reboot goes to.** Staging is
//!   refused outside Steady and Armed, and in Armed `slot_try` goes
//!   first.
//!
//! # Backstops
//!
//! A slot whose kernel is missing falls back to the other slot (GRUB's
//! `fallback`). A trial that panics or hangs returns to the active slot
//! only once something reboots it: `panic=30` and the watchdog, neither
//! in place yet. A slot written
//! by any later image stays readable by the GRUB installed once in the
//! MBR because every slot gets the same pinned ext4 features.

/// Return `bytes` as lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub mod grubenv;
pub mod image;
pub mod keys;
pub mod slot;
pub mod stage;
pub mod state;
