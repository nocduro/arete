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
//! | `slot_active` | grubenv on ARETE-BOOT | installer; --confirm | slot A |
//! | `slot_try` | grubenv | FILE and --rollback set it, last; GRUB clears it before the trial boot; FILE (first), --confirm and --cancel remove it | absent: no trial; present but empty on a steady boot: the last trial was not confirmed |
//! | `next_entry` | grubenv | arete-reinstall (`grub-reboot`); GRUB clears | a normal boot |
//! | `arete.slot`, `arete.trial` | kernel command line, from grub.cfg via slot.cfg | GRUB | not an A/B boot: everything refuses |
//! | the slot holds a whole image | the slot's filesystem label, `ARETE-A` or `ARETE-B` | the installer (A); FILE, as its last write to the slot | GRUB cannot find the slot; --rollback refuses |
//! | this boot was confirmed | `/run/arete-confirmed` | --confirm | the trial timer reboots a trial |
//! | log | `/mnt/config/arete-upgrade.log`, appended | arete-upgrade; the installer | nothing: report only |
//! | `onie_nos_mode` | ONIE's grubenv on ONIE-BOOT | installer | ONIE thinks no OS is installed |
//!
//! grubenv and the labels are the truth; the log is a report and is
//! never read to decide anything.
//!
//! # States
//!
//! [`slot::derive`] names the state from the boot and grubenv; nothing
//! stores it. `arete-upgrade --status` prints it.
//!
//! | State | FILE | --rollback | --cancel | --confirm |
//! |---|---|---|---|---|
//! | Steady: running the active slot | writes the other slot, then sets the trial | sets the trial, if the other slot has its label | clears the not-confirmed note | refused |
//! | Armed: the next boot tries the other slot | removes the trial, then the same | the same | removes the trial | refused |
//! | Unconfirmed: running the slot that is not active (a trial, GRUB's fallback, or picked by hand) | refused | refused | refused | the running slot becomes active |
//!
//! FILE from Steady: Armed. Reboot (GRUB clears `slot_try`):
//! Unconfirmed. --confirm: Steady on the new slot. Any reboot before
//! that returns to the active slot. Rolling
//! back is the same path with the image already in the other slot.
//! A pending arete-reinstall (`next_entry`) changes nothing here: ONIE
//! erases both slots anyway.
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
//! - **One at a time.** arete-upgrade's commands and arete-reinstall's grubenv
//!   write hold an flock on `/run/arete-upgrade.lock`.
//! - **Never write the slot the next reboot goes to.** FILE is refused
//!   unless the running slot is the active one, and removes `slot_try`
//!   before it touches the other slot.
//!
//! # Backstops
//!
//! A slot whose kernel is missing falls back to the other slot (GRUB's
//! `fallback`). A trial that panics or hangs returns to the active slot
//! once something reboots it: `panic=30` (slot.cfg) for a panic, and
//! init.d/arete-trial for a trial nobody confirms within ten minutes,
//! and the watchdog (conf.d/watchdog) for a userspace that stops. A slot written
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
