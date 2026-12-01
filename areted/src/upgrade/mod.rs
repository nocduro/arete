//! A/B upgrades from the same signed `.bin` the ONIE installer uses.
//!
//! This is the design home for the upgrade path. The installer
//! (onie/install.sh), the boot menu (onie/grub.cfg), each slot's
//! /boot/slot.cfg and arete-reinstall follow the rules stated here.
//!
//! # The image
//!
//! There is one artifact per build: `onie-installer-arete-x86_64-<id>.bin`.
//! ONIE executes it; a running switch only ever reads it as data. It is
//! a shell stub, a tar payload (`arete-rootfs.tar.gz` first, then
//! `sha256sums`, `install.sh`, `grub.cfg`), and a signed text trailer:
//! an `arete-image` line with the build, the rootfs offset and the
//! sha256 of every byte before the line, then one
//! `<key-id> <base64 Ed25519 signature>` line per signing key (see
//! [`image`] and onie/build-installer.sh).
//!
//! Trust: an image is accepted when one of its signature lines is a
//! valid signature of the `arete-image` line by a trusted key, and the
//! file matches its sha256. Checking the signature can be skipped for a
//! home-built image; the hash is always checked. None of the file's
//! code runs, and a slot is extracted from the open file that passed
//! both checks.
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
//! that returns to the active slot. Rolling back is the same path with
//! the image already in the other slot. A pending arete-reinstall
//! (`next_entry`) changes nothing here: ONIE erases both slots anyway.
//!
//! # Rules
//!
//! - **A label means a whole image.** Staging removes the target's
//!   label, formats it without one, and labels it only after the files
//!   are synced and unmounted. The installer formats slot B without one. GRUB and the
//!   kernel find a slot by its label, so a half-written slot is never
//!   booted.
//! - **grubenv last.** A grubenv change is made after everything it
//!   points at. arete-upgrade replaces the whole block atomically
//!   ([`grubenv::write`]); grub-editenv (the installer, arete-reinstall)
//!   rewrites it in place.
//! - **The trial clears before it boots.** GRUB clears `slot_try`
//!   before booting the trial, so the boot after a failed trial is the
//!   active slot.
//! - **ARETE-BOOT is read-only** from boot on (fstab); a grubenv write
//!   remounts it read-write for the write alone.
//! - **One at a time.** arete-upgrade's commands and arete-reinstall
//!   hold an flock on `/run/arete-upgrade.lock`.
//! - **Never write the slot the next reboot goes to.** FILE is refused
//!   unless the running slot is the active one, and removes `slot_try`
//!   before it touches the other slot.
//! - **The operator confirms.** A trial is kept only by
//!   `arete-upgrade --confirm`, typed by someone who reached the switch
//!   (or a script over ssh). No local health check decides it: the
//!   failure that matters on a remote switch is a management network
//!   that did not come back, which the switch cannot see from inside.
//! - **One config version.** No config.json is copied or restored
//!   across slots; config/mod.rs states the rule for the first
//!   `CONFIG_VERSION` bump.
//!
//! # Backstops
//!
//! A slot whose kernel is missing, or that has no label, falls back to
//! the other slot (GRUB's `fallback`). A trial returns to the active
//! slot once something reboots it: `panic=30` (slot.cfg) after a panic,
//! the watchdog (conf.d/watchdog) when userspace stops, and
//! init.d/arete-trial when nobody confirms it within ten minutes.
//! arete-trial starts in sysinit and the watchdog in boot, before the
//! services that can hang a boot.
//!
//! Not covered: a trial that stops before OpenRC starts. A kernel that
//! cannot mount `root=LABEL=ARETE-B` leaves the initramfs at its
//! emergency shell, which is not a panic, with no watchdog open yet.
//! A power cycle returns to the active slot; nothing causes one. To
//! close it: a custom initramfs init (`mkinitfs -i`) that runs
//! `reboot -f` instead of the emergency shell when the command line
//! has `arete.trial=1`.
//!
//! A slot written by any later image stays readable by the GRUB
//! installed once in the MBR because every slot gets the same pinned
//! ext4 features.

/// Return `bytes` as lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub mod grubenv;
pub mod image;
pub mod keys;
pub mod slot;
pub mod stage;
