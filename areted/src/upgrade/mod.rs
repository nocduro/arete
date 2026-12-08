//! A/B upgrades from the signed `.bin` ONIE installer (`onie-installer-arete-x86_64-<id>.bin`).
//!
//! # State & storage
//!
//! - `slot_active` / `slot_try` / `next_entry` in `grubenv` on `ARETE-BOOT`
//!   (mounted read-only; remounted `rw` only during atomic grubenv writes).
//! - `arete.slot` and `arete.trial` on the kernel command line (set by GRUB).
//! - Filesystem label `ARETE-A` or `ARETE-B` marks a complete slot image
//!   (cleared before `mkfs.ext4` and applied only after `sync` + `umount`).
//! - `/run/arete-confirmed` disarms the 10-minute `arete-trial` reboot timer.
//! - `/run/arete-upgrade.lock` serializes `arete-upgrade` and `arete-reinstall`.
//!
//! # Lifecycle
//!
//! - **Steady** (running active slot): `FILE` writes the other slot and sets
//!   `slot_try`; `--rollback` sets `slot_try` if the other slot is labelled.
//! - **Armed** (`slot_try` set): GRUB clears `slot_try` before booting the
//!   trial, so any unconfirmed reboot returns to the active slot. `--cancel`
//!   clears `slot_try`.
//! - **Unconfirmed** (running non-active slot): `--confirm` promotes it to
//!   `slot_active` and writes `/run/arete-confirmed`. Other mutating commands
//!   are refused.
//!
//! Backstops: GRUB fallback on missing kernel/label, `panic=30`, hardware
//! watchdog, and `arete-trial` (10m timeout). An initramfs failure before
//! OpenRC still requires a power cycle. All slots use pinned ext4 features
//! (`stage::EXT4_FEATURES`) so the MBR GRUB can always read newer slots.

/// Return `bytes` as lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub mod grubenv;
pub mod image;
pub mod keys;
pub mod slot;
pub mod stage;
