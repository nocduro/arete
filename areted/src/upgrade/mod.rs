//! Upgrades from the same signed `.bin` the ONIE installer uses.
//!
//! There is one artifact per build: `onie-installer-arete-x86_64-<id>.bin`.
//! ONIE executes it; a running switch only ever reads it as data. Its
//! tar payload holds, in this order, `manifest.json`, `manifest.sig`,
//! `install.sh`, `grub.cfg` and `arete-rootfs.tar.gz` (see
//! onie/build-installer.sh). The manifest records the build and the
//! size and sha256 of every other member; `manifest.sig` holds one
//! `<key-id> <base64 Ed25519 signature>` line per signing key.
//!
//! Trust: an image is accepted when one of its signature lines is a
//! valid signature over `manifest.json` by a trusted key, and every
//! member matches the manifest. Checking the signature can be skipped
//! for a home-built image; the member hashes are always checked.
//! Nothing from the file is extracted, and none of its code runs,
//! before both checks pass.

pub mod grubenv;
pub mod image;
pub mod keys;
pub mod slot;
pub mod stage;
pub mod state;
