//! Converge the box to a desired-state config: observe what is there,
//! plan the difference, execute it.
//!
//! One module per thing that can drift — [`bridge`] and [`ports`] at
//! the kernel's switch objects, [`system`] at the OS (the /etc renders,
//! the shadow file, dhcpcd, the in-band management link). Every pass is
//! idempotent and plans against *observed* state rather than against
//! the previous config, which is what lets a single converge serve
//! boot, commit, manual reconcile, and the confirm window's revert
//! alike.
//!
//! [`config`](crate::config) owns the desired state, its validation and
//! the transaction around it; this module owns everything that touches
//! the kernel or the filesystem to reach it.

pub mod bridge;
pub mod ipv6;
pub mod ports;
pub mod system;
