//! areted as a library: everything but the two binaries' `main`s.
//!
//! The split exists so `src/bin/gen_users.rs` (and future fuzz targets)
//! can reuse the same [`persist`] and [`config`] code the daemon runs,
//! instead of reimplementing file handling with different guarantees.

pub mod api;
pub mod auth;
pub mod config;
pub mod hwmon;
pub mod mdns;
pub mod page;
pub mod pages;
pub mod persist;
pub mod state;
pub mod stats;
pub mod tcp;
pub mod tls;
pub mod util;
pub mod vlan;
