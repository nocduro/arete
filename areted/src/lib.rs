//! areted as a library: everything but the binaries' `main`s.
//!
//! The split exists so the helper binaries (`gen_users`, `boot_config`)
//! and future fuzz targets can reuse the same [`persist`], [`config`]
//! and apply code the daemon runs, instead of reimplementing file
//! handling with different guarantees.

pub mod auth;
pub mod boot_time;
pub mod config;
pub mod converge;
pub mod facts;
pub mod hwmon;
pub mod interface;
pub mod mdns;
pub mod page;
pub mod pages;
pub mod persist;
pub mod seed;
pub mod state;
pub mod tcp;
pub mod telemetry;
pub mod tls;
pub mod upgrade;
pub mod util;
pub mod vlan;
