//! Best-effort platform sensor reads from /sys/class/hwmon.
//!
//! Everything degrades gracefully: on hardware without the expected chips
//! (e.g. a dev machine) reads come back empty/Unknown and the UI shows
//! "n/a". Chip layout on the SN2410:
//!
//! - `mlxsw` — chassis fans fan1..8_input (4 modules x front/rear rotor,
//!   consecutive pairs), shared pwm1 duty, temp1 = ASIC, temp2..57 =
//!   front-panel modules 1..56 (0 when the module has no sensor).
//! - `mlxreg_hotplug` — fan1..4 (present), psu1/psu2 (present) and
//!   pwr1/pwr2 (power good).
//! - `dps460` — one per *powered* PSU, its internal fan and temps; the
//!   i2c address identifies the slot (0x59 = PSU1, 0x58 = PSU2).
//! - `coretemp` — CPU (temp1 = package), `jc42` — DIMM.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsuStatus {
    Ok,
    NoPower,
    Absent,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
pub struct PsuInfo {
    pub status: PsuStatus,
    /// Internal PSU fan rpm, when the PSU is powered and on the PMBus.
    pub fan_rpm: Option<u32>,
    /// Hottest internal PSU sensor, millidegrees C.
    pub temp_mc: Option<i32>,
}

pub struct PlatformStatus {
    /// Chassis fan tachometer readings (rpm) in kernel fanN index order.
    pub fans: Vec<u32>,
    /// Fan module presence (mlxreg-hotplug fanN), kernel index order.
    pub fan_present: Vec<bool>,
    /// Chassis fan duty cycle percent (shared pwm1).
    pub duty_percent: Option<u8>,
    /// PSU 1 and 2.
    pub psus: [PsuInfo; 2],
    /// CPU package temperature, millidegrees C.
    pub cpu_mc: Option<i32>,
    /// Switch ASIC temperature, millidegrees C.
    pub asic_mc: Option<i32>,
    /// DIMM temperature, millidegrees C.
    pub dimm_mc: Option<i32>,
    /// Front-panel module temperatures, millidegrees C; index 0 = port 1.
    /// None where there's no module or the module has no sensor.
    pub port_temp_mc: Vec<Option<i32>>,
}

fn read_i64(path: &Path) -> Option<i64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn read_u32(path: &Path) -> Option<u32> {
    read_i64(path)?.try_into().ok()
}

fn read_mc(path: &Path) -> Option<i32> {
    read_i64(path)?.try_into().ok()
}

fn chip_name(dir: &Path) -> String {
    fs::read_to_string(dir.join("name"))
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn hwmon_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<_> = fs::read_dir("/sys/class/hwmon")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    dirs.sort();
    dirs
}

pub fn read_platform() -> PlatformStatus {
    let dirs = hwmon_dirs();
    let by_name = |want: &str| dirs.iter().find(|d| chip_name(d) == want);

    // Chassis fans live on the switch driver's chip. Never fall back to
    // just "any chip with fans" — that picks up PSU-internal fans (dps460).
    let fan_chip = dirs
        .iter()
        .find(|d| matches!(chip_name(d).as_str(), "mlxsw" | "mlxreg_fan"))
        .or_else(|| {
            dirs.iter()
                .find(|d| d.join("fan1_input").exists() && chip_name(d) != "dps460")
        });

    let mut fans = Vec::new();
    let mut duty_percent = None;
    let mut asic_mc = None;
    let mut port_temp_mc = Vec::new();
    if let Some(dir) = fan_chip {
        for i in 1..=16u32 {
            if let Some(rpm) = read_u32(&dir.join(format!("fan{i}_input"))) {
                fans.push(rpm);
            }
        }
        duty_percent = read_u32(&dir.join("pwm1")).map(|p| (p.min(255) * 100 / 255) as u8);
        asic_mc = read_mc(&dir.join("temp1_input"));
        // temp2..57 = front-panel ports 1..56; a 0 reading means no module
        // or a module without a thermal sensor.
        for i in 2..=57u32 {
            port_temp_mc.push(read_mc(&dir.join(format!("temp{i}_input"))).filter(|&t| t != 0));
        }
    }

    let mut fan_present = Vec::new();
    let mut psus = [PsuInfo {
        status: PsuStatus::Unknown,
        fan_rpm: None,
        temp_mc: None,
    }; 2];

    for dir in &dirs {
        if !dir.join("psu1").exists() {
            continue;
        }
        for i in 1..=8u32 {
            match read_u32(&dir.join(format!("fan{i}"))) {
                Some(v) => fan_present.push(v != 0),
                None => break,
            }
        }
        for (i, slot) in psus.iter_mut().enumerate() {
            let present = read_u32(&dir.join(format!("psu{}", i + 1)));
            let power = read_u32(&dir.join(format!("pwr{}", i + 1)));
            slot.status = match (present, power) {
                (Some(0), _) => PsuStatus::Absent,
                (Some(_), Some(1)) => PsuStatus::Ok,
                (Some(_), Some(_)) => PsuStatus::NoPower,
                (Some(_), None) => PsuStatus::Ok,
                (None, _) => PsuStatus::Unknown,
            };
        }
        break;
    }

    // PSU internals: one dps460 instance per powered PSU, mapped to a
    // slot by i2c address (…-0059 = PSU1, …-0058 = PSU2).
    for dir in &dirs {
        if chip_name(dir) != "dps460" {
            continue;
        }
        let addr = fs::read_link(dir.join("device"))
            .ok()
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let slot = if addr.ends_with("0059") {
            0
        } else if addr.ends_with("0058") {
            1
        } else {
            continue;
        };
        psus[slot].fan_rpm = read_u32(&dir.join("fan1_input"));
        psus[slot].temp_mc = (1..=3u32)
            .filter_map(|i| read_mc(&dir.join(format!("temp{i}_input"))))
            .max();
    }

    PlatformStatus {
        fans,
        fan_present,
        duty_percent,
        psus,
        cpu_mc: by_name("coretemp").and_then(|d| read_mc(&d.join("temp1_input"))),
        asic_mc,
        dimm_mc: by_name("jc42").and_then(|d| read_mc(&d.join("temp1_input"))),
        port_temp_mc,
    }
}
