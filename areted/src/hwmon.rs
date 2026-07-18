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

/// The mlxsw/mlxreg-fan portion: chassis fans, duty, ASIC and port temps.
struct SwitchChip {
    fans: Vec<u32>,
    duty_percent: Option<u8>,
    asic_mc: Option<i32>,
    port_temp_mc: Vec<Option<i32>>,
}

fn read_switch_chip(dir: Option<&PathBuf>) -> SwitchChip {
    let mut out = SwitchChip {
        fans: Vec::new(),
        duty_percent: None,
        asic_mc: None,
        port_temp_mc: Vec::new(),
    };
    let Some(dir) = dir else { return out };

    for i in 1..=16u32 {
        if let Some(rpm) = read_u32(&dir.join(format!("fan{i}_input"))) {
            out.fans.push(rpm);
        }
    }
    out.duty_percent = read_u32(&dir.join("pwm1")).map(|p| (p.min(255) * 100 / 255) as u8);
    out.asic_mc = read_mc(&dir.join("temp1_input"));
    // temp2..57 = front-panel ports 1..56; a 0 reading means no module
    // or a module without a thermal sensor.
    for i in 2..=57u32 {
        out.port_temp_mc
            .push(read_mc(&dir.join(format!("temp{i}_input"))).filter(|&t| t != 0));
    }
    out
}

/// Chassis fans live on the switch driver's chip. Never fall back to just
/// "any chip with fans" — that picks up PSU-internal fans (dps460).
fn switch_chip(dirs: &[PathBuf]) -> Option<&PathBuf> {
    dirs.iter()
        .find(|d| matches!(chip_name(d).as_str(), "mlxsw" | "mlxreg_fan"))
        .or_else(|| {
            dirs.iter()
                .find(|d| d.join("fan1_input").exists() && chip_name(d) != "dps460")
        })
}

/// Hotplug presence bits plus PSU status and PMBus internals.
fn read_power(hotplug: Option<&PathBuf>, dps460: &[&PathBuf]) -> (Vec<bool>, [PsuInfo; 2]) {
    let mut fan_present = Vec::new();
    let mut psus = [PsuInfo {
        status: PsuStatus::Unknown,
        fan_rpm: None,
        temp_mc: None,
    }; 2];

    if let Some(dir) = hotplug {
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
    }

    // One dps460 instance per powered PSU, mapped to a slot by i2c
    // address (…-0059 = PSU1, …-0058 = PSU2).
    for dir in dps460 {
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

    (fan_present, psus)
}

pub fn read_platform() -> PlatformStatus {
    let dirs = hwmon_dirs();
    let by_name = |want: &str| dirs.iter().find(|d| chip_name(d) == want);

    // Partition the chips up front — `name` is an in-memory attribute, so
    // this costs nothing next to the sensor reads below.
    let fan_chip = switch_chip(&dirs);
    let hotplug = dirs.iter().find(|d| d.join("psu1").exists());
    let dps460: Vec<&PathBuf> = dirs.iter().filter(|d| chip_name(d) == "dps460").collect();
    let coretemp = by_name("coretemp");
    let jc42 = by_name("jc42");

    // The groups sit behind independent buses (mlxsw firmware channel,
    // PSU PMBus i2c, CPU MSRs + DIMM i2c), so read them concurrently —
    // wall time is the slowest group instead of the sum (~13ms serial on
    // the SN2410, dominated by port temps and PMBus).
    std::thread::scope(|s| {
        let switch_chip = s.spawn(|| read_switch_chip(fan_chip));
        let power = s.spawn(|| read_power(hotplug, &dps460));
        let cpu_dimm = s.spawn(|| {
            (
                coretemp.and_then(|d| read_mc(&d.join("temp1_input"))),
                jc42.and_then(|d| read_mc(&d.join("temp1_input"))),
            )
        });

        let switch_chip = switch_chip
            .join()
            .unwrap_or_else(|_| read_switch_chip(None));
        let (fan_present, psus) = power.join().unwrap_or_else(|_| read_power(None, &[]));
        let (cpu_mc, dimm_mc) = cpu_dimm.join().unwrap_or((None, None));

        PlatformStatus {
            fans: switch_chip.fans,
            fan_present,
            duty_percent: switch_chip.duty_percent,
            psus,
            cpu_mc,
            asic_mc: switch_chip.asic_mc,
            dimm_mc,
            port_temp_mc: switch_chip.port_temp_mc,
        }
    })
}
