//! Best-effort platform sensor reads from /sys/class/hwmon.
//!
//! Everything degrades gracefully: on hardware without the expected chips
//! (e.g. a dev machine) reads come back empty/Unknown and the UI shows
//! "n/a". Counts and addresses come from the generated platform table;
//! as an example, the SN2410 exposes:
//!
//! - `mlxsw` — chassis fans fan1..8_input (two rotors per drawer,
//!   consecutive pairs), shared pwm1 duty, temp1 = ASIC, temp2..=57 =
//!   front-panel modules 1..=56 (0 when the module has no sensor).
//! - `mlxreg_hotplug` — fan1..4 (present), psu1/psu2 (present) and
//!   pwr1/pwr2 (power good).
//! - `dps460` — one per *powered* PSU, its internal fan and temps,
//!   mapped to a slot by i2c address via the table's psus list.
//! - `coretemp` — CPU (temp1 = package), `jc42` — DIMM.
//! - lm75 ambients and PMBus rail monitors; these aren't created by the
//!   kernel's platform driver, so [`ensure_platform_sensors`]
//!   instantiates them at startup.
//!
//! Fan wiring:
//! 1 red +12v
//! 2 blue tach
//! 3 yellow pwm
//! 4 black gnd
//! 5 orange 12V
//! 6 white tach
//! 7 green pwm
//! 8 grey gnd
//!
//! Replacement fan
//! red +12v
//! black gnd
//! yellow tach
//! brown pwm
//!
//! Enable manual fan control until next reboot:
//! # only needed after a reboot (zones are already user_space right now):
//! for tz in /sys/class/thermal/thermal_zone*; do
//!     grep -q '^mlxsw' "$tz/type" && echo user_space > "$tz/policy"
//! done
//!
//! hw=$(grep -l mlxsw /sys/class/hwmon/hwmon*/name | xargs dirname)
//! echo 7 > "$hw/pwm1"

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::device_map::SwitchModel;
use crate::config::platforms_gen::{PlatformDef, SensorKind};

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
    /// AC input power (PMBus READ_PIN), milliwatts — the wall draw
    /// through this PSU. Summing powered PSUs gives system power.
    pub power_mw: Option<u32>,
}

pub const PSU_UNKNOWN: PsuInfo = PsuInfo {
    status: PsuStatus::Unknown,
    fan_rpm: None,
    temp_mc: None,
    power_mw: None,
};

/// One monitored voltage rail (PMBus VR / power monitor output).
#[derive(Debug, Clone, Copy)]
pub struct Rail {
    /// Display label from the platform table, e.g. "PMB-1 0.9V VCORE (out)".
    pub label: &'static str,
    pub mv: u32,
}

#[derive(Debug)]
pub struct PlatformStatus {
    /// Chassis fan tachometer readings (rpm) in kernel fanN index order.
    pub fans: Vec<u32>,
    /// Fan module presence (mlxreg-hotplug fanN), kernel index order.
    pub fan_present: Vec<bool>,
    /// Chassis fan duty cycle percent (shared pwm1).
    pub duty_percent: Option<u8>,
    /// One entry per PSU slot.
    pub psus: Vec<PsuInfo>,
    /// CPU package temperature, millidegrees C.
    pub cpu_mc: Option<i32>,
    /// Switch ASIC temperature, millidegrees C.
    pub asic_mc: Option<i32>,
    /// DIMM temperature, millidegrees C.
    pub dimm_mc: Option<i32>,
    /// Board ambient temperatures (label, millidegrees C).
    pub ambient_mc: Vec<(&'static str, i32)>,
    /// Voltage rails from the platform's VR/power monitors.
    pub rails: Vec<Rail>,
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

/// The i2c (bus, addr) behind a hwmon chip, e.g. "10-0058" -> (10, 0x58).
/// None for non-i2c chips (coretemp, the mlxsw PCI device, ...).
fn i2c_dev_of(dir: &Path) -> Option<(u8, u16)> {
    let link = fs::read_link(dir.join("device")).ok()?;
    let name = link.file_name()?.to_str()?;
    let (bus, addr) = name.split_once('-')?;
    Some((bus.parse().ok()?, u16::from_str_radix(addr, 16).ok()?))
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

/// The kernel's platform driver builds the i2c mux tree and hotplug
/// devices, but not the board's lm75 ambients or VR monitors — on SONiC
/// those are instantiated by hw-management scripts. Do the equivalent
/// here: write `driver addr` to the bus's new_device once per boot.
/// The i2c core autoloads the driver module by device id. Only runs for
/// a DMI-detected model, so a dev machine never touches its i2c buses.
pub fn ensure_platform_sensors(model: SwitchModel) {
    let Some(def) = model.def() else { return };
    for s in def.sensors {
        let dev = format!("/sys/bus/i2c/devices/{}-{:04x}", s.bus, s.addr);
        if Path::new(&dev).exists() {
            continue;
        }
        let ctl = format!("/sys/bus/i2c/devices/i2c-{}/new_device", s.bus);
        match fs::write(&ctl, format!("{} 0x{:x}\n", s.driver, s.addr)) {
            Ok(()) => tracing::info!("instantiated {} at i2c-{} 0x{:x}", s.driver, s.bus, s.addr),
            Err(e) => tracing::warn!(
                "instantiating {} at i2c-{} 0x{:x} failed: {e}",
                s.driver,
                s.bus,
                s.addr
            ),
        }
    }
}

/// hwmon directory of an i2c device, e.g. /sys/bus/i2c/devices/7-004a/hwmon/hwmon6.
fn i2c_hwmon_dir(bus: u8, addr: u16) -> Option<PathBuf> {
    let base = format!("/sys/bus/i2c/devices/{bus}-{addr:04x}/hwmon");
    fs::read_dir(base).ok()?.flatten().map(|e| e.path()).next()
}

/// Ambient temps and voltage rails from the platform's extra i2c sensors.
fn read_model_sensors(def: Option<&PlatformDef>) -> (Vec<(&'static str, i32)>, Vec<Rail>) {
    let mut ambient = Vec::new();
    let mut rails = Vec::new();
    let Some(def) = def else {
        return (ambient, rails);
    };
    for s in def.sensors {
        let Some(dir) = i2c_hwmon_dir(s.bus, s.addr) else {
            continue;
        };
        for (chan, label, scale) in s.channels {
            match s.kind {
                SensorKind::Ambient => {
                    if let Some(mc) = read_mc(&dir.join(format!("{chan}_input"))) {
                        ambient.push((*label, mc));
                    }
                }
                SensorKind::Rail => {
                    if let Some(mv) = read_u32(&dir.join(format!("{chan}_input"))) {
                        let mv = (mv as f32 * scale).round() as u32;
                        rails.push(Rail { label, mv });
                    }
                }
            }
        }
    }
    (ambient, rails)
}

/// The mlxsw/mlxreg-fan portion: chassis fans, duty, ASIC and port temps.
struct SwitchChip {
    fans: Vec<u32>,
    duty_percent: Option<u8>,
    asic_mc: Option<i32>,
    port_temp_mc: Vec<Option<i32>>,
}

fn read_switch_chip(dir: Option<&PathBuf>, ports: usize) -> SwitchChip {
    let mut out = SwitchChip {
        fans: Vec::new(),
        duty_percent: None,
        asic_mc: None,
        port_temp_mc: Vec::new(),
    };
    let Some(dir) = dir else { return out };

    // fanN_input is contiguous (one per rotor); probe until the first gap.
    // Hard cap well above the biggest platform (12 rotors) so a chip that
    // answers everything can't keep the loop alive.
    for i in 1..=16u32 {
        match read_u32(&dir.join(format!("fan{i}_input"))) {
            Some(rpm) => out.fans.push(rpm),
            None => break,
        }
    }
    out.duty_percent = read_u32(&dir.join("pwm1")).map(|p| (p.min(255) * 100 / 255) as u8);
    out.asic_mc = read_mc(&dir.join("temp1_input"));
    // temp2..=ports+1 = front-panel ports 1..=ports; a 0 reading means no
    // module or a module without a thermal sensor.
    for i in 2..=(ports as u32 + 1) {
        out.port_temp_mc
            .push(read_mc(&dir.join(format!("temp{i}_input"))).filter(|&t| t != 0));
    }
    out
}

/// Chassis fans live on the switch driver's chip: `mlxsw` (Spectrum
/// driver; also ASIC and module temps) or `mlxreg_fan` (standalone fan
/// driver on some platform/kernel combos). Match by name only — "any
/// chip with fans" would pick up PSU-internal fans (dps460) or a dev
/// machine's fan controller.
fn switch_chip(dirs: &[PathBuf]) -> Option<&PathBuf> {
    dirs.iter()
        .find(|d| matches!(chip_name(d).as_str(), "mlxsw" | "mlxreg_fan"))
}

/// Hotplug presence bits plus PSU status and PMBus internals.
/// `psu_chips` maps 0-based slot -> the PSU's PMBus hwmon dir.
fn read_power(
    hotplug: Option<&PathBuf>,
    psu_chips: &[(usize, &PathBuf)],
    slots: usize,
) -> (Vec<bool>, Vec<PsuInfo>) {
    let mut fan_present = Vec::new();
    let mut psus = vec![PSU_UNKNOWN; slots];

    if let Some(dir) = hotplug {
        // fanN presence bits are contiguous, one per drawer slot. Hard cap
        // well above the biggest platform (6 drawers).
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

    for &(slot, dir) in psu_chips {
        let Some(psu) = psus.get_mut(slot) else {
            continue;
        };
        psu.fan_rpm = read_u32(&dir.join("fan1_input"));
        // PMBus defines exactly three temperature registers
        // (READ_TEMPERATURE_1..3 -> temp1..temp3); which exist varies by
        // PSU model (inlet/hotspot/outlet), so report the hottest.
        psu.temp_mc = (1..=3u32)
            .filter_map(|i| read_mc(&dir.join(format!("temp{i}_input"))))
            .max();
        // power1 = AC input (microwatts on PMBus hwmon).
        psu.power_mw = read_u32(&dir.join("power1_input")).map(|uw| uw / 1000);
    }

    (fan_present, psus)
}

pub fn read_platform(model: SwitchModel) -> PlatformStatus {
    let def = model.def();
    let dirs = hwmon_dirs();
    let by_name = |want: &str| dirs.iter().find(|d| chip_name(d) == want);

    // Partition the chips up front — `name` is an in-memory attribute, so
    // this costs nothing next to the sensor reads below.
    let fan_chip = switch_chip(&dirs);
    let hotplug = dirs.iter().find(|d| d.join("psu1").exists());
    let coretemp = by_name("coretemp");
    let jc42 = by_name("jc42");

    // Inventory from the platform table. Unrecognized hardware gets no
    // port temps and no PSU slots; the UI skips its FRU view entirely.
    let ports = def.map_or(0, |d| d.ports as usize);
    let psu_slots = def.map_or(0, |d| d.psu_slots as usize);

    // PSU PMBus chips, mapped to slots by i2c address (wired to the slot
    // connector, so this survives PSU vendor swaps).
    let psus = def.map_or(&[][..], |d| d.psus);
    let psu_chips: Vec<(usize, &PathBuf)> = dirs
        .iter()
        .filter_map(|d| {
            let (bus, addr) = i2c_dev_of(d)?;
            let slot = psus
                .iter()
                .find(|p| (p.bus, p.addr) == (bus, addr))
                .map(|p| (p.slot - 1) as usize)?;
            (slot < psu_slots).then_some((slot, d))
        })
        .collect();

    // The groups sit behind independent buses (mlxsw firmware channel,
    // PSU PMBus i2c, CPU MSRs + DIMM i2c), so read them concurrently —
    // wall time is the slowest group instead of the sum (~13ms serial on
    // the SN2410, dominated by port temps and PMBus).
    std::thread::scope(|s| {
        let switch_chip = s.spawn(|| read_switch_chip(fan_chip, ports));
        let power = s.spawn(|| read_power(hotplug, &psu_chips, psu_slots));
        let extra = s.spawn(|| read_model_sensors(def));
        let cpu_dimm = s.spawn(|| {
            (
                coretemp.and_then(|d| read_mc(&d.join("temp1_input"))),
                jc42.and_then(|d| read_mc(&d.join("temp1_input"))),
            )
        });

        let switch_chip = switch_chip
            .join()
            .unwrap_or_else(|_| read_switch_chip(None, 0));
        let (fan_present, psus) = power
            .join()
            .unwrap_or_else(|_| read_power(None, &[], psu_slots));
        let (ambient_mc, rails) = extra.join().unwrap_or_default();
        let (cpu_mc, dimm_mc) = cpu_dimm.join().unwrap_or((None, None));

        PlatformStatus {
            fans: switch_chip.fans,
            fan_present,
            duty_percent: switch_chip.duty_percent,
            psus,
            cpu_mc,
            asic_mc: switch_chip.asic_mc,
            dimm_mc,
            ambient_mc,
            rails,
            port_temp_mc: switch_chip.port_temp_mc,
        }
    })
}
