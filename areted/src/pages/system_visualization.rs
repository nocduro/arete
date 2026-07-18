//! System visualization: SVG renderings of the SN2410 port side (cages
//! colored by link state and speed) and FRU side (fans, PSUs, mgmt ports),
//! embedded on the dashboard and refreshed via an htmx morph poll.

use maud::{Markup, html};
use netlink_arena::{Bump, FullInterface, types::OperState};
use salvo::prelude::*;

use crate::{
    config::{daemon::SharedSwitch, dataplane::PortSpeed},
    hwmon::{PlatformStatus, PsuInfo, PsuStatus},
    page::Fragment,
};

// --- SN2410 panel model ---
//
// Port side: 48x SFP28 in 24 columns (odd port on top, even below), then
// 8x QSFP28 in 4 columns, same odd/even arrangement. FRU side (rear):
// mgmt ports (eth0/eth1), fan modules, two PSUs. Coordinates are SVG user
// units; both views share PANEL_W so they render at the same scale.

const PANEL_W: i32 = 620;
const PANEL_H: i32 = 60;

const SFP_W: i32 = 18;
const SFP_H: i32 = 16;
const SFP_PITCH: i32 = 20;
const SFP_COLS: u32 = 24;
const SFP_X0: i32 = 10;

const QSFP_W: i32 = 24;
const QSFP_H: i32 = 16;
const QSFP_PITCH: i32 = 27;
const QSFP_COLS: u32 = 4;
const QSFP_X0: i32 = SFP_X0 + SFP_COLS as i32 * SFP_PITCH + 16;
const QSFP_FIRST: u32 = 49;

const REAR_H: i32 = 60;
/// Physical fan modules drawn on the rear view. Tacho readings are
/// distributed across these evenly (two rotors per module read as a pair).
const FAN_MODULES: usize = 4;
/// Below this rpm a fan is drawn as stopped.
const FAN_SPIN_MIN_RPM: u32 = 100;

/// Vertical centers of the two cage rows.
const ROW_CENTER: [i32; 2] = [18, 42];

const CHASSIS_FILL: &str = "#31363d";
const CHASSIS_STROKE: &str = "#1c1f24";
const CAGE_EMPTY_FILL: &str = "#23272d";
const CAGE_STROKE: &str = "#454c56";
const TEXT_DIM: &str = "#88919c";
const TEXT_DARK: &str = "#101418";

/// Speed buckets and their fills, ordered for the legend. Fills are all
/// light enough to carry dark label text; hue plus lightness separate
/// neighbours so no pair relies on hue alone.
const SPEED_COLORS: &[(u32, &str, &str)] = &[
    (1_000, "1G", "#9aa3b2"),
    (10_000, "10G", "#66aef5"),
    (25_000, "25G", "#46cf7d"),
    (40_000, "40G", "#e5c04b"),
    (50_000, "50G", "#ef9a51"),
    (100_000, "100G", "#bd85f7"),
];
const SPEED_OTHER: &str = "#45c5d2";

fn speed_fill(mbps: u32) -> &'static str {
    SPEED_COLORS
        .iter()
        .find(|(v, _, _)| *v == mbps)
        .map(|(_, _, c)| *c)
        .unwrap_or(SPEED_OTHER)
}

fn speed_label(mbps: u32) -> String {
    match PortSpeed::from_kernel(mbps) {
        Some(s) => s.to_string(),
        None => format!("{mbps} Mb/s"),
    }
}

/// "swp13" -> 13, "swp49s1" -> 49 (split ports map to their parent cage).
fn cage_of(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("swp")?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn linked(p: &FullInterface) -> bool {
    p.carrier == Some(1) || p.oper_state == OperState::Up
}

/// One cage: rect + centered label + native tooltip listing every member
/// interface (split ports share a cage). `members` is empty when the kernel
/// has no interface for this position; `name` identifies the cage in that
/// case, `text` is what's drawn inside (empty for the small mgmt cages).
/// `temp_mc` is the module's thermal sensor reading, when it has one.
fn cage(
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    name: &str,
    text: &str,
    members: &[&FullInterface],
    temp_mc: Option<i32>,
) -> Markup {
    let speed = members
        .iter()
        .filter(|p| linked(p))
        .filter_map(|p| p.speed)
        .max();
    let admin_up = members.iter().any(|p| p.is_admin_up());

    let (fill, text_fill) = match speed {
        Some(mbps) => (speed_fill(mbps), TEXT_DARK),
        None => (CAGE_EMPTY_FILL, TEXT_DIM),
    };
    // Dashed outline marks a cage whose members are all admin-disabled.
    let dashed = !members.is_empty() && !admin_up;

    let mut tooltip = if members.is_empty() {
        format!("{name}: not present")
    } else {
        members
            .iter()
            .map(|p| {
                let speed = p.speed.map(speed_label).unwrap_or_default();
                let admin = if p.is_admin_up() { "" } else { ", admin down" };
                format!("{}: {} {}{}", p.name, p.oper_state, speed, admin)
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    if let Some(mc) = temp_mc {
        tooltip = format!("{tooltip}\nmodule {}", fmt_mc(mc));
    }

    html! {
        g {
            title { (tooltip) }
            rect x=(x) y=(y) width=(w) height=(h) rx="1"
                fill=(fill)
                stroke=(CAGE_STROKE)
                stroke-dasharray=[dashed.then_some("2 1.5")] {}
            text x=(x + w / 2) y=(y + h / 2)
                text-anchor="middle" dominant-baseline="central"
                font-size="7" fill=(text_fill) { (text) }
        }
    }
}

fn panel_svg(ifaces: &[FullInterface], port_temp_mc: &[Option<i32>]) -> Markup {
    // Cage number -> member interfaces (index 0 unused; 1..=56).
    let mut cages: [Vec<&FullInterface>; 57] = std::array::from_fn(|_| Vec::new());
    for p in ifaces {
        if let Some(n) = cage_of(p.name)
            && let Some(slot) = cages.get_mut(n as usize)
        {
            slot.push(p);
        }
    }

    html! {
        svg viewBox=(format!("0 0 {PANEL_W} {PANEL_H}")) width="100%"
            role="img" aria-label="SN2410 front panel"
            style="font-family: inherit; display: block; cursor: default; user-select: none; -webkit-user-select: none" {
            rect x="0" y="0" width=(PANEL_W) height=(PANEL_H) rx="2"
                fill=(CHASSIS_FILL) stroke=(CHASSIS_STROKE) {}

            // SFP28 block: ports 1-48
            @for col in 0..SFP_COLS {
                @let x = SFP_X0 + col as i32 * SFP_PITCH;
                @for row in 0..2u32 {
                    @let num = col * 2 + row + 1;
                    @let y = ROW_CENTER[row as usize] - SFP_H / 2;
                    @let label = num.to_string();
                    @let temp = port_temp_mc.get(num as usize - 1).copied().flatten();
                    (cage(x, y, SFP_W, SFP_H, &format!("swp{num}"), &label, &cages[num as usize], temp))
                }
            }

            // QSFP28 block: ports 49-56
            @for col in 0..QSFP_COLS {
                @let x = QSFP_X0 + col as i32 * QSFP_PITCH;
                @for row in 0..2u32 {
                    @let num = QSFP_FIRST + col * 2 + row;
                    @let y = ROW_CENTER[row as usize] - QSFP_H / 2;
                    @let label = num.to_string();
                    @let temp = port_temp_mc.get(num as usize - 1).copied().flatten();
                    (cage(x, y, QSFP_W, QSFP_H, &format!("swp{num}"), &label, &cages[num as usize], temp))
                }
            }
        }
    }
}

fn fmt_rpm(rpm: u32) -> String {
    if rpm >= 1000 {
        format!("{:.1}k", rpm as f32 / 1000.0)
    } else {
        rpm.to_string()
    }
}

fn fmt_mc(mc: i32) -> String {
    format!("{}°C", (mc as f32 / 1000.0).round() as i32)
}

/// Fan rotor: housing circle, three blades, hub. `scale` sizes it (1.0 for
/// chassis fan modules, smaller for the PSU fan). Spin is constant-rate so
/// the animation markup never changes between polls — the morph swap then
/// leaves it untouched and the spin stays continuous; real speed belongs
/// in the adjacent label.
fn spinner(cx: i32, cy: i32, scale: f32, spinning: bool) -> Markup {
    let s = |v: f32| (v * scale * 100.0).round() / 100.0;
    html! {
        circle cx=(cx) cy=(cy) r=(s(13.5)) fill="none" stroke=(CAGE_STROKE) {}
        g {
            @for angle in [0, 120, 240] {
                ellipse cx=(cx) cy=(cy as f32 - s(7.0)) rx=(s(3.8)) ry=(s(6.8)) fill="#5c6672"
                    transform=(format!("rotate({angle} {cx} {cy})")) {}
            }
            @if spinning {
                animateTransform attributeName="transform" type="rotate"
                    from=(format!("0 {cx} {cy}")) to=(format!("360 {cx} {cy}"))
                    dur="1.2s" repeatCount="indefinite" {}
            }
        }
        circle cx=(cx) cy=(cy) r=(s(2.5)) fill=(TEXT_DIM) {}
    }
}

/// One chassis fan module. `tachos` holds this module's share of the
/// tachometer readings (typically two rotors); `present` comes from the
/// hotplug driver (None when presence isn't readable). A removed module
/// draws as a dashed empty slot with no rotor.
fn fan_module(x: i32, num: usize, tachos: &[u32], present: Option<bool>) -> Markup {
    let rpm = tachos.iter().copied().max();
    let cx = x + 27;
    let cy = 25;
    let removed = present == Some(false);

    let tooltip = if removed {
        format!("FAN{num}: not present")
    } else if tachos.is_empty() {
        format!("FAN{num}: no data")
    } else {
        let rpms = tachos
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join(" / ");
        format!("FAN{num}: {rpms} rpm")
    };
    let label = if removed {
        format!("FAN{num} absent")
    } else {
        match rpm {
            Some(r) => format!("FAN{num} {}", fmt_rpm(r)),
            None => format!("FAN{num} n/a"),
        }
    };
    let spinning = rpm.is_some_and(|r| r > FAN_SPIN_MIN_RPM);

    html! {
        g {
            title { (tooltip) }
            rect x=(x) y="8" width="54" height="44" rx="1.5"
                fill=(CAGE_EMPTY_FILL) stroke=(CAGE_STROKE)
                stroke-dasharray=[removed.then_some("2 1.5")] {}
            @if !removed {
                (spinner(cx, cy, 1.0, spinning))
            }
            text x=(cx) y="48" text-anchor="middle" font-size="5.5" fill=(TEXT_DIM) { (label) }
        }
    }
}

fn psu_module(x: i32, num: usize, info: PsuInfo) -> Markup {
    let (label, bar) = match info.status {
        PsuStatus::Ok => ("OK", "#2f9e5f"),
        PsuStatus::NoPower => ("no power", "#e05561"),
        PsuStatus::Absent => ("absent", CAGE_STROKE),
        PsuStatus::Unknown => ("n/a", CAGE_STROKE),
    };
    // Third line: whatever internals the PMBus gives us (powered PSUs only).
    let internals = [
        info.temp_mc.map(fmt_mc),
        info.fan_rpm.map(|r| format!("{} rpm", fmt_rpm(r))),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" · ");

    let mut tooltip = format!("PSU{num}: {label}");
    if !internals.is_empty() {
        tooltip = format!("{tooltip}, {internals}");
    }
    let fan_on = info.fan_rpm.is_some_and(|r| r > FAN_SPIN_MIN_RPM);

    html! {
        g {
            title { (tooltip) }
            rect x=(x) y="8" width="115" height="44" rx="1.5"
                fill=(CAGE_EMPTY_FILL) stroke=(CAGE_STROKE)
                stroke-dasharray=[(info.status == PsuStatus::Absent).then_some("2 1.5")] {}
            rect x=(x + 3) y="11" width="4" height="38" rx="1" fill=(bar) {}
            (spinner(x + 24, 30, 0.65, fan_on))
            text x=(x + 72) y="21" text-anchor="middle" font-size="7" fill=(TEXT_DIM) {
                (format!("PSU{num}"))
            }
            text x=(x + 72) y="33" text-anchor="middle" font-size="6" fill=(TEXT_DIM) { (label) }
            @if !internals.is_empty() {
                text x=(x + 72) y="45" text-anchor="middle" font-size="6" fill=(TEXT_DIM) {
                    (internals)
                }
            }
        }
    }
}

/// FRU side, left to right: PSU1, fan modules 1-4, mgmt ports, PSU2.
fn rear_svg(ifaces: &[FullInterface], platform: &PlatformStatus) -> Markup {
    let mgmt =
        |name: &str| -> Vec<&FullInterface> { ifaces.iter().filter(|p| p.name == name).collect() };
    // mlxsw tacho indices run right-to-left relative to the physical slots
    // (verified: pulling physical fan1 zeroes the last tacho pair), so
    // drawn module i reads tacho block FAN_MODULES-1-i. The hotplug
    // presence bits are in physical order (same experiment: fan1 -> 0)
    // and are indexed directly.
    let per_module = platform.fans.len().div_ceil(FAN_MODULES).max(1);
    let chunks: Vec<&[u32]> = platform.fans.chunks(per_module).collect();
    let tacho_of = |i: usize| FAN_MODULES - 1 - i;

    html! {
        svg viewBox=(format!("0 0 {PANEL_W} {REAR_H}")) width="100%"
            role="img" aria-label="SN2410 rear"
            style="font-family: inherit; display: block; cursor: default; user-select: none; -webkit-user-select: none" {
            rect x="0" y="0" width=(PANEL_W) height=(REAR_H) rx="2"
                fill=(CHASSIS_FILL) stroke=(CHASSIS_STROKE) {}

            (psu_module(14, 1, platform.psus[0]))

            @for i in 0..FAN_MODULES {
                @let tachos = chunks.get(tacho_of(i)).copied().unwrap_or(&[]);
                @let present = platform.fan_present.get(i).copied();
                (fan_module(145 + i as i32 * 62, i + 1, tachos, present))
            }

            // Mgmt RJ45s: fixed size, decoupled from the (scaled-up) port
            // cages, with room for the labels below.
            @for (i, name) in ["eth0", "eth1"].iter().enumerate() {
                @let x = 420 + i as i32 * 24;
                (cage(x, 11, 14, 12, name, "", &mgmt(name), None))
                text x=(x + 7) y="30" text-anchor="middle" font-size="5" fill=(TEXT_DIM) {
                    (name)
                }
            }
            text x="439" y="44" text-anchor="middle" font-size="5" fill=(TEXT_DIM) { "MGMT" }

            (psu_module(490, 2, platform.psus[1]))
        }
    }
}

fn legend() -> Markup {
    let chip = |color: &str, dashed: bool| {
        let border = if dashed {
            format!("1.5px dashed {TEXT_DIM}")
        } else {
            format!("1px solid {CAGE_STROKE}")
        };
        format!(
            "display:inline-block;width:0.9em;height:0.9em;border-radius:3px;\
             vertical-align:-0.1em;background:{color};border:{border}"
        )
    };
    html! {
        div style="display:flex;gap:1rem;flex-wrap:wrap;font-size:0.8rem;margin-top:0.5rem" {
            @for (_, label, color) in SPEED_COLORS {
                span { span style=(chip(color, false)) {} " " (label) }
            }
            span { span style=(chip(CAGE_EMPTY_FILL, false)) {} " no link" }
            span { span style=(chip(CAGE_EMPTY_FILL, true)) {} " admin down" }
        }
    }
}

fn render_panel(sw: &mut crate::config::daemon::Switch) -> Result<Markup, String> {
    // Sensor reads are firmware/i2c transactions (~6ms even parallelized
    // internally), so overlap them with the netlink dump: sensors on a
    // scoped thread, interfaces on this one, join before rendering.
    let arena = Bump::new();
    let (ifaces, platform) = std::thread::scope(|s| {
        let sensors = s.spawn(crate::hwmon::read_platform);
        let ifaces = sw.manager.dump_interfaces(&arena);
        (ifaces, sensors.join())
    });
    let ifaces = ifaces.map_err(|e| format!("netlink read: {e}"))?;
    let platform = platform.map_err(|_| "sensor read panicked".to_string())?;

    // System readout strip: temps plus fan duty, skipping whatever this
    // hardware doesn't expose.
    let readout = [
        platform.cpu_mc.map(|t| format!("CPU {}", fmt_mc(t))),
        platform.asic_mc.map(|t| format!("ASIC {}", fmt_mc(t))),
        platform.dimm_mc.map(|t| format!("RAM {}", fmt_mc(t))),
        platform.duty_percent.map(|d| format!("Fan duty {d}%")),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" · ");

    Ok(html! {
        (panel_svg(&ifaces, &platform.port_temp_mc))
        div style="height: 0.6rem" {}
        (rear_svg(&ifaces, &platform))
        @if !readout.is_empty() {
            p style="margin: 0.4rem 0 0" { small { (readout) } }
        }
    })
}

/// The embeddable visualization block: polled panel, legend, caption.
/// A render error surfaces inline so the host page still works. Pages
/// embedding this must put [`head_script`] in their `head_extra`.
pub fn content(sw: &mut crate::config::daemon::Switch) -> Markup {
    let rendered = render_panel(sw);
    html! {
        // morph (idiomorph) instead of a plain swap: unchanged elements are
        // left in the DOM, so the SMIL fan animation isn't restarted by the
        // poll and the spin stays continuous.
        div id="panel" hx-ext="morph" hx-get="/system/panel" hx-trigger="every 2s"
            hx-swap="morph:innerHTML" {
            @match rendered {
                Ok(m) => (m),
                Err(e) => p { small { "system visualization unavailable: " (e) } },
            }
        }
        (legend())
        p { small { "Port side above, FRU side below. Hover anything for details. Split ports share their parent cage. Updates every 2 s." } }
    }
}

/// Script tag for the idiomorph htmx extension the morph poll requires.
pub fn head_script() -> Markup {
    html! { script src="/static/idiomorph-ext.min.js" {} }
}

#[handler]
pub async fn panel(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut sw = switch.lock().await;

    match render_panel(&mut sw) {
        Ok(m) => res.render(Fragment(m)),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(e);
        }
    }
}
