//! System visualization: SVG renderings of the switch port side (cages
//! colored by link state and speed) and FRU side (fans, PSUs, mgmt ports),
//! embedded on the dashboard and refreshed via an htmx morph poll.
//!
//! All geometry is computed from the model's [`PanelLayout`] (generated
//! per platform, hand-authored in tools/layouts.py where we know the
//! faceplate). Unrecognized hardware gets a plain strip of whatever swp
//! ports the kernel reports, and no FRU view.
//!
//! Generated with Fable 5

use std::collections::HashMap;

use maud::{Markup, html};
use netlink_arena::{Bump, FullInterface, types::OperState};
use salvo::prelude::*;

use crate::{
    config::{
        dataplane::PortSpeed,
        platforms_gen::{
            CageOrder, CageType, MgmtFace, PanelLayout, PanelWidth, PlatformDef, RearItem,
        },
    },
    hwmon::{PSU_UNKNOWN, PlatformStatus, PsuInfo, PsuStatus},
    page::Fragment,
    state::SharedSwitch,
};

// --- Panel geometry ---
//
// Both views share one viewBox width so they render at the same scale;
// a half-width chassis renders at width:50% to keep cage sizes
// comparable across models.

/// 1U panel height; the rear (FRU) view is always drawn at this height.
const PANEL_H: i32 = 60;
/// A 4-row (2U) front panel: taller than 1U but deliberately denser than
/// true scale so the cages don't spread out.
const PANEL_2U_H: i32 = 89;
const CAGE_H: i32 = 16;
const X0: i32 = 10;
/// Gap between cage blocks (and between rear FRU items).
const BLOCK_GAP: i32 = 16;
/// Extra gap between cage clusters inside a grouped block.
const GROUP_GAP: i32 = 8;

/// Rear FRU footprints, shared by the module draw fns and [`place_rear`]'s
/// cursor so drawing and placement can't drift apart.
const PSU_W: i32 = 115;
const FAN_W: i32 = 54;
/// Gap between adjacent fan modules.
const FAN_GAP: i32 = 8;

/// Cage width and column pitch per cage family.
fn cage_dims(cage: CageType) -> (i32, i32) {
    match cage {
        CageType::Rj45 => (14, 16),
        CageType::Sfp => (18, 20),
        // QSFP-class cages (incl. QSFP-DD/OSFP) share a footprint.
        _ => (24, 27),
    }
}

/// Vertical cage centers; 1-3 rows fit a 1U panel, 4 rows a 2U one.
fn row_centers(rows: u8) -> &'static [i32] {
    match rows {
        1 => &[30],
        2 => &[18, 42],
        3 => &[12, 30, 48],
        _ => &[13, 34, 55, 76],
    }
}

/// Total rows the front blocks span (rows + row_offset).
fn front_rows(layout: &PanelLayout) -> u8 {
    layout
        .front
        .iter()
        .map(|b| b.rows + b.row_offset)
        .max()
        .unwrap_or(2)
}

fn front_height(layout: &PanelLayout) -> i32 {
    if front_rows(layout) >= 4 {
        PANEL_2U_H
    } else {
        PANEL_H
    }
}

const SVG_STYLE: &str = "font-family: inherit; display: block; cursor: default; user-select: none; -webkit-user-select: none";

const CHASSIS_FILL: &str = "#31363d";
const CHASSIS_STROKE: &str = "#1c1f24";
const CAGE_EMPTY_FILL: &str = "#23272d";
const CAGE_STROKE: &str = "#454c56";
const TEXT_DIM: &str = "#88919c";
const TEXT_DARK: &str = "#101418";

/// Speed buckets and their fills, ordered for the legend. Fills are all
/// light enough to carry dark label text (>=6:1) and deliberately muted
/// (~40% less chroma than full saturation) so a wall of linked ports
/// doesn't shout; the lost chroma distance is repaid as lightness spread
/// (yellow lighter, orange/blue darker), which keeps every adjacent pair
/// at least as separable as the old saturated set under normal vision
/// and protan/deutan simulation (OKLab dE, Machado 1.0).
const SPEED_COLORS: &[(u32, &str, &str)] = &[
    (1_000, "1G", "#9aa3b2"),
    (10_000, "10G", "#5d9bd8"),
    (25_000, "25G", "#60ae7f"),
    (40_000, "40G", "#cbb981"),
    (50_000, "50G", "#c38d5e"),
    (100_000, "100G", "#c1a4df"),
];
const SPEED_OTHER: &str = "#5ea7af";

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

/// One placed port cage, computed from the layout blocks.
struct CagePlace {
    x: i32,
    y: i32,
    w: i32,
    num: u32,
}

/// Walk the layout's front blocks into cage positions. Returns the
/// placements and the x cursor after the last block.
fn place_front(layout: &PanelLayout) -> (Vec<CagePlace>, i32) {
    // Row grid spans the tallest block (rows + offset), so a 2-row block
    // with row_offset 1 aligns to the bottom of a 3-row neighbour, and
    // row_offset 2 stacks a second bank below the first (2U).
    let centers = row_centers(front_rows(layout));

    let mut out = Vec::new();
    let mut x = X0;
    let mut max_x = X0;
    let mut prev_row_end = 0u8;
    for (bi, b) in layout.front.iter().enumerate() {
        // A block whose rows sit entirely below every previous block is a
        // new bank (e.g. the lower 32 ports of a 2U switch): restart at
        // the left edge instead of continuing rightward.
        if bi > 0 && b.row_offset >= prev_row_end {
            max_x = max_x.max(x);
            x = X0;
        } else if bi > 0 {
            x += BLOCK_GAP;
        }
        prev_row_end = prev_row_end.max(b.row_offset + b.rows);
        let (w, pitch) = cage_dims(b.cage);
        let rows = b.rows as u32;
        let cols = (b.count as u32).div_ceil(rows);
        let group_cols = if b.group > 0 {
            b.group as u32 / rows
        } else {
            0
        };
        for col in 0..cols {
            if group_cols > 0 && col > 0 && col.is_multiple_of(group_cols) {
                x += GROUP_GAP;
            }
            for row in 0..rows {
                let i = match b.order {
                    CageOrder::ColMajor => col * rows + row,
                    CageOrder::RowMajor => row * cols + col,
                };
                if i >= b.count as u32 {
                    continue;
                }
                let ci = (row as usize + b.row_offset as usize).min(centers.len() - 1);
                let y = centers[ci] - CAGE_H / 2;
                out.push(CagePlace {
                    x,
                    y,
                    w,
                    num: b.first as u32 + i,
                });
            }
            x += pitch;
        }
        // Cursor sits one pitch past the last cage; pull it back to the
        // cage's right edge so inter-block gaps are exact.
        x = x - pitch + w;
    }
    (out, max_x.max(x))
}

/// Horizontal pitch of the mgmt RJ45 cages (cage width 14 + gap).
const MGMT_PITCH: i32 = 24;

/// Cluster width: last cage's right edge (pitch minus trailing gap).
fn mgmt_width(count: u8) -> i32 {
    count as i32 * MGMT_PITCH - 10
}

/// Mgmt RJ45 cluster (ethN cages + labels + caption). `y_off` shifts it
/// down to center it on panels taller than 1U. Returns its width.
fn mgmt_cluster(x: i32, y_off: i32, count: u8, ifaces: &[FullInterface]) -> (Markup, i32) {
    let mgmt =
        |name: &str| -> Vec<&FullInterface> { ifaces.iter().filter(|p| p.name == name).collect() };
    let width = mgmt_width(count);
    let markup = html! {
        @for i in 0..count as usize {
            @let name = format!("eth{i}");
            @let cx = x + i as i32 * MGMT_PITCH;
            (cage(cx, 11 + y_off, 14, 12, &name, "", &mgmt(&name), None))
            text x=(cx + 7) y=(30 + y_off) text-anchor="middle" font-size="5" fill=(TEXT_DIM) {
                (name)
            }
        }
        text x=(x + width / 2) y=(44 + y_off) text-anchor="middle" font-size="5" fill=(TEXT_DIM) {
            "MGMT"
        }
    };
    (markup, width)
}

/// Cage number -> member interfaces (split ports share their parent
/// cage). Keyed by map, not index: cage numbers come from kernel
/// interface names, which must never size an allocation.
fn cage_members<'a, 'b>(
    ifaces: &'a [FullInterface<'b>],
) -> HashMap<u32, Vec<&'a FullInterface<'b>>> {
    let mut cages: HashMap<u32, Vec<_>> = HashMap::new();
    for p in ifaces {
        if let Some(n) = cage_of(p.name) {
            cages.entry(n).or_default().push(p);
        }
    }
    cages
}

/// `places`/`front_end` come from [`place_front`], computed once by the
/// caller (which also needs `front_end` for the shared panel width).
fn panel_svg(
    name: &str,
    layout: &PanelLayout,
    panel_w: i32,
    places: &[CagePlace],
    front_end: i32,
    ifaces: &[FullInterface],
    port_temp_mc: &[Option<i32>],
) -> Markup {
    let cages = cage_members(ifaces);

    let panel_h = front_height(layout);
    html! {
        svg viewBox=(format!("0 0 {panel_w} {panel_h}")) width=(svg_width(layout))
            role="img" aria-label=(format!("{name} front panel"))
            style=(SVG_STYLE) {
            rect x="0" y="0" width=(panel_w) height=(panel_h) rx="2"
                fill=(CHASSIS_FILL) stroke=(CHASSIS_STROKE) {}

            @for p in places {
                // Cage numbers are 1-based; a layout yielding cage 0 renders
                // without a temperature instead of underflowing.
                @let temp = (p.num as usize)
                    .checked_sub(1)
                    .and_then(|i| port_temp_mc.get(i))
                    .copied()
                    .flatten();
                @let members = cages.get(&p.num).map_or(&[][..], |v| v.as_slice());
                (cage(p.x, p.y, p.w, CAGE_H, &format!("swp{}", p.num), &p.num.to_string(), members, temp))
            }

            @if layout.mgmt_face == MgmtFace::Front {
                (mgmt_cluster(front_end + BLOCK_GAP, (panel_h - PANEL_H) / 2, layout.mgmt_count, ifaces).0)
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

fn fmt_w(mw: u32) -> String {
    format!("{}W", (mw as f32 / 1000.0).round() as u32)
}

/// Fan rotor: housing circle, three blades, hub. `scale` sizes it (1.0 for
/// chassis fan modules, smaller for the PSU fan). Spin is the `fan-spin`
/// CSS animation (see page.rs): constant-rate so the markup never changes
/// between polls — the morph swap then leaves the node untouched and the
/// spin stays continuous — and CSS (unlike SMIL) honours
/// prefers-reduced-motion via the stylesheet. Real speed belongs in the
/// adjacent label; a stopped fan draws with the blades frozen.
fn spinner(cx: i32, cy: i32, scale: f32, spinning: bool) -> Markup {
    let s = |v: f32| (v * scale * 100.0).round() / 100.0;
    html! {
        circle cx=(cx) cy=(cy) r=(s(13.5)) fill="none" stroke=(CAGE_STROKE) {}
        // transform-origin is in viewBox units (SVG's default
        // transform-box: view-box), pinning the rotation to the hub.
        g class=[spinning.then_some("fan-spin")]
            style=(format!("transform-origin: {cx}px {cy}px")) {
            @for angle in [0, 120, 240] {
                ellipse cx=(cx) cy=(cy as f32 - s(7.0)) rx=(s(3.8)) ry=(s(6.8)) fill="#5c6672"
                    transform=(format!("rotate({angle} {cx} {cy})")) {}
            }
        }
        circle cx=(cx) cy=(cy) r=(s(2.5)) fill=(TEXT_DIM) {}
    }
}

/// Below this rpm a fan is drawn as stopped.
const FAN_SPIN_MIN_RPM: u32 = 100;

/// One chassis fan module. `tachos` holds this module's share of the
/// tachometer readings (typically two rotors); `present` comes from the
/// hotplug driver (None when presence isn't readable). A removed module
/// draws as a dashed empty slot with no rotor.
fn fan_module(x: i32, num: usize, tachos: &[u32], present: Option<bool>) -> Markup {
    let rpm = tachos.iter().copied().max();
    let cx = x + FAN_W / 2;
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
            rect x=(x) y="8" width=(FAN_W) height="44" rx="1.5"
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
        info.power_mw.map(fmt_w),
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
            rect x=(x) y="8" width=(PSU_W) height="44" rx="1.5"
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

/// FRU side: walk the layout's rear items left to right. Returns the
/// markup pieces and the x cursor after the last item.
fn place_rear(
    layout: &PanelLayout,
    drawers: usize,
    ifaces: &[FullInterface],
    platform: &PlatformStatus,
) -> (Vec<Markup>, i32) {
    // mlxsw tacho indices run right-to-left relative to the physical slots
    // (verified on the SN2410: pulling physical fan1 zeroes the last tacho
    // pair), so drawn module i reads tacho block drawers-1-i. The hotplug
    // presence bits are in physical order (same experiment: fan1 -> 0) and
    // are indexed directly.
    let per_module = platform.fans.len().div_ceil(drawers).max(1);
    let chunks: Vec<&[u32]> = platform.fans.chunks(per_module).collect();
    let tacho_of = |i: usize| drawers - 1 - i;

    let mut out = Vec::new();
    let mut x = 14;
    for (ii, item) in layout.rear.iter().enumerate() {
        if ii > 0 {
            x += BLOCK_GAP;
        }
        match item {
            RearItem::Psu(slot) => {
                let slot = *slot as usize;
                let info = platform.psus.get(slot - 1).copied().unwrap_or(PSU_UNKNOWN);
                out.push(psu_module(x, slot, info));
                x += PSU_W;
            }
            RearItem::Fans => {
                for i in 0..drawers {
                    let tachos = chunks.get(tacho_of(i)).copied().unwrap_or(&[]);
                    let present = platform.fan_present.get(i).copied();
                    out.push(fan_module(x, i + 1, tachos, present));
                    x += FAN_W + FAN_GAP;
                }
                x -= FAN_GAP; // trailing intra-fan gap
            }
            RearItem::Mgmt => {
                let (markup, w) = mgmt_cluster(x, 0, layout.mgmt_count, ifaces);
                out.push(markup);
                x += w;
            }
        }
    }
    (out, x)
}

fn rear_svg(name: &str, layout: &PanelLayout, panel_w: i32, rear_items: Vec<Markup>) -> Markup {
    html! {
        svg viewBox=(format!("0 0 {panel_w} {PANEL_H}")) width=(svg_width(layout))
            role="img" aria-label=(format!("{name} rear"))
            style=(SVG_STYLE) {
            rect x="0" y="0" width=(panel_w) height=(PANEL_H) rx="2"
                fill=(CHASSIS_FILL) stroke=(CHASSIS_STROKE) {}
            @for item in &rear_items { (item) }
        }
    }
}

/// Half-width chassis render at half scale so cages stay comparable.
fn svg_width(layout: &PanelLayout) -> &'static str {
    match layout.width {
        PanelWidth::Full => "100%",
        PanelWidth::Half => "50%",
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

/// Unrecognized hardware: no platform table entry to draw from, so
/// render whatever swp ports the kernel reports as a plain two-row
/// strip (SFP footprint) and skip the FRU view entirely.
fn fallback_panel(ifaces: &[FullInterface]) -> Markup {
    let mut nums: Vec<u32> = ifaces.iter().filter_map(|p| cage_of(p.name)).collect();
    nums.sort_unstable();
    nums.dedup();

    if nums.is_empty() {
        return html! {
            p style="margin: 0" { small { "Unrecognized platform; no switch ports detected." } }
        };
    }

    let (w, pitch) = cage_dims(CageType::Sfp);
    let centers = row_centers(2);
    let cols = nums.len().div_ceil(2) as i32;
    let panel_w = 2 * X0 + (cols - 1) * pitch + w;
    let cages = cage_members(ifaces);

    html! {
        svg viewBox=(format!("0 0 {panel_w} {PANEL_H}")) width="100%"
            role="img" aria-label="detected switch ports"
            style=(SVG_STYLE) {
            rect x="0" y="0" width=(panel_w) height=(PANEL_H) rx="2"
                fill=(CHASSIS_FILL) stroke=(CHASSIS_STROKE) {}
            @for (i, num) in nums.iter().enumerate() {
                @let x = X0 + (i as i32 / 2) * pitch;
                @let y = centers[i % 2] - CAGE_H / 2;
                @let members = cages.get(num).map_or(&[][..], |v| v.as_slice());
                (cage(x, y, w, CAGE_H, &format!("swp{num}"), &num.to_string(), members, None))
            }
        }
        p style="margin: 0.4rem 0 0" { small { "Unrecognized platform — showing detected ports." } }
    }
}

/// Front + rear SVGs for a platform (fallback strip when `def` is None),
/// sharing one viewBox width so both views render at the same scale.
/// Works on live or synthetic data.
pub(crate) fn panel_pair(
    def: Option<&PlatformDef>,
    ifaces: &[FullInterface],
    platform: &PlatformStatus,
) -> Markup {
    let Some(def) = def else {
        return fallback_panel(ifaces);
    };
    let layout = &def.layout;
    let (places, front_end) = place_front(layout);
    let mut front_w = front_end;
    if layout.mgmt_face == MgmtFace::Front {
        front_w += BLOCK_GAP + mgmt_width(layout.mgmt_count);
    }
    let (rear_items, rear_end) = place_rear(layout, def.fan_drawers as usize, ifaces, platform);
    let panel_w = front_w.max(rear_end) + X0;

    html! {
        (panel_svg(def.name, layout, panel_w, &places, front_end, ifaces, &platform.port_temp_mc))
        div style="height: 0.6rem" {}
        (rear_svg(def.name, layout, panel_w, rear_items))
    }
}

/// Readout strips under the panels: temps + fan duty, then voltage
/// rails; either line disappears when the hardware exposes nothing.
pub(crate) fn readout_markup(platform: &PlatformStatus) -> Markup {
    // Wall draw: sum of AC input power over powered PSUs.
    let total_mw: u32 = platform.psus.iter().filter_map(|p| p.power_mw).sum();
    let mut readout: Vec<String> = [
        (total_mw > 0).then(|| format!("Power {}", fmt_w(total_mw))),
        platform.cpu_mc.map(|t| format!("CPU {}", fmt_mc(t))),
        platform.asic_mc.map(|t| format!("ASIC {}", fmt_mc(t))),
        platform.dimm_mc.map(|t| format!("RAM {}", fmt_mc(t))),
    ]
    .into_iter()
    .flatten()
    .collect();
    for (label, mc) in &platform.ambient_mc {
        readout.push(format!("{label} amb {}", fmt_mc(*mc)));
    }
    readout.extend(platform.duty_percent.map(|d| format!("Fan duty {d}%")));
    let readout = readout.join(" · ");

    // e.g. "PMB-1 0.9V VCORE (out) 0.96V"
    let rails = platform
        .rails
        .iter()
        .map(|r| format!("{} {:.2}V", r.label, r.mv as f32 / 1000.0))
        .collect::<Vec<_>>()
        .join(" · ");

    html! {
        @if !readout.is_empty() {
            p style="margin: 0.4rem 0 0" { small { (readout) } }
        }
        @if !rails.is_empty() {
            p style="margin: 0.1rem 0 0" { small { (rails) } }
        }
    }
}

fn render_panel(sw: &mut crate::state::Switch) -> Result<Markup, String> {
    // Sensor reads are firmware/i2c transactions (~6ms even parallelized
    // internally), so overlap them with the netlink dump: sensors on a
    // scoped thread, interfaces on this one, join before rendering.
    let arena = Bump::new();
    let model = sw.model;
    let (ifaces, platform) = std::thread::scope(|s| {
        let sensors = s.spawn(move || crate::hwmon::read_platform(model));
        let ifaces = sw.kernel.manager.dump_interfaces(&arena);
        (ifaces, sensors.join())
    });
    let ifaces = ifaces.map_err(|e| format!("netlink read: {e}"))?;
    // join() only errs if the sensor thread panicked, and release builds
    // ship panic=abort so the process is already dead before we get here;
    // re-raise rather than pretend it's contained. TODO: rethink whether
    // panic=abort is worth it vs letting handlers survive a panic.
    let platform = platform.unwrap_or_else(|e| std::panic::resume_unwind(e));

    Ok(html! {
        (panel_pair(model.def(), &ifaces, &platform))
        (readout_markup(&platform))
    })
}

/// The embeddable visualization block: polled panel, legend, caption.
/// A render error surfaces inline so the host page still works. Pages
/// embedding this must put [`head_script`] in their `head_extra`.
pub fn content(sw: &mut crate::state::Switch) -> Markup {
    let rendered = render_panel(sw);
    let caption = if sw.model.def().is_some() {
        "Port side above, FRU side below. Hover anything for details. Split ports share their parent cage. Updates every 2 s."
    } else {
        "Hover anything for details. Split ports share their parent cage. Updates every 2 s."
    };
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
        p { small { (caption) } }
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
