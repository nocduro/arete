//! Hidden debug page (/debug/panels, not linked from any nav): renders
//! every generated [`PlatformDef`] faceplate with synthetic interface and
//! sensor data, so layouts can be eyeballed without the hardware. New
//! platforms appear automatically once they're in the generated table.
//!
//! Generated with Fable 5

use maud::{Markup, html};
use netlink_arena::{Bump, FullInterface, types::OperState};
use salvo::prelude::*;

use crate::{
    config::platforms_gen::{PLATFORMS, PlatformDef, SensorKind},
    hwmon::{PlatformStatus, PsuInfo, PsuStatus, Rail},
    page::Page,
    pages::system_visualization,
};

/// Port states cycled across the faceplate: every speed bucket (200G
/// exercises the "other" colour), then no-link, admin-down; every
/// (cycle+1)th cage is left absent (no kernel interface).
const STATES: &[(bool, bool, Option<u32>)] = &[
    (true, true, Some(1_000)),
    (true, true, Some(10_000)),
    (true, true, Some(25_000)),
    (true, true, Some(40_000)),
    (true, true, Some(50_000)),
    (true, true, Some(100_000)),
    (true, true, Some(200_000)),
    (true, false, None),
    (false, false, None),
];

fn fake_iface<'a>(
    name: &'a str,
    admin_up: bool,
    oper_up: bool,
    speed: Option<u32>,
) -> FullInterface<'a> {
    FullInterface {
        name,
        index: 0,
        flags: admin_up as u32, // IFF_UP
        mtu: 9216,
        mac: None,
        oper_state: if oper_up {
            OperState::Up
        } else {
            OperState::Down
        },
        carrier: Some(oper_up as u8),
        master_index: None,
        master_kind: None,
        master_name: None,
        link_kind: None,
        link_data: None,
        speed,
        duplex: None,
        autoneg: None,
        lanes: None,
        supported_speeds: &[],
        advertised_speeds: &[],
        supported_speed_bits: &[],
        vlans: &[],
    }
}

/// Interfaces plus per-port module temps for one platform's faceplate.
fn fake_ifaces<'a>(
    arena: &'a Bump,
    def: &PlatformDef,
) -> (Vec<FullInterface<'a>>, Vec<Option<i32>>) {
    let mut ports: Vec<u32> = def
        .layout
        .front
        .iter()
        .flat_map(|b| b.first as u32..b.first as u32 + b.count as u32)
        .collect();
    ports.sort_unstable();

    let mut ifaces = Vec::new();
    let mut temps = vec![None; ports.last().copied().unwrap_or(0) as usize];
    for (i, num) in ports.iter().enumerate() {
        let slot = i % (STATES.len() + 1);
        let Some(&(admin_up, oper_up, speed)) = STATES.get(slot) else {
            continue; // absent cage
        };
        let name = arena.alloc_str(&format!("swp{num}"));
        ifaces.push(fake_iface(name, admin_up, oper_up, speed));
        if oper_up {
            temps[*num as usize - 1] = Some(28_000 + (num % 20) as i32 * 700);
        }
    }
    // Mgmt: eth0 up at 1G, any further ports admin-down.
    for m in 0..def.layout.mgmt_count {
        let name = arena.alloc_str(&format!("eth{m}"));
        ifaces.push(fake_iface(name, m == 0, m == 0, (m == 0).then_some(1_000)));
    }
    (ifaces, temps)
}

/// Rail voltage guessed from its label ("PMB-2 3.3V (out)" -> 3300 mV)
/// so the fake readout looks plausible.
fn label_mv(label: &str) -> u32 {
    label
        .split_whitespace()
        .filter_map(|w| w.strip_suffix('V')?.parse::<f32>().ok())
        .next()
        .map(|v| (v * 1000.0) as u32)
        .unwrap_or(1_000)
}

fn fake_platform(def: &'static PlatformDef, port_temp_mc: Vec<Option<i32>>) -> PlatformStatus {
    let drawers = def.fan_drawers as usize;
    let rotors = def.fans_per_drawer as usize;
    let psu_slots = def.psu_slots as usize;

    let mut ambient_mc = Vec::new();
    let mut rails = Vec::new();
    for s in def.sensors {
        for (chan, label, _) in s.channels {
            match s.kind {
                SensorKind::Ambient => {
                    ambient_mc.push((*label, 27_000 + ambient_mc.len() as i32 * 1500))
                }
                SensorKind::Rail if chan.starts_with("in") => rails.push(Rail {
                    label,
                    mv: label_mv(label),
                }),
                SensorKind::Rail => {}
            }
        }
    }

    PlatformStatus {
        fans: (0..drawers * rotors)
            .map(|i| 6_300 - (i as u32 % 2) * 850 - (i as u32 / 2) * 60)
            .collect(),
        fan_present: vec![true; drawers],
        duty_percent: Some(40),
        psus: (0..psu_slots)
            .map(|i| PsuInfo {
                status: PsuStatus::Ok,
                fan_rpm: Some(2_000 + i as u32 * 300),
                temp_mc: Some(39_000 + i as i32 * 1500),
                power_mw: Some(54_000 + i as u32 * 8_000),
            })
            .collect(),
        cpu_mc: Some(33_000),
        asic_mc: Some(41_000),
        dimm_mc: Some(28_000),
        ambient_mc,
        rails,
        port_temp_mc,
    }
}

fn one(def: &'static PlatformDef) -> Markup {
    let arena = Bump::new();
    let (ifaces, port_temps) = fake_ifaces(&arena, def);
    let platform = fake_platform(def, port_temps);

    html! {
        section style="margin-bottom: 1.5rem" {
            h3 style="margin-bottom: 0.4rem" {
                (def.name)
                @if !def.layout.authored {
                    " " small { "(generic layout)" }
                }
            }
            (system_visualization::panel_pair(Some(def), &ifaces, &platform))
            (system_visualization::readout_markup(&platform))
        }
    }
}

#[handler]
pub async fn panels(depot: &mut Depot, res: &mut Response) {
    let content = html! {
        h2 { "Platform faceplates" }
        p { small {
            "Every generated PlatformDef rendered with synthetic data: \
             port states cycle through all speed colours, no-link, admin-down, \
             and absent; fans/PSUs/sensors are faked as present and healthy. \
             Layouts marked \u{201c}generic\u{201d} are inferred, not authored \
             in tools/layouts.py."
        } }
        @for def in PLATFORMS {
            (one(def))
        }
    };
    res.render(Page::new("Panel debug", content).with_banner(super::confirm::page_banner(depot)));
}
