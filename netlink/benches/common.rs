// Benchmark cases shared by `parse` (timing) and `allocs` (heap and arena
// usage). Inputs are the captured kernel replies in `testdata/`, plus a
// synthetic 976-link dump made by repeating the switch dump with fresh
// interface indexes. Only the `run` functions touch the crate's API, so they
// are the one place to update when that API changes.

#![allow(dead_code)]

use std::hint::black_box;

use bumpalo::Bump;
use netlink_arena::Request;
use netlink_arena::protocol::ethtool::link_mode::{
    LinkModesConfig, SetLinkModes, parse_linkmodes_dump, parse_linkmodes_get,
};
use netlink_arena::protocol::genetlink::parse_family_id;
use netlink_arena::protocol::rtnetlink::bridge_vlan::{AddBridgeVlans, parse_bridge_vlan_dump};
use netlink_arena::protocol::rtnetlink::link::{DumpLinks, parse_link_dump, parse_link_get};
use netlink_arena::types::BridgeVlanEntry;

pub struct Case {
    pub name: &'static str,
    pub input: Vec<u8>,
    pub run: fn(&Bump, &[u8]),
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The switch link dump repeated `copies` times. Each copy's interface
/// indexes are offset by 1000 so the dump stays sorted-unique; one
/// NLMSG_DONE ends it.
fn big_link_dump(copies: u32) -> Vec<u8> {
    let src = fixture("switch_link_dump.fixture");
    let mut msgs = Vec::new();
    let mut done = Vec::new();
    let mut off = 0;
    while off + 16 <= src.len() {
        let len = u32::from_ne_bytes(src[off..off + 4].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes([src[off + 4], src[off + 5]]);
        let msg = &src[off..off + len];
        if ty == 16 {
            msgs.push(msg.to_vec());
        } else if ty == 3 {
            done = msg.to_vec();
        }
        off += (len + 3) & !3;
    }
    let mut out = Vec::new();
    for k in 0..copies {
        for m in &msgs {
            let mut m = m.clone();
            // ifinfomsg.ifi_index sits 4 bytes into the payload.
            let idx = i32::from_ne_bytes(m[20..24].try_into().unwrap()) + (k * 1000) as i32;
            m[20..24].copy_from_slice(&idx.to_ne_bytes());
            out.extend_from_slice(&m);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        }
    }
    out.extend_from_slice(&done);
    out
}

/// Keep a parse result alive past the measurement. It lives in the
/// arena, so forgetting it leaks nothing; dropping it could hand its
/// last allocation back to the arena before `allocs` reads the usage.
fn keep<T>(value: T) {
    std::mem::forget(black_box(value));
}

fn link_dump(a: &Bump, d: &[u8]) {
    keep(parse_link_dump(a, d).unwrap());
}
fn link_get(a: &Bump, d: &[u8]) {
    keep(parse_link_get(a, d).unwrap().unwrap());
}
fn bridge_vlan_dump(a: &Bump, d: &[u8]) {
    keep(parse_bridge_vlan_dump(a, d).unwrap());
}
fn linkmodes_dump(a: &Bump, d: &[u8]) {
    keep(parse_linkmodes_dump(a, d).unwrap());
}
fn linkmodes_get(a: &Bump, d: &[u8]) {
    keep(parse_linkmodes_get(a, d).unwrap().unwrap());
}
fn family_id(_: &Bump, d: &[u8]) {
    keep(parse_family_id(d).unwrap());
}

fn build_dump_links(_: &Bump, _: &[u8]) {
    let mut buf = Vec::with_capacity(64);
    DumpLinks.write(&mut buf, 1, 0);
    black_box(buf);
}
fn build_add_4094_vlans(_: &Bump, _: &[u8]) {
    let vlans: [BridgeVlanEntry; 4094] =
        std::array::from_fn(|i| BridgeVlanEntry::trunk_tagged(i as u16 + 1));
    let mut buf = Vec::with_capacity(40 * 1024);
    AddBridgeVlans {
        index: 3,
        vlans: &vlans,
        on_self: false,
    }
    .write(&mut buf, 1, 0);
    black_box(buf);
}
fn build_set_linkmodes_125(_: &Bump, _: &[u8]) {
    let bits: [u32; 125] = std::array::from_fn(|i| i as u32);
    let cmd = SetLinkModes {
        index: 5,
        config: LinkModesConfig::Auto { advertise: &bits },
    };
    let mut buf = Vec::with_capacity(4 * 1024);
    cmd.write(&mut buf, 1, 0x14);
    black_box(buf);
}

pub fn cases() -> Vec<Case> {
    let c = |name, input, run| Case { name, input, run };
    vec![
        c(
            "link_dump/desktop_3",
            fixture("desktop_link_dump.fixture"),
            link_dump as fn(&Bump, &[u8]),
        ),
        c(
            "link_dump/switch_61",
            fixture("switch_link_dump.fixture"),
            link_dump,
        ),
        c("link_dump/synthetic_976", big_link_dump(16), link_dump),
        c(
            "link_get/desktop",
            fixture("desktop_link_single_1.fixture"),
            link_get,
        ),
        c(
            "bridge_vlan_dump/switch",
            fixture("switch_bridge_vlan_dump.fixture"),
            bridge_vlan_dump,
        ),
        c(
            "linkmodes_dump/desktop",
            fixture("desktop_ethtool_linkmodes.fixture"),
            linkmodes_dump,
        ),
        c(
            "linkmodes_dump/switch",
            fixture("switch_ethtool_linkmodes.fixture"),
            linkmodes_dump,
        ),
        c(
            "linkmodes_get/desktop",
            fixture("desktop_ethtool_linkmodes_single_2.fixture"),
            linkmodes_get,
        ),
        c(
            "family_id/switch",
            fixture("switch_genetlink_family.fixture"),
            family_id,
        ),
        c("build/dump_links", vec![], build_dump_links),
        c("build/add_4094_vlans", vec![], build_add_4094_vlans),
        c("build/set_linkmodes_125", vec![], build_set_linkmodes_125),
    ]
}
