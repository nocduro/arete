#![allow(unused)]
use crate::config::dataplane::{BreakoutMode, PortSpeed};

pub struct PortCapabilities {
    speeds: &'static [PortSpeed],
    breakout_modes: &'static [BreakoutMode],
    max_mtu: u16,
}

struct SwitchModel {
    name: &'static str,
    ports: &'static [PortCapabilities],
}

const BASET1G: &PortCapabilities = {
    &PortCapabilities {
        speeds: &[
            PortSpeed::S10M,
            PortSpeed::S100M,
            PortSpeed::S1G,
            PortSpeed::Auto,
        ],
        breakout_modes: &[],
        max_mtu: 1536, // TODO: verify
    }
};

const SFP28: &PortCapabilities = {
    &PortCapabilities {
        speeds: &[
            PortSpeed::S1G,
            PortSpeed::S10G,
            PortSpeed::S25G,
            PortSpeed::Auto,
        ],
        breakout_modes: &[],
        max_mtu: 9216,
    }
};

const QSFP28: &PortCapabilities = {
    &PortCapabilities {
        speeds: &[PortSpeed::S40G, PortSpeed::S100G, PortSpeed::Auto],
        breakout_modes: &[
            BreakoutMode::B4x10G,
            BreakoutMode::B4x25G,
            BreakoutMode::B2x50G,
        ],
        max_mtu: 9216,
    }
};

const SN2410_PORTS: [&PortCapabilities; 56] = {
    let mut ports = [SFP28; 56];
    let mut i = 48;
    while i < 56 {
        ports[i] = QSFP28;
        i += 1;
    }
    ports
};

const SN2700_PORTS: [&PortCapabilities; 32] = [QSFP28; 32];
const SN2100_PORTS: [&PortCapabilities; 16] = [QSFP28; 16];

const SN2010_PORTS: [&PortCapabilities; 22] = {
    let mut ports = [SFP28; 22];
    let mut i = 18;
    while i < 22 {
        ports[i] = QSFP28;
        i += 1;
    }
    ports
};

const SN2201_PORTS: [&PortCapabilities; 52] = {
    let mut ports = [BASET1G; 52];
    let mut i = 48;
    while i < 52 {
        ports[i] = QSFP28;
        i += 1;
    }
    ports
};
