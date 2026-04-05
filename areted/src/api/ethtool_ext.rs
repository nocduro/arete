use ethtool::{
    EthtoolAttr, EthtoolFecAttr, EthtoolFecMode, EthtoolHeader, EthtoolLinkModeAttr, EthtoolMessage,
};

use crate::config::dataplane::{PortFec, PortSpeed};

pub trait EthToolMessageExt {
    fn fec_auto(&self) -> bool;
    fn fec_mode(&self) -> Option<PortFec>;
    /// Interface name this message is about
    fn if_name(&self) -> Option<&str>;
    /// Current speed in Mbps (e.g. 25000 for 25G)
    fn speed_raw(&self) -> Option<u32>;
    /// Current speed as PortSpeed enum
    fn speed(&self) -> Option<PortSpeed>;
    fn autoneg(&self) -> bool;
}

impl EthToolMessageExt for EthtoolMessage {
    fn if_name(&self) -> Option<&str> {
        self.nlas.iter().find_map(|a| match a {
            EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Header(hdrs)) => {
                hdrs.iter().find_map(|h| match h {
                    EthtoolHeader::DevName(name) => Some(name.as_str()),
                    _ => None,
                })
            }
            _ => None,
        })
    }

    fn speed_raw(&self) -> Option<u32> {
        self.nlas.iter().find_map(|a| match a {
            EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Speed(s)) => Some(*s),
            _ => None,
        })
    }

    fn speed(&self) -> Option<PortSpeed> {
        self.speed_raw().and_then(PortSpeed::from_kernel)
    }

    fn autoneg(&self) -> bool {
        self.nlas
            .iter()
            .any(|a| matches!(a, EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Autoneg(true))))
    }

    fn fec_auto(&self) -> bool {
        self.nlas
            .iter()
            .any(|a| matches!(a, EthtoolAttr::Fec(EthtoolFecAttr::Auto(true))))
    }

    fn fec_mode(&self) -> Option<PortFec> {
        self.nlas.iter().find_map(|a| match a {
            EthtoolAttr::Fec(EthtoolFecAttr::Active(fec)) => to_port_fec(fec),
            _ => None,
        })
    }
}

fn to_port_fec(ef: &EthtoolFecMode) -> Option<PortFec> {
    match ef {
        EthtoolFecMode::None => Some(PortFec::Off),
        EthtoolFecMode::Rs => Some(PortFec::Rs),
        EthtoolFecMode::Baser => Some(PortFec::Baser),
        _ => None,
    }
}
