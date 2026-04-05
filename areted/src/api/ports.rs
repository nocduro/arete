#![allow(unused)]

use std::collections::HashMap;

use ethtool::{EthtoolAttr, EthtoolHandle, EthtoolMessage};
use futures_util::TryStreamExt;
use rtnetlink::{
    Handle,
    packet_route::{
        AddressFamily,
        link::{InfoKind, LinkExtentMask, LinkMessage},
    },
};
use snafu::prelude::*;

use crate::{
    api::{EthToolMessageExt, LinkMessageExt, interfaces},
    config::dataplane::{
        BreakoutMode, ControllerId, KernelPortState, PortFec, PortMode, PortSpeed,
    },
};

#[derive(Debug, Snafu)]
pub enum PortError {
    #[snafu(display("Failed to read netlink ports from kernel"))]
    ReadNetlink { source: rtnetlink::Error },

    #[snafu(display("Failed to read ethtool ports from kernel"))]
    ReadEthtool { source: ethtool::EthtoolError },

    #[snafu(display("Port `{name}` not found"))]
    InterfaceNotFound { name: String },
}

struct ReadState {
    bridges: Vec<u32>,
    bonds: Vec<u32>,
}

impl ReadState {
    fn new(messages: &[LinkMessage]) -> Self {
        let mut out = ReadState {
            bridges: Vec::new(),
            bonds: Vec::new(),
        };

        for msg in messages {
            match msg.info_kind() {
                Some(InfoKind::Bond) => out.bonds.push(msg.header.index),
                Some(InfoKind::Bridge) => out.bridges.push(msg.header.index),
                _ => continue,
            }
        }
        out
    }

    /// Search our state for an `id` match, then wrap in ControllerId
    fn controller(&self, id: u32) -> Option<ControllerId> {
        if self.bridges.contains(&id) {
            return Some(ControllerId::Bridge(id));
        }
        if self.bonds.contains(&id) {
            return Some(ControllerId::Bond(id));
        }
        None
    }
}

pub async fn read_kernel(
    netlink_handle: &Handle,
    mut ethtool: EthtoolHandle,
) -> Result<Vec<KernelPortState>, PortError> {
    let interfaces: Vec<LinkMessage> = netlink_handle
        .link()
        .get()
        .execute()
        .try_collect()
        .await
        .context(ReadNetlinkSnafu)?;

    let state = ReadState::new(&interfaces);

    let ethtool_data: Vec<EthtoolMessage> = ethtool
        .link_mode()
        .get(None)
        .execute()
        .await
        .map_ok(|msg| msg.payload)
        .try_collect()
        .await
        .context(ReadEthtoolSnafu)?;

    let ethtool_by_name: HashMap<&str, &EthtoolMessage> = ethtool_data
        .iter()
        .filter_map(|msg| Some((msg.if_name()?, msg)))
        .collect();

    // Query bridge VLAN info (requires separate call with bridge filter mask)
    let bridge_vlans: Vec<LinkMessage> = netlink_handle
        .link()
        .get()
        .set_filter_mask(AddressFamily::Bridge, vec![LinkExtentMask::Brvlan])
        .execute()
        .try_collect()
        .await
        .context(ReadNetlinkSnafu)?;

    let vlan_by_index: HashMap<u32, &LinkMessage> = bridge_vlans
        .iter()
        .map(|msg| (msg.header.index, msg))
        .collect();

    Ok(interfaces
        .iter()
        .filter_map(|msg| {
            let vlan_msg = vlan_by_index.get(&msg.header.index).copied();
            build_kernel_port_state(msg, &state, &ethtool_by_name, vlan_msg)
        })
        .collect())
}

fn build_kernel_port_state(
    msg: &LinkMessage,
    state: &ReadState,
    ethtool_map: &HashMap<&str, &EthtoolMessage>,
    vlan_msg: Option<&LinkMessage>,
) -> Option<KernelPortState> {
    let name = msg.if_name()?.to_string();
    let ethtool = ethtool_map.get(name.as_str())?;
    let admin_up = msg.is_up();
    let mtu = msg.mtu()?;
    let speed = if ethtool.autoneg() {
        Some(PortSpeed::Auto)
    } else {
        ethtool.speed()
    };
    let fec = if ethtool.fec_auto() {
        Some(PortFec::Auto)
    } else {
        ethtool.fec_mode()
    };
    let mode = vlan_msg.and_then(|m| m.port_mode());
    let controller = msg.controller_id().and_then(|id| state.controller(id));
    let breakout: Option<BreakoutMode> = None; // TODO: implement breakout later

    Some(KernelPortState {
        name,
        admin_up,
        mtu,
        speed,
        fec,
        mode,
        controller,
        breakout,
    })
}
