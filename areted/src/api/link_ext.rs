use rtnetlink::packet_route::link::{
    AfSpecBridge, BridgeVlanInfo, BridgeVlanInfoFlags, InfoBridge, InfoData, InfoKind,
    LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, LinkMessage,
};

use crate::config::dataplane::PortMode;

pub trait LinkMessageExt {
    /// Interface name
    fn if_name(&self) -> Option<&str>;
    /// Interface MAC address
    fn mac(&self) -> Option<&[u8]>;
    /// Physical interface, exlcudes loopback, virtual interfaces
    fn is_physical(&self) -> bool;
    /// Check if interface is up
    fn is_up(&self) -> bool;
    fn mtu(&self) -> Option<u32>;
    /// Find the id of the controller (master) for this port.
    /// A controller can be a bridge or bond
    fn controller_id(&self) -> Option<u32>;
    fn info_bridge(&self) -> Option<&[InfoBridge]>;
    fn info_kind(&self) -> Option<&InfoKind>;
    fn is_bridge(&self) -> bool;
    fn link_info(&self) -> Option<&[LinkInfo]>;
    fn vlan_filtering(&self) -> Option<bool>;
    /// Extract bridge VLAN info entries (only present with bridge filter mask query)
    fn bridge_vlan_info(&self) -> Vec<&BridgeVlanInfo>;
    /// Build PortMode from bridge VLAN info
    fn port_mode(&self) -> Option<PortMode>;
}

impl LinkMessageExt for LinkMessage {
    fn if_name(&self) -> Option<&str> {
        self.attributes.iter().find_map(|a| match a {
            LinkAttribute::IfName(name) => Some(name.as_str()),
            _ => None,
        })
    }

    fn mac(&self) -> Option<&[u8]> {
        self.attributes.iter().find_map(|a| match a {
            LinkAttribute::Address(mac) => Some(mac.as_slice()),
            _ => None,
        })
    }

    fn is_physical(&self) -> bool {
        if self.header.link_layer_type != LinkLayerType::Ether {
            return false;
        }
        // Virtual interfaces have LinkInfo with a Kind
        !self.attributes.iter().any(|attr| {
            matches!(
                attr,
                LinkAttribute::LinkInfo(infos) if infos.iter().any(|i| matches!(i, LinkInfo::Kind(_)))
            )
        })
    }

    fn is_up(&self) -> bool {
        self.header.flags.contains(LinkFlags::Up)
    }

    fn mtu(&self) -> Option<u32> {
        self.attributes.iter().find_map(|a| match a {
            LinkAttribute::Mtu(mtu) => Some(*mtu),
            _ => None,
        })
    }

    fn controller_id(&self) -> Option<u32> {
        self.attributes.iter().find_map(|a| match a {
            LinkAttribute::Controller(id) => Some(*id),
            _ => None,
        })
    }

    fn info_kind(&self) -> Option<&InfoKind> {
        self.link_info()?.iter().find_map(|a| match a {
            LinkInfo::Kind(ik) => Some(ik),
            _ => None,
        })
    }

    fn is_bridge(&self) -> bool {
        match self.link_info() {
            Some(li) => li
                .iter()
                .any(|li| matches!(li, LinkInfo::Kind(InfoKind::Bridge))),
            None => false,
        }
    }

    fn link_info(&self) -> Option<&[LinkInfo]> {
        self.attributes.iter().find_map(|a| match a {
            LinkAttribute::LinkInfo(li) => Some(li.as_slice()),
            _ => None,
        })
    }

    fn info_bridge(&self) -> Option<&[InfoBridge]> {
        self.link_info()?.iter().find_map(|l| match l {
            LinkInfo::Data(InfoData::Bridge(br)) => Some(br.as_slice()),
            _ => None,
        })
    }

    fn vlan_filtering(&self) -> Option<bool> {
        self.info_bridge()?.iter().find_map(|ib| match ib {
            InfoBridge::VlanFiltering(b) => Some(*b),
            _ => None,
        })
    }

    fn bridge_vlan_info(&self) -> Vec<&BridgeVlanInfo> {
        self.attributes
            .iter()
            .filter_map(|a| match a {
                LinkAttribute::AfSpecBridge(specs) => Some(specs),
                _ => None,
            })
            .flatten()
            .filter_map(|spec| match spec {
                AfSpecBridge::VlanInfo(info) => Some(info),
                _ => None,
            })
            .collect()
    }

    fn port_mode(&self) -> Option<PortMode> {
        let vlans = self.bridge_vlan_info();

        if vlans.is_empty() {
            return None;
        }

        // Find the PVID (ingress untagged VLAN)
        let pvid = vlans
            .iter()
            .find(|v| v.flags.contains(BridgeVlanInfoFlags::Pvid))
            .map(|v| v.vid);

        // Collect tagged VLANs (those without the Untagged flag)
        let tagged: Vec<u16> = vlans
            .iter()
            .filter(|v| !v.flags.contains(BridgeVlanInfoFlags::Untagged))
            .map(|v| v.vid)
            .collect();

        if tagged.is_empty() {
            // All VLANs are untagged — access port
            Some(PortMode::Access { vlan: pvid? })
        } else {
            // Has tagged VLANs — trunk port
            Some(PortMode::Trunk {
                allowed_vlans: tagged,
                native_vlan: pvid,
            })
        }
    }
}
