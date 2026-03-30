#![allow(unused)]

use futures_util::TryStreamExt;
use rtnetlink::packet_route::link::{
    LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, LinkMessage,
};

pub trait LinkMessageExt {
    /// Interface name
    fn if_name(&self) -> Option<&str>;
    /// Interface MAC address
    fn mac(&self) -> Option<&[u8]>;
    /// Physical interface, exlcudes loopback, virtual interfaces
    fn is_physical(&self) -> bool;
    /// Check if interface is up
    fn is_up(&self) -> bool;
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
}

pub async fn all_interfaces(handle: &rtnetlink::Handle) -> Option<Vec<LinkMessage>> {
    handle.link().get().execute().try_collect().await.ok()
}

pub async fn get_interface_name_mac(handle: &rtnetlink::Handle, name: &str) -> Option<String> {
    let mut links = handle.link().get().match_name(name.to_string()).execute();
    let msg = links.try_next().await.ok()??;
    msg.mac().map(format_mac)
}

/// Find an interface by its index
pub async fn interface_id(handle: &rtnetlink::Handle, index: u32) -> Option<LinkMessage> {
    handle
        .link()
        .get()
        .match_index(index)
        .execute()
        .try_next()
        .await
        .ok()?
}

pub fn format_mac(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}
