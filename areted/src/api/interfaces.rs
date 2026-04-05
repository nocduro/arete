use futures_util::TryStreamExt;
use rtnetlink::packet_route::link::LinkMessage;

use crate::api::link_ext::LinkMessageExt;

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

/// Find an interface by its name
pub async fn interface_name(handle: &rtnetlink::Handle, name: String) -> Option<LinkMessage> {
    handle
        .link()
        .get()
        .match_name(name)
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
