use futures_util::TryStreamExt;
use rtnetlink::{
    RouteMessageBuilder,
    packet_route::route::{RouteAddress, RouteAttribute, RouteMessage},
};
use std::net::IpAddr;

pub trait RouteMessageExt {
    fn destination_ip(&self) -> Option<IpAddr>;
    fn destination(&self) -> Option<&RouteAddress>;
    fn gateway(&self) -> Option<&RouteAddress>;
    fn gateway_ip(&self) -> Option<IpAddr>;
    /// Output interface
    fn oif(&self) -> Option<u32>;
}

impl RouteMessageExt for RouteMessage {
    fn destination_ip(&self) -> Option<IpAddr> {
        self.destination().and_then(|ra| match ra {
            RouteAddress::Inet(i) => Some(IpAddr::V4(*i)),
            RouteAddress::Inet6(i) => Some(IpAddr::V6(*i)),
            _ => None,
        })
    }

    fn destination(&self) -> Option<&RouteAddress> {
        self.attributes.iter().find_map(|a| match a {
            RouteAttribute::Destination(dst) => Some(dst),
            _ => None,
        })
    }

    fn gateway(&self) -> Option<&RouteAddress> {
        self.attributes.iter().find_map(|a| match a {
            RouteAttribute::Gateway(gw) => Some(gw),
            _ => None,
        })
    }

    fn gateway_ip(&self) -> Option<IpAddr> {
        self.gateway().and_then(|gw| match gw {
            RouteAddress::Inet(i) => Some(IpAddr::V4(*i)),
            RouteAddress::Inet6(i) => Some(IpAddr::V6(*i)),
            _ => None,
        })
    }

    fn oif(&self) -> Option<u32> {
        self.attributes.iter().find_map(|a| match a {
            RouteAttribute::Oif(idx) => Some(*idx),
            _ => None,
        })
    }
}

pub async fn all_routes(handle: &rtnetlink::Handle) -> Option<Vec<RouteMessage>> {
    let routemsg = RouteMessageBuilder::<IpAddr>::new().build();

    handle
        .route()
        .get(routemsg)
        .execute()
        .try_collect()
        .await
        .ok()
}
