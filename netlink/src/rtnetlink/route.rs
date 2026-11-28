//! Routes: [`DumpRoutes`] returns every route in every table, IPv4 and
//! IPv6. `ip route` shows the IPv4 routes with `table ==` [`RT_TABLE_MAIN`].
//!
//! Multipath (ECMP) next hops, which the kernel sends in RTA_MULTIPATH,
//! are not parsed: a multipath route has no `gateway` or `oif` here.

// Each RTM_NEWROUTE message contains an RtMsg header followed by
// attributes describing one route entry. A dump returns one message
// per route across all routing tables.

use std::mem::size_of;
use std::net::IpAddr;

use bumpalo::Bump;

use crate::attr::attrs;
use crate::error::Error;
use crate::netlink::*;
use crate::sys::AF_UNSPEC;

// --- Kernel struct ---

/// `struct rtmsg`: follows the netlink header in RTM_*ROUTE messages.
/// See rtnetlink(7):
/// <https://man7.org/linux/man-pages/man7/rtnetlink.7.html>
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct RtMsg {
    /// AF_INET (2) or AF_INET6 (10).
    pub family: u8,
    /// Destination prefix length (CIDR).
    pub dst_len: u8,
    /// Source prefix length (rarely used).
    pub src_len: u8,
    /// Type-of-service filter.
    pub tos: u8,
    /// Routing table id; the RTA_TABLE attribute has ids above 255.
    pub table: u8,
    /// RTPROT_*: who installed the route (kernel, boot, static, ...).
    pub protocol: u8,
    /// RT_SCOPE_*: distance to the destination (universe, link, host).
    pub scope: u8,
    /// RTN_*: unicast, local, broadcast, blackhole, ...
    pub route_type: u8,
    /// RTM_F_* flags.
    pub flags: u32,
}

pub const RTMSG_SIZE: usize = size_of::<RtMsg>();

impl RtMsg {
    pub fn read_from(data: &[u8]) -> Result<Self, Error> {
        if data.len() < RTMSG_SIZE {
            return Err(Error::TruncatedMessage);
        }
        Ok(Self {
            family: data[0],
            dst_len: data[1],
            src_len: data[2],
            tos: data[3],
            table: data[4],
            protocol: data[5],
            scope: data[6],
            route_type: data[7],
            flags: u32::from_ne_bytes([data[8], data[9], data[10], data[11]]),
        })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        buf.push(self.family);
        buf.push(self.dst_len);
        buf.push(self.src_len);
        buf.push(self.tos);
        buf.push(self.table);
        buf.push(self.protocol);
        buf.push(self.scope);
        buf.push(self.route_type);
        buf.extend_from_slice(&self.flags.to_ne_bytes());
    }
}

// --- RTNetlink message types ---

pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;

// --- RTA attribute constants (from <linux/rtnetlink.h>) ---

pub const RTA_DST: u16 = 1;
pub const RTA_SRC: u16 = 2;
pub const RTA_IIF: u16 = 3;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_TABLE: u16 = 15;

// --- Route type constants (from <linux/rtnetlink.h>) ---

pub const RTN_UNSPEC: u8 = 0;
pub const RTN_UNICAST: u8 = 1;
pub const RTN_LOCAL: u8 = 2;
pub const RTN_BROADCAST: u8 = 3;
pub const RTN_ANYCAST: u8 = 4;
pub const RTN_MULTICAST: u8 = 5;
pub const RTN_BLACKHOLE: u8 = 6;
pub const RTN_UNREACHABLE: u8 = 7;
pub const RTN_PROHIBIT: u8 = 8;

// --- Route protocol constants (who installed the route) ---

pub const RTPROT_UNSPEC: u8 = 0;
pub const RTPROT_REDIRECT: u8 = 1;
pub const RTPROT_KERNEL: u8 = 2;
pub const RTPROT_BOOT: u8 = 3;
pub const RTPROT_STATIC: u8 = 4;

// --- Route scope constants ---

pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RT_SCOPE_HOST: u8 = 254;

// --- Routing table constants ---

pub const RT_TABLE_UNSPEC: u32 = 0;
pub const RT_TABLE_DEFAULT: u32 = 253;
pub const RT_TABLE_MAIN: u32 = 254;
pub const RT_TABLE_LOCAL: u32 = 255;

// --- Output type ---

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct RouteInfo {
    /// Address family: AF_INET (2) or AF_INET6 (10).
    pub family: u8,
    /// Destination prefix length (e.g. 24 for 10.0.0.0/24, 0 for default route).
    pub dst_len: u8,
    /// Who installed the route (RTPROT_KERNEL, RTPROT_BOOT, RTPROT_STATIC, etc.).
    pub protocol: u8,
    /// Distance to the destination (RT_SCOPE_UNIVERSE, RT_SCOPE_LINK, RT_SCOPE_HOST).
    pub scope: u8,
    /// Route type (RTN_UNICAST, RTN_LOCAL, RTN_BROADCAST, RTN_BLACKHOLE, etc.).
    pub route_type: u8,
    /// Routing table ID. Uses RTA_TABLE if present (supports > 255),
    /// otherwise falls back to the u8 table field in RtMsg.
    pub table: u32,
    /// Destination network address. None for the default route (dst_len == 0).
    pub dst: Option<IpAddr>,
    /// Next-hop gateway address. None for directly connected routes, and
    /// for multipath routes (their next hops are not parsed).
    pub gateway: Option<IpAddr>,
    /// Preferred source address for this route.
    pub prefsrc: Option<IpAddr>,
    /// Output interface index. None for multipath routes.
    pub oif: Option<u32>,
    /// Input interface index (for policy routing).
    pub iif: Option<u32>,
    /// Route priority/metric (lower = preferred).
    pub priority: Option<u32>,
}

// --- Request building ---

/// RTM_GETROUTE dump: every route in every table, both families. Filter
/// by `table`, `route_type`, or `family` on the parsed results.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::route::{DumpRoutes, RT_TABLE_MAIN};
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// for route in netlink.get(&arena, &DumpRoutes)? {
///     // The default route has no destination.
///     if route.table == RT_TABLE_MAIN && route.dst.is_none() {
///         println!("default via {:?} out index {:?}", route.gateway, route.oif);
///     }
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct DumpRoutes;

impl Request for DumpRoutes {
    type Reply<'a> = &'a [RouteInfo];

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq, |buf| {
            let msg = RtMsg {
                family: AF_UNSPEC,
                dst_len: 0,
                src_len: 0,
                tos: 0,
                table: 0,
                protocol: 0,
                scope: 0,
                route_type: 0,
                flags: 0,
            };
            msg.write_to(buf);
        });
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<&'a [RouteInfo], Error> {
        parse_route_dump(arena, reply)
    }
}

// --- Parsing ---

/// Parse a route dump response.
///
/// Returns a flat list of all routes from all routing tables. Common filters:
/// - `route.table == RT_TABLE_MAIN` — the main routing table
/// - `route.route_type == RTN_UNICAST` — regular forwarding routes
/// - `route.family == 2` — IPv4 only
pub fn parse_route_dump<'a>(arena: &'a Bump, data: &[u8]) -> Result<&'a [RouteInfo], Error> {
    Ok(collect_messages(arena, data, |header, payload| {
        if header.r#type != RTM_NEWROUTE {
            return Ok(None);
        }
        let msg = RtMsg::read_from(payload)?;
        let family = msg.family;
        let mut route = RouteInfo {
            family,
            dst_len: msg.dst_len,
            protocol: msg.protocol,
            scope: msg.scope,
            route_type: msg.route_type,
            table: msg.table as u32,
            dst: None,
            gateway: None,
            prefsrc: None,
            oif: None,
            iif: None,
            priority: None,
        };
        for a in attrs(&payload[RTMSG_SIZE..]) {
            let a = a?;
            match a.ty {
                RTA_DST => route.dst = attr_ip_opt(family, a.data)?,
                RTA_GATEWAY => route.gateway = attr_ip_opt(family, a.data)?,
                RTA_PREFSRC => route.prefsrc = attr_ip_opt(family, a.data)?,
                RTA_OIF => route.oif = Some(a.u32()?),
                RTA_IIF => route.iif = Some(a.u32()?),
                RTA_PRIORITY => route.priority = Some(a.u32()?),
                // The full table id; the header's u8 caps at 255.
                RTA_TABLE => route.table = a.u32()?,
                _ => {}
            }
        }
        Ok(Some(route))
    })?)
}
