// RTM_GETROUTE: parse the kernel routing table.
//
// Each RTM_NEWROUTE message contains an RtMsg header followed by
// attributes describing one route entry. A dump returns one message
// per route across all routing tables.
//
// Wire format of the per-message header (struct rtmsg):
//   u8  family      — AF_INET (2) or AF_INET6 (10)
//   u8  dst_len     — destination prefix length (CIDR)
//   u8  src_len     — source prefix length (rarely used)
//   u8  tos         — type of service filter
//   u8  table       — routing table ID (use RTA_TABLE for values > 255)
//   u8  protocol    — who installed the route (kernel, boot, static, etc.)
//   u8  scope       — distance to destination (universe, link, host)
//   u8  type        — route type (unicast, local, broadcast, blackhole, etc.)
//   u32 flags       — route flags

use std::mem::size_of;
use std::net::IpAddr;

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::ParseError;
use crate::protocol::netlink::*;
use crate::sys::AF_UNSPEC;
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Kernel struct ---

/// Route message header, follows the netlink header in RTM_*ROUTE messages.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct RtMsg {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub table: u8,
    pub protocol: u8,
    pub scope: u8,
    pub route_type: u8,
    pub flags: u32,
}

pub const RTMSG_SIZE: usize = size_of::<RtMsg>();

impl RtMsg {
    pub fn read_from(data: &[u8]) -> Result<Self, ParseError> {
        if data.len() < RTMSG_SIZE {
            return Err(ParseError::TruncatedMessage);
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
    /// Next-hop gateway address. None for directly connected routes.
    pub gateway: Option<IpAddr>,
    /// Preferred source address for this route.
    pub prefsrc: Option<IpAddr>,
    /// Output interface index.
    pub oif: Option<u32>,
    /// Input interface index (for policy routing).
    pub iif: Option<u32>,
    /// Route priority/metric (lower = preferred).
    pub priority: Option<u32>,
}

// --- Builder ---

#[derive(Default)]
struct RouteInfoBuilder {
    dst: Option<IpAddr>,
    gateway: Option<IpAddr>,
    prefsrc: Option<IpAddr>,
    oif: Option<u32>,
    iif: Option<u32>,
    priority: Option<u32>,
    table_ext: Option<u32>,
}

/// Top-level attribute visitor for a single route message.
struct RouteAttrVisitor {
    family: u8,
    builder: RouteInfoBuilder,
}

impl RouteAttrVisitor {
    fn new(family: u8) -> Self {
        Self {
            family,
            builder: RouteInfoBuilder::default(),
        }
    }
}

impl AttributeVisitor for RouteAttrVisitor {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            RTA_DST => {
                self.builder.dst = Some(attr_ip(self.family, data)?);
            }
            RTA_GATEWAY => {
                self.builder.gateway = Some(attr_ip(self.family, data)?);
            }
            RTA_PREFSRC => {
                self.builder.prefsrc = Some(attr_ip(self.family, data)?);
            }
            RTA_OIF => {
                self.builder.oif = Some(attr_u32(data)?);
            }
            RTA_IIF => {
                self.builder.iif = Some(attr_u32(data)?);
            }
            RTA_PRIORITY => {
                self.builder.priority = Some(attr_u32(data)?);
            }
            RTA_TABLE => {
                // Extended table ID (u32) supersedes the u8 table in RtMsg
                self.builder.table_ext = Some(attr_u32(data)?);
            }
            _ => {}
        }
        Ok(())
    }
}

// --- Request building ---

/// Build an RTM_GETROUTE dump request for all routes.
///
/// Uses AF_UNSPEC to get both IPv4 and IPv6 routes from all routing tables.
/// The kernel returns one RTM_NEWROUTE message per route, terminated by
/// NLMSG_DONE. Filter by `table`, `route_type`, or `family` on the parsed
/// results to narrow down to specific tables or address families.
pub fn build_route_dump_request(buf: &mut Vec<u8>, seq: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);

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

    patch_length(buf, header_offset);
    buf.len() - start
}

// --- Parsing ---

/// Parse a route dump response.
///
/// Returns a flat list of all routes from all routing tables. Common filters:
/// - `route.table == RT_TABLE_MAIN` — the main routing table
/// - `route.route_type == RTN_UNICAST` — regular forwarding routes
/// - `route.family == 2` — IPv4 only
pub fn parse_route_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BVec<'a, RouteInfo>, ParseError> {
    let mut routes = BVec::new_in(arena);

    for_each_message(data, |header, payload| {
        if header.r#type != RTM_NEWROUTE {
            return Ok(());
        }

        let msg = RtMsg::read_from(payload)?;
        let attr_data = &payload[RTMSG_SIZE..];

        let mut visitor = RouteAttrVisitor::new(msg.family);
        walk_attributes(attr_data, &mut visitor)?;

        routes.push(RouteInfo {
            family: msg.family,
            dst_len: msg.dst_len,
            protocol: msg.protocol,
            scope: msg.scope,
            route_type: msg.route_type,
            table: visitor.builder.table_ext.unwrap_or(msg.table as u32),
            dst: visitor.builder.dst,
            gateway: visitor.builder.gateway,
            prefsrc: visitor.builder.prefsrc,
            oif: visitor.builder.oif,
            iif: visitor.builder.iif,
            priority: visitor.builder.priority,
        });
        Ok(())
    })?;

    Ok(routes)
}
