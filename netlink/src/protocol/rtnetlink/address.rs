// RTM_GETADDR: parse IP addresses per interface.
//
// Each RTM_NEWADDR message contains an IfAddrMsg header followed by
// attributes describing one IP address assignment. A dump returns one
// message per address, so interfaces with multiple addresses produce
// multiple messages.
//
// Wire format of the per-message header (struct ifaddrmsg):
//   u8  family      — AF_INET (2) or AF_INET6 (10)
//   u8  prefixlen   — CIDR prefix length
//   u8  flags       — IFA_F_* flags (lower 8 bits only; see IFA_FLAGS attr)
//   u8  scope       — RT_SCOPE_* (universe, link, host, etc.)
//   u32 index       — interface index

use std::mem::size_of;
use std::net::IpAddr;

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::ParseError;
use crate::protocol::netlink::*;
use crate::sys::AF_UNSPEC;
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Kernel struct ---

/// Address message header, follows the netlink header in RTM_*ADDR messages.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct IfAddrMsg {
    pub family: u8,
    pub prefix_len: u8,
    pub flags: u8,
    pub scope: u8,
    pub index: u32,
}

pub const IFADDRMSG_SIZE: usize = size_of::<IfAddrMsg>();

impl IfAddrMsg {
    pub fn read_from(data: &[u8]) -> Result<Self, ParseError> {
        if data.len() < IFADDRMSG_SIZE {
            return Err(ParseError::TruncatedMessage);
        }
        Ok(Self {
            family: data[0],
            prefix_len: data[1],
            flags: data[2],
            scope: data[3],
            index: u32::from_ne_bytes([data[4], data[5], data[6], data[7]]),
        })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        buf.push(self.family);
        buf.push(self.prefix_len);
        buf.push(self.flags);
        buf.push(self.scope);
        buf.extend_from_slice(&self.index.to_ne_bytes());
    }
}

// --- RTNetlink message types ---

pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;

// --- IFA attribute constants (from <linux/if_addr.h>) ---

pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;
pub const IFA_BROADCAST: u16 = 4;
pub const IFA_FLAGS: u16 = 8;

// --- Address flag constants ---

pub const IFA_F_SECONDARY: u32 = 0x01;
pub const IFA_F_TEMPORARY: u32 = IFA_F_SECONDARY;
pub const IFA_F_PERMANENT: u32 = 0x80;
pub const IFA_F_TENTATIVE: u32 = 0x40;
pub const IFA_F_DEPRECATED: u32 = 0x20;

// --- Scope constants (shared with routes) ---

pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RT_SCOPE_HOST: u8 = 254;

// --- Output type ---

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct AddrInfo<'a> {
    /// Address family: AF_INET (2) or AF_INET6 (10).
    pub family: u8,
    /// CIDR prefix length (e.g. 24 for a /24).
    pub prefix_len: u8,
    /// IFA_F_* flags. Uses the extended u32 flags from IFA_FLAGS if present,
    /// otherwise falls back to the u8 flags from IfAddrMsg.
    pub flags: u32,
    /// Address scope (RT_SCOPE_UNIVERSE, RT_SCOPE_LINK, RT_SCOPE_HOST, etc.).
    pub scope: u8,
    /// Interface index this address is assigned to.
    pub index: u32,
    /// The prefix address. For point-to-point links this is the peer address;
    /// for normal links it equals `local`.
    pub address: Option<IpAddr>,
    /// The local address on this interface.
    pub local: Option<IpAddr>,
    /// Broadcast address (IPv4 only, typically absent for IPv6).
    pub broadcast: Option<IpAddr>,
    /// Interface label (e.g. "eth0" or "eth0:1" for aliases).
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub label: Option<&'a str>,
}

// --- Builder ---

#[derive(Default)]
struct AddrInfoBuilder<'a> {
    address: Option<IpAddr>,
    local: Option<IpAddr>,
    broadcast: Option<IpAddr>,
    label: Option<&'a str>,
    flags_ext: Option<u32>,
}

/// Top-level attribute visitor for a single address message.
struct AddrAttrVisitor<'a> {
    arena: &'a Bump,
    family: u8,
    builder: AddrInfoBuilder<'a>,
}

impl<'a> AddrAttrVisitor<'a> {
    fn new(arena: &'a Bump, family: u8) -> Self {
        Self {
            arena,
            family,
            builder: AddrInfoBuilder::default(),
        }
    }
}

impl<'a> AttributeVisitor for AddrAttrVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            IFA_ADDRESS => {
                self.builder.address = attr_ip_opt(self.family, data)?;
            }
            IFA_LOCAL => {
                self.builder.local = attr_ip_opt(self.family, data)?;
            }
            IFA_BROADCAST => {
                self.builder.broadcast = attr_ip_opt(self.family, data)?;
            }
            IFA_LABEL => {
                self.builder.label = Some(attr_str_arena(self.arena, data)?);
            }
            IFA_FLAGS => {
                // Extended flags (u32) supersede the u8 flags in IfAddrMsg
                self.builder.flags_ext = Some(attr_u32(data)?);
            }
            _ => {}
        }
        Ok(())
    }
}

// --- Request building ---

/// Build an RTM_GETADDR dump request for all addresses on all interfaces.
///
/// Uses AF_UNSPEC to get both IPv4 and IPv6 addresses. The kernel returns
/// one RTM_NEWADDR message per address, terminated by NLMSG_DONE.
pub fn build_addr_dump_request(buf: &mut Vec<u8>, seq: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);

    let msg = IfAddrMsg {
        family: AF_UNSPEC,
        prefix_len: 0,
        flags: 0,
        scope: 0,
        index: 0,
    };
    msg.write_to(buf);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Build an RTM_GETADDR dump request filtered to a single interface by index.
///
/// Same as the full dump but sets IfAddrMsg.index to the target ifindex.
/// The kernel only honors this filter under strict checking (which our
/// sockets enable) — without it, the field is silently ignored and the
/// dump returns every address on every interface. This is still a dump
/// (NLM_F_DUMP) because an interface can have multiple addresses. If the
/// interface has no addresses, the kernel returns just NLMSG_DONE; if it
/// doesn't exist, NLMSG_ERROR(-ENODEV).
pub fn build_addr_dump_by_index_request(buf: &mut Vec<u8>, seq: u32, index: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);

    let msg = IfAddrMsg {
        family: AF_UNSPEC,
        prefix_len: 0,
        flags: 0,
        scope: 0,
        index,
    };
    msg.write_to(buf);

    patch_length(buf, header_offset);
    buf.len() - start
}

// --- Parsing ---

/// Parse an address dump response (works for both full dumps and by-index filtered dumps).
///
/// Returns a flat list of addresses. Use `iter().filter(|a| a.index == idx)` to
/// get addresses for a specific interface, or use `build_addr_dump_by_index_request`
/// to have the kernel filter for you.
pub fn parse_addr_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BVec<'a, AddrInfo<'a>>, ParseError> {
    let mut addresses = BVec::new_in(arena);

    for_each_message(data, |header, payload| {
        if header.r#type != RTM_NEWADDR {
            return Ok(());
        }

        let msg = IfAddrMsg::read_from(payload)?;
        let attr_data = &payload[IFADDRMSG_SIZE..];

        let mut visitor = AddrAttrVisitor::new(arena, msg.family);
        walk_attributes(attr_data, &mut visitor)?;

        addresses.push(AddrInfo {
            family: msg.family,
            prefix_len: msg.prefix_len,
            flags: visitor.builder.flags_ext.unwrap_or(msg.flags as u32),
            scope: msg.scope,
            index: msg.index,
            address: visitor.builder.address,
            local: visitor.builder.local,
            broadcast: visitor.builder.broadcast,
            label: visitor.builder.label,
        });
        Ok(())
    })?;

    Ok(addresses)
}
