// RTM_GETNEIGH: parse the ARP/NDP neighbour table.
//
// Each RTM_NEWNEIGH message contains an NdMsg header followed by
// attributes describing one neighbour entry. A dump returns one
// message per neighbour across all interfaces.
//
// Wire format of the per-message header (struct ndmsg):
//   u8  family      — AF_INET (2) or AF_INET6 (10)
//   u8  pad1
//   u16 pad2
//   i32 ifindex     — interface index
//   u16 state       — NUD_* neighbour state flags
//   u8  flags       — NTF_* flags
//   u8  type        — RTN_* type

use std::mem::size_of;
use std::net::IpAddr;

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::ParseError;
use crate::protocol::netlink::*;
use crate::sys::AF_UNSPEC;
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Kernel struct ---

/// Neighbour discovery message header, follows the netlink header in
/// RTM_*NEIGH messages.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct NdMsg {
    pub family: u8,
    pub _pad1: u8,
    pub _pad2: u16,
    pub ifindex: i32,
    pub state: u16,
    pub flags: u8,
    pub nd_type: u8,
}

pub const NDMSG_SIZE: usize = size_of::<NdMsg>();

impl NdMsg {
    pub fn read_from(data: &[u8]) -> Result<Self, ParseError> {
        if data.len() < NDMSG_SIZE {
            return Err(ParseError::TruncatedMessage);
        }
        Ok(Self {
            family: data[0],
            _pad1: data[1],
            _pad2: u16::from_ne_bytes([data[2], data[3]]),
            ifindex: i32::from_ne_bytes([data[4], data[5], data[6], data[7]]),
            state: u16::from_ne_bytes([data[8], data[9]]),
            flags: data[10],
            nd_type: data[11],
        })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        buf.push(self.family);
        buf.push(self._pad1);
        buf.extend_from_slice(&self._pad2.to_ne_bytes());
        buf.extend_from_slice(&self.ifindex.to_ne_bytes());
        buf.extend_from_slice(&self.state.to_ne_bytes());
        buf.push(self.flags);
        buf.push(self.nd_type);
    }
}

// --- RTNetlink message types ---

pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_DELNEIGH: u16 = 29;
pub const RTM_GETNEIGH: u16 = 30;

// --- NDA attribute constants (from <linux/neighbour.h>) ---

pub const NDA_DST: u16 = 1;
pub const NDA_LLADDR: u16 = 2;
pub const NDA_CACHEINFO: u16 = 3;
pub const NDA_IFINDEX: u16 = 8;

// --- Neighbour state flags (NUD_*) ---

pub const NUD_INCOMPLETE: u16 = 0x01;
pub const NUD_REACHABLE: u16 = 0x02;
pub const NUD_STALE: u16 = 0x04;
pub const NUD_DELAY: u16 = 0x08;
pub const NUD_PROBE: u16 = 0x10;
pub const NUD_FAILED: u16 = 0x20;
pub const NUD_NOARP: u16 = 0x40;
pub const NUD_PERMANENT: u16 = 0x80;

// --- Neighbour flags (NTF_*) ---

pub const NTF_PROXY: u8 = 0x08;
pub const NTF_ROUTER: u8 = 0x80;

// --- Output type ---

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct NeighInfo {
    /// Address family: AF_INET (2) or AF_INET6 (10).
    pub family: u8,
    /// Interface index this neighbour was learned on.
    pub ifindex: u32,
    /// Neighbour state (NUD_REACHABLE, NUD_STALE, NUD_PERMANENT, etc.).
    pub state: u16,
    /// Neighbour flags (NTF_PROXY, NTF_ROUTER, etc.).
    pub flags: u8,
    /// The neighbour's IP address (ARP destination for IPv4, NDP for IPv6).
    pub dst: Option<IpAddr>,
    /// The neighbour's link-layer (MAC) address.
    pub lladdr: Option<[u8; 6]>,
}

// --- Builder ---

#[derive(Default)]
struct NeighInfoBuilder {
    dst: Option<IpAddr>,
    lladdr: Option<[u8; 6]>,
}

/// Top-level attribute visitor for a single neighbour message.
struct NeighAttrVisitor {
    family: u8,
    builder: NeighInfoBuilder,
}

impl NeighAttrVisitor {
    fn new(family: u8) -> Self {
        Self {
            family,
            builder: NeighInfoBuilder::default(),
        }
    }
}

impl AttributeVisitor for NeighAttrVisitor {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            NDA_DST => {
                self.builder.dst = attr_ip_opt(self.family, data)?;
            }
            NDA_LLADDR => {
                if data.len() >= 6 {
                    self.builder.lladdr = Some(attr_mac(data)?);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

// --- Request building ---

/// Build an RTM_GETNEIGH dump request for all neighbours on all interfaces.
///
/// Uses AF_UNSPEC to get both IPv4 (ARP) and IPv6 (NDP) entries. The kernel
/// returns one RTM_NEWNEIGH message per neighbour, terminated by NLMSG_DONE.
pub fn build_neigh_dump_request(buf: &mut Vec<u8>, seq: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, seq);

    let msg = NdMsg {
        family: AF_UNSPEC,
        _pad1: 0,
        _pad2: 0,
        ifindex: 0,
        state: 0,
        flags: 0,
        nd_type: 0,
    };
    msg.write_to(buf);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Build an RTM_GETNEIGH dump request filtered to a single interface by index.
///
/// The filter is the NDA_IFINDEX attribute, not NdMsg.ifindex — under
/// strict checking (which our sockets enable) the kernel rejects dump
/// requests with a non-zero header ifindex, and without strict checking
/// it ignores the field entirely. This is still a dump (NLM_F_DUMP)
/// because an interface can have many neighbours. If the interface has
/// no neighbours the kernel returns just NLMSG_DONE; if it doesn't
/// exist, NLMSG_ERROR(-ENODEV).
pub fn build_neigh_dump_by_index_request(buf: &mut Vec<u8>, seq: u32, index: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, seq);

    let msg = NdMsg {
        family: AF_UNSPEC,
        _pad1: 0,
        _pad2: 0,
        ifindex: 0,
        state: 0,
        flags: 0,
        nd_type: 0,
    };
    msg.write_to(buf);

    write_attr_u32(buf, NDA_IFINDEX, index);

    patch_length(buf, header_offset);
    buf.len() - start
}

// --- Parsing ---

/// Parse a neighbour dump response.
///
/// Returns a flat list of all neighbour entries. Common filters:
/// - `neigh.family == 2` — IPv4 (ARP) entries only
/// - `neigh.family == 10` — IPv6 (NDP) entries only
/// - `neigh.state & NUD_REACHABLE != 0` — currently reachable neighbours
pub fn parse_neigh_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BVec<'a, NeighInfo>, ParseError> {
    let mut neighbours = BVec::new_in(arena);

    for_each_message(data, |header, payload| {
        if header.r#type != RTM_NEWNEIGH {
            return Ok(());
        }

        let msg = NdMsg::read_from(payload)?;
        let attr_data = &payload[NDMSG_SIZE..];

        // Wire format is i32 but valid indices are always positive; a
        // non-positive value (which would wrap to a huge u32) is malformed.
        if msg.ifindex <= 0 {
            return Ok(());
        }

        let mut visitor = NeighAttrVisitor::new(msg.family);
        walk_attributes(attr_data, &mut visitor)?;

        neighbours.push(NeighInfo {
            family: msg.family,
            ifindex: msg.ifindex as u32,
            state: msg.state,
            flags: msg.flags,
            dst: visitor.builder.dst,
            lladdr: visitor.builder.lladdr,
        });
        Ok(())
    })?;

    Ok(neighbours)
}
