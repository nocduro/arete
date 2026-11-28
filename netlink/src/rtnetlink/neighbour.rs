//! The neighbour table: IP-to-MAC mappings learned by ARP (IPv4) and NDP
//! (IPv6). [`DumpNeighbours`] for every interface, [`GetNeighbours`] for
//! one.

// Each RTM_NEWNEIGH message contains an NdMsg header followed by
// attributes describing one neighbour entry. A dump returns one
// message per neighbour across all interfaces.

use std::mem::size_of;
use std::net::IpAddr;

use bumpalo::Bump;

use crate::attr::attrs;
use crate::error::Error;
use crate::netlink::*;
use crate::sys::AF_UNSPEC;

// --- Kernel struct ---

/// `struct ndmsg`: follows the netlink header in RTM_*NEIGH messages.
/// See rtnetlink(7):
/// <https://man7.org/linux/man-pages/man7/rtnetlink.7.html>
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct NdMsg {
    /// AF_INET (2), AF_INET6 (10), or AF_BRIDGE (7) for FDB entries.
    pub family: u8,
    pub _pad1: u8,
    pub _pad2: u16,
    /// Interface index.
    pub ifindex: i32,
    /// NUD_* state bits, e.g. NUD_REACHABLE, NUD_STALE.
    pub state: u16,
    /// NTF_* flags.
    pub flags: u8,
    /// RTN_* type.
    pub nd_type: u8,
}

pub const NDMSG_SIZE: usize = size_of::<NdMsg>();

impl NdMsg {
    pub fn read_from(data: &[u8]) -> Result<Self, Error> {
        if data.len() < NDMSG_SIZE {
            return Err(Error::TruncatedMessage);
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

// --- Request building ---

/// RTM_GETNEIGH dump: every neighbour on every interface, IPv4 (ARP) and
/// IPv6 (NDP). The kernel returns one RTM_NEWNEIGH per neighbour.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::neighbour::DumpNeighbours;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// use netlink_arena::types::Mac;
///
/// for n in netlink.get(&arena, &DumpNeighbours)? {
///     if let (Some(ip), Some(mac)) = (n.dst, n.lladdr) {
///         println!("{ip} is at {} on index {}", Mac(mac), n.ifindex);
///     }
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct DumpNeighbours;

impl Request for DumpNeighbours {
    type Reply<'a> = &'a [NeighInfo];

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, seq, |buf| {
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
        });
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<&'a [NeighInfo], Error> {
        parse_neigh_dump(arena, reply)
    }
}

/// RTM_GETNEIGH dump filtered to one interface.
///
/// The filter is the NDA_IFINDEX attribute, not `NdMsg.ifindex` — under
/// strict checking (which our sockets enable) the kernel rejects dump
/// requests with a non-zero header ifindex, and without strict checking
/// it ignores the field entirely. Still a dump (NLM_F_DUMP) because an
/// interface can have many neighbours: none is just NLMSG_DONE, no such
/// interface is ENODEV.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::link::GetLink;
/// # use netlink_arena::rtnetlink::neighbour::GetNeighbours;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// use netlink_arena::types::Mac;
///
/// let eth0 = netlink.get(&arena, &GetLink::by_name("eth0"))?.expect("eth0 exists");
/// for n in netlink.get(&arena, &GetNeighbours { index: eth0.index })? {
///     if let (Some(ip), Some(mac)) = (n.dst, n.lladdr) {
///         println!("{ip} is at {}", Mac(mac));
///     }
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct GetNeighbours {
    pub index: u32,
}

impl Request for GetNeighbours {
    type Reply<'a> = &'a [NeighInfo];

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, seq, |buf| {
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

            write_attr_u32(buf, NDA_IFINDEX, self.index);
        });
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<&'a [NeighInfo], Error> {
        parse_neigh_dump(arena, reply)
    }
}

// --- Parsing ---

/// Parse a neighbour dump response.
///
/// Returns a flat list of all neighbour entries. Common filters:
/// - `neigh.family == 2` — IPv4 (ARP) entries only
/// - `neigh.family == 10` — IPv6 (NDP) entries only
/// - `neigh.state & NUD_REACHABLE != 0` — currently reachable neighbours
pub fn parse_neigh_dump<'a>(arena: &'a Bump, data: &[u8]) -> Result<&'a [NeighInfo], Error> {
    Ok(collect_messages(arena, data, |header, payload| {
        if header.r#type != RTM_NEWNEIGH {
            return Ok(None);
        }
        let msg = NdMsg::read_from(payload)?;
        // Wire format is i32 but valid indices are always positive; a
        // non-positive value (which would wrap to a huge u32) is malformed.
        if msg.ifindex <= 0 {
            return Ok(None);
        }
        let mut neigh = NeighInfo {
            family: msg.family,
            ifindex: msg.ifindex as u32,
            state: msg.state,
            flags: msg.flags,
            dst: None,
            lladdr: None,
        };
        for a in attrs(&payload[NDMSG_SIZE..]) {
            let a = a?;
            match a.ty {
                NDA_DST => neigh.dst = attr_ip_opt(msg.family, a.data)?,
                NDA_LLADDR if a.data.len() >= 6 => neigh.lladdr = Some(a.mac()?),
                _ => {}
            }
        }
        Ok(Some(neigh))
    })?)
}
