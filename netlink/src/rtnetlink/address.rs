//! IP addresses: [`DumpAddrs`] for every interface, [`GetAddrs`] for one.
//! Each address is one [`AddrInfo`], so an interface with several
//! addresses appears several times.

// Each RTM_NEWADDR message contains an IfAddrMsg header followed by
// attributes describing one IP address assignment. A dump returns one
// message per address, so interfaces with multiple addresses produce
// multiple messages.

use std::mem::size_of;
use std::net::IpAddr;

use bumpalo::Bump;

use crate::attr::attrs;
use crate::error::Error;
use crate::netlink::*;
use crate::sys::AF_UNSPEC;

// --- Kernel struct ---

/// `struct ifaddrmsg`: follows the netlink header in RTM_*ADDR messages.
/// See rtnetlink(7):
/// <https://man7.org/linux/man-pages/man7/rtnetlink.7.html>
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct IfAddrMsg {
    /// AF_INET (2) or AF_INET6 (10).
    pub family: u8,
    /// CIDR prefix length.
    pub prefix_len: u8,
    /// IFA_F_* flags, low 8 bits only; the IFA_FLAGS attribute has all 32.
    pub flags: u8,
    /// RT_SCOPE_* (universe, link, host, ...).
    pub scope: u8,
    /// Interface index.
    pub index: u32,
}

pub const IFADDRMSG_SIZE: usize = size_of::<IfAddrMsg>();

impl IfAddrMsg {
    pub fn read_from(data: &[u8]) -> Result<Self, Error> {
        if data.len() < IFADDRMSG_SIZE {
            return Err(Error::TruncatedMessage);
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

// --- Request building ---

/// RTM_GETADDR dump: every address on every interface, both families.
/// The kernel returns one RTM_NEWADDR per address.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::address::DumpAddrs;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// for addr in netlink.get(&arena, &DumpAddrs)? {
///     // `local` is the interface's own address; on point-to-point links
///     // `address` is the peer's, so prefer `local`.
///     if let Some(ip) = addr.local.or(addr.address) {
///         println!("index {} has {ip}/{}", addr.index, addr.prefix_len);
///     }
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct DumpAddrs;

impl Request for DumpAddrs {
    type Reply<'a> = &'a [AddrInfo<'a>];

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq, |buf| {
            let msg = IfAddrMsg {
                family: AF_UNSPEC,
                prefix_len: 0,
                flags: 0,
                scope: 0,
                index: 0,
            };
            msg.write_to(buf);
        });
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<&'a [AddrInfo<'a>], Error> {
        parse_addr_dump(arena, reply)
    }
}

/// RTM_GETADDR dump filtered to one interface via `IfAddrMsg.index`.
///
/// The kernel only honors this filter under strict checking
/// (NETLINK_GET_STRICT_CHK, which our sockets enable). Still a dump
/// (NLM_F_DUMP) because an interface can have multiple addresses: no
/// addresses is just NLMSG_DONE, no such interface is ENODEV.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::address::GetAddrs;
/// # use netlink_arena::rtnetlink::link::GetLink;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// let eth0 = netlink.get(&arena, &GetLink::by_name("eth0"))?.expect("eth0 exists");
/// for addr in netlink.get(&arena, &GetAddrs { index: eth0.index })? {
///     if let Some(ip) = addr.local.or(addr.address) {
///         println!("eth0 has {ip}/{}", addr.prefix_len);
///     }
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct GetAddrs {
    pub index: u32,
}

impl Request for GetAddrs {
    type Reply<'a> = &'a [AddrInfo<'a>];

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq, |buf| {
            let msg = IfAddrMsg {
                family: AF_UNSPEC,
                prefix_len: 0,
                flags: 0,
                scope: 0,
                index: self.index,
            };
            msg.write_to(buf);
        });
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<&'a [AddrInfo<'a>], Error> {
        parse_addr_dump(arena, reply)
    }
}

// --- Parsing ---

/// Parse an address dump response (works for both full dumps and by-index filtered dumps).
///
/// Returns a flat list of addresses. Use `iter().filter(|a| a.index == idx)` to
/// get addresses for a specific interface, or send `GetAddrs { index }` to
/// have the kernel filter for you.
pub fn parse_addr_dump<'a>(arena: &'a Bump, data: &[u8]) -> Result<&'a [AddrInfo<'a>], Error> {
    Ok(collect_messages(arena, data, |header, payload| {
        if header.r#type != RTM_NEWADDR {
            return Ok(None);
        }
        let msg = IfAddrMsg::read_from(payload)?;
        let family = msg.family;
        let mut addr = AddrInfo {
            family,
            prefix_len: msg.prefix_len,
            flags: msg.flags as u32,
            scope: msg.scope,
            index: msg.index,
            address: None,
            local: None,
            broadcast: None,
            label: None,
        };
        for a in attrs(&payload[IFADDRMSG_SIZE..]) {
            let a = a?;
            match a.ty {
                IFA_ADDRESS => addr.address = attr_ip_opt(family, a.data)?,
                IFA_LOCAL => addr.local = attr_ip_opt(family, a.data)?,
                IFA_BROADCAST => addr.broadcast = attr_ip_opt(family, a.data)?,
                IFA_LABEL => addr.label = Some(a.str_in(arena)?),
                // The 32-bit flags; the header's u8 holds only the low bits.
                IFA_FLAGS => addr.flags = a.u32()?,
                _ => {}
            }
        }
        Ok(Some(addr))
    })?)
}
