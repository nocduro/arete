//! Arena-allocated netlink client for Linux: rtnetlink, ethtool, devlink
//! and generic netlink over a blocking socket. Replies parse into a
//! caller-owned `bumpalo` arena, so a dump costs a handful of heap
//! allocations regardless of its size.
//!
//! Every request is a value implementing [`Request`]; [`Netlink`] sends it
//! and parses the reply into an arena:
//!
//! ```no_run
//! use netlink_arena::{Bump, Netlink};
//! use netlink_arena::rtnetlink::link::{DumpLinks, SetLink};
//!
//! # fn main() -> Result<(), netlink_arena::error::Error> {
//! let mut netlink = Netlink::new()?;
//! let arena = Bump::new();
//! let links = netlink.get(&arena, &DumpLinks)?;
//! for link in &links {
//!     netlink.apply(&SetLink::new(link.index).up())?;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # What to send
//!
//! Reading: send with [`Netlink::get`]. A dump returns every object of its
//! kind; a get returns one, or `None` if it doesn't exist.
//!
//! | I want… | Send | `get` returns |
//! |---|---|---|
//! | every interface | [`DumpLinks`] | [`LinkDump`] |
//! | one interface | [`GetLink::by_name`], [`GetLink::by_index`] | `Option<`[`LinkInfo`]`>` |
//! | IP addresses | [`DumpAddrs`], or [`GetAddrs`] for one interface | `&[`[`AddrInfo`]`]` |
//! | routes | [`DumpRoutes`] | `&[`[`RouteInfo`]`]` |
//! | ARP / NDP neighbours | [`DumpNeighbours`], or [`GetNeighbours`] for one interface | `&[`[`NeighInfo`]`]` |
//! | bridge VLAN membership | [`DumpBridgeVlans`] | [`BridgeVlanDump`] |
//! | speed, duplex, autoneg | [`DumpLinkModes`], [`GetLinkModes`] | [`EthtoolLinkModeDump`], `Option<`[`EthtoolLinkMode`]`>` |
//! | FEC settings | [`DumpFec`], [`GetFec`] | `&[`[`EthtoolFec`]`]`, `Option<`[`EthtoolFec`]`>` |
//! | devlink devices and ports | [`DumpDevlinkDevices`], [`DumpDevlinkPorts`], [`GetDevlinkPort`] | `&[`[`DevlinkHandle`]`]`, `&[`[`DevlinkPort`]`]`, `Option<`[`DevlinkPort`]`>` |
//!
//! Changing: send with [`Netlink::apply`], which waits for the kernel to
//! accept the change or refuse it with [`Error::Kernel`].
//!
//! | I want to… | Send |
//! |---|---|
//! | create a bridge, vlan or dummy link | [`NewLink::new`] then `.bridge()`, `.vlan(parent, vid)` or `.dummy()` |
//! | set a link up or down, its MTU, or its bridge | [`SetLink`] |
//! | turn bridge VLAN filtering on or off | [`SetBridge`] |
//! | delete a link | [`DeleteLink`] |
//! | add or remove bridge VLANs | [`AddBridgeVlans`], [`DelBridgeVlans`] |
//! | force a speed or set autoneg advertisement | [`SetLinkModes`] |
//! | set FEC | [`SetFec::new`] |
//! | split or unsplit a devlink port | [`SplitPort`], [`UnsplitPort`] |
//!
//! Anything else: implement [`Request`] (or
//! [`GenlCommand`](genetlink::GenlCommand)) for your own struct. The
//! `examples/` directory has complete programs for most rows above.
//!
//! [`DumpLinks`]: rtnetlink::link::DumpLinks
//! [`LinkInfo`]: rtnetlink::link::LinkInfo
//! [`AddrInfo`]: rtnetlink::address::AddrInfo
//! [`RouteInfo`]: rtnetlink::route::RouteInfo
//! [`NeighInfo`]: rtnetlink::neighbour::NeighInfo
//! [`EthtoolLinkMode`]: ethtool::link_mode::EthtoolLinkMode
//! [`EthtoolFec`]: ethtool::fec::EthtoolFec
//! [`DevlinkHandle`]: devlink::DevlinkHandle
//! [`DevlinkPort`]: devlink::port::DevlinkPort
//! [`LinkDump`]: rtnetlink::link::LinkDump
//! [`GetLink::by_name`]: rtnetlink::link::GetLink::by_name
//! [`GetLink::by_index`]: rtnetlink::link::GetLink::by_index
//! [`DumpAddrs`]: rtnetlink::address::DumpAddrs
//! [`GetAddrs`]: rtnetlink::address::GetAddrs
//! [`DumpRoutes`]: rtnetlink::route::DumpRoutes
//! [`DumpNeighbours`]: rtnetlink::neighbour::DumpNeighbours
//! [`GetNeighbours`]: rtnetlink::neighbour::GetNeighbours
//! [`DumpBridgeVlans`]: rtnetlink::bridge_vlan::DumpBridgeVlans
//! [`BridgeVlanDump`]: rtnetlink::bridge_vlan::BridgeVlanDump
//! [`DumpLinkModes`]: ethtool::link_mode::DumpLinkModes
//! [`GetLinkModes`]: ethtool::link_mode::GetLinkModes
//! [`EthtoolLinkModeDump`]: ethtool::link_mode::EthtoolLinkModeDump
//! [`DumpFec`]: ethtool::fec::DumpFec
//! [`GetFec`]: ethtool::fec::GetFec
//! [`DumpDevlinkDevices`]: devlink::dev::DumpDevlinkDevices
//! [`DumpDevlinkPorts`]: devlink::port::DumpDevlinkPorts
//! [`GetDevlinkPort`]: devlink::port::GetDevlinkPort
//! [`NewLink::new`]: rtnetlink::link::NewLink::new
//! [`SetLink`]: rtnetlink::link::SetLink
//! [`SetBridge`]: rtnetlink::link::SetBridge
//! [`DeleteLink`]: rtnetlink::link::DeleteLink
//! [`AddBridgeVlans`]: rtnetlink::bridge_vlan::AddBridgeVlans
//! [`DelBridgeVlans`]: rtnetlink::bridge_vlan::DelBridgeVlans
//! [`SetLinkModes`]: ethtool::link_mode::SetLinkModes
//! [`SetFec::new`]: ethtool::fec::SetFec::new
//! [`SplitPort`]: devlink::port::SplitPort
//! [`UnsplitPort`]: devlink::port::UnsplitPort
//!
//! # Platform support
//!
//! This crate is **little-endian Linux only**. It speaks the kernel netlink
//! ABI directly and assumes native (little-endian) byte order for host-endian
//! fields, and the raw syscall layer in [`sys`] is built around the Linux
//! `AF_NETLINK` socket interface. Building for any other target is a hard
//! compile error rather than a silent runtime misbehavior.

#[cfg(not(all(target_os = "linux", target_endian = "little")))]
compile_error!("the netlink_arena crate supports little-endian Linux targets only");

pub mod attr;
pub mod devlink;
pub mod error;
pub mod ethtool;
pub mod genetlink;
pub mod netlink;
pub mod rtnetlink;
pub mod sys;
pub mod transport;
pub mod types;

pub use crate::netlink::Request;
pub use bumpalo::Bump;
pub use bumpalo::collections::Vec as BVec;

use crate::error::Error;
use crate::genetlink::{GENL_CTRL_NAME, GENL_ID_CTRL, ResolveFamily, parse_family_id};
use crate::transport::sync_socket::NetlinkSocket;

/// An rtnetlink socket and a generic-netlink socket, plus the generic
/// family ids resolved so far.
pub struct Netlink {
    route: NetlinkSocket,
    genl: NetlinkSocket,
    families: Vec<(&'static str, u16)>,
}

impl Netlink {
    /// Open both sockets. Generic families resolve on first use.
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            route: NetlinkSocket::new(crate::sys::NETLINK_ROUTE)?,
            genl: NetlinkSocket::new(crate::sys::NETLINK_GENERIC)?,
            families: vec![(GENL_CTRL_NAME, GENL_ID_CTRL)],
        })
    }

    /// Raise both sockets' max receive buffer for very large dumps (e.g. a
    /// full route table). See [`NetlinkSocket::set_max_recv_buf`].
    pub fn set_max_recv_buf(&mut self, bytes: usize) {
        self.route.set_max_recv_buf(bytes);
        self.genl.set_max_recv_buf(bytes);
    }

    /// Send `req` and parse its reply into `arena`.
    pub fn get<'a, R: Request>(&mut self, arena: &'a Bump, req: &R) -> Result<R::Reply<'a>, Error> {
        let reply = self.request(req)?;
        R::parse(arena, reply)
    }

    /// Send `req` and wait for its ACK.
    pub fn apply<R>(&mut self, req: &R) -> Result<(), Error>
    where
        R: for<'a> Request<Reply<'a> = ()>,
    {
        let reply = self.request(req)?;
        R::parse(&Bump::new(), reply)
    }

    /// Send `req` and return the raw reply bytes.
    pub fn request<R: Request>(&mut self, req: &R) -> Result<&[u8], Error> {
        match R::FAMILY {
            None => self.route.request(req, 0),
            Some(name) => {
                let id = self.family_id(name)?;
                self.genl.request(req, id)
            }
        }
    }

    /// The id of generic-netlink family `name`, resolved once and cached.
    pub fn family_id(&mut self, name: &'static str) -> Result<u16, Error> {
        if let Some(&(_, id)) = self.families.iter().find(|(n, _)| *n == name) {
            return Ok(id);
        }
        let reply = self.genl.request(&ResolveFamily { name }, GENL_ID_CTRL)?;
        let id = parse_family_id(reply)?;
        self.families.push((name, id));
        Ok(id)
    }
}
