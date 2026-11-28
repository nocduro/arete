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
//! let mut nl = Netlink::new()?;
//! let arena = Bump::new();
//! let links = nl.get(&arena, &DumpLinks)?;
//! for link in links.interfaces.iter() {
//!     nl.apply(&SetLink::new(link.index).up())?;
//! }
//! # Ok(())
//! # }
//! ```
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
