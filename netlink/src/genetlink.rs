//! Generic netlink: family resolution (CTRL_CMD_GETFAMILY).
//! Used to discover the family ID for ethtool before sending ethtool commands.

use std::mem::size_of;

use bumpalo::Bump;

use crate::attr::{Attrs, attrs};
use crate::error::Error;
use crate::netlink::*;

// --- Header ---

/// `struct genlmsghdr`: follows the netlink header in generic-netlink
/// messages. See
/// <https://docs.kernel.org/userspace-api/netlink/intro.html>
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct GeNlMsgHeader {
    /// The family's command, e.g. ETHTOOL_MSG_LINKMODES_GET.
    pub cmd: u8,
    /// The family's protocol version.
    pub version: u8,
    pub reserved: u16,
}

pub const GENLMSG_HEADER_SIZE: usize = size_of::<GeNlMsgHeader>();

impl GeNlMsgHeader {
    pub fn write_to(&self, buf: &mut Vec<u8>) {
        buf.push(self.cmd);
        buf.push(self.version);
        buf.extend_from_slice(&self.reserved.to_ne_bytes());
    }
}

// --- Constants ---

/// Control family ID (GENL_ID_CTRL = NLMSG_MIN_TYPE = 0x10).
pub const GENL_ID_CTRL: u16 = 0x10;

pub const CTRL_CMD_GETFAMILY: u8 = 3;

pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;

/// Longest family name the kernel accepts, in bytes (GENL_NAMSIZ - 1).
pub const GENL_NAME_MAX: usize = 15;

// --- Requests ---

/// One command of a generic-netlink family: the family's name, its
/// command number and netlink flags, the attributes it carries, and how
/// its reply parses. Every `GenlCommand` is a [`Request`]; the socket
/// resolves `FAMILY` to an id and caches it.
pub trait GenlCommand {
    const FAMILY: &'static str;
    const CMD: u8;
    const FLAGS: u16;
    type Reply<'a>;

    fn attrs(&self, buf: &mut Vec<u8>);

    /// Check the command's caller input, as [`Request::validate`] does.
    fn validate(&self) -> Result<(), Error> {
        Ok(())
    }

    /// Parse the kernel's reply, as [`Request::parse`] does.
    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<Self::Reply<'a>, Error>;
}

impl<C: GenlCommand> Request for C {
    const FAMILY: Option<&'static str> = Some(C::FAMILY);
    type Reply<'a> = C::Reply<'a>;

    fn write(&self, buf: &mut Vec<u8>, seq: u32, family_id: u16) {
        genl_message(buf, family_id, seq, C::CMD, C::FLAGS, |buf| self.attrs(buf));
    }

    fn validate(&self) -> Result<(), Error> {
        GenlCommand::validate(self)
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<Self::Reply<'a>, Error> {
        <C as GenlCommand>::parse(arena, reply)
    }
}

/// Write one generic-netlink message: netlink header, genl header for
/// `cmd`, whatever `body` writes, then the patched length. Genl version
/// 1 — what the control, ethtool, and devlink families speak.
pub fn genl_message(
    buf: &mut Vec<u8>,
    family_id: u16,
    seq: u32,
    cmd: u8,
    flags: u16,
    body: impl FnOnce(&mut Vec<u8>),
) {
    message(buf, family_id, flags, seq, |buf| {
        GeNlMsgHeader {
            cmd,
            version: 1,
            reserved: 0,
        }
        .write_to(buf);
        body(buf);
    });
}

/// Name of the generic-netlink control family. Its id is fixed at
/// [`GENL_ID_CTRL`], so it never needs resolving.
pub const GENL_CTRL_NAME: &str = "nlctrl";

/// CTRL_CMD_GETFAMILY: resolve a family name to its numeric id.
pub struct ResolveFamily<'a> {
    pub name: &'a str,
}

impl GenlCommand for ResolveFamily<'_> {
    const FAMILY: &'static str = GENL_CTRL_NAME;
    const CMD: u8 = CTRL_CMD_GETFAMILY;
    const FLAGS: u16 = NLM_F_REQUEST;
    type Reply<'a> = u16;

    fn attrs(&self, buf: &mut Vec<u8>) {
        write_attr_str(buf, CTRL_ATTR_FAMILY_NAME, self.name);
    }

    fn validate(&self) -> Result<(), Error> {
        check_name(
            self.name,
            GENL_NAME_MAX,
            "genl family name must be 1-15 bytes with no NUL",
        )
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<u16, Error> {
        parse_family_id(reply)
    }
}

/// Iterate the attributes of a generic-netlink message payload, after
/// its genl header.
pub fn genl_attrs(payload: &[u8]) -> Result<Attrs<'_>, Error> {
    payload
        .get(GENLMSG_HEADER_SIZE..)
        .map(attrs)
        .ok_or(Error::TruncatedMessage)
}

/// Parse a CTRL_CMD_GETFAMILY response to extract the family ID.
pub fn parse_family_id(data: &[u8]) -> Result<u16, Error> {
    let mut family_id = None;
    for_each_message(data, |_header, payload| {
        for a in genl_attrs(payload)? {
            let a = a?;
            if a.ty == CTRL_ATTR_FAMILY_ID {
                family_id = Some(a.u16()?);
            }
        }
        Ok(())
    })?;
    family_id.ok_or(Error::MissingAttribute("CTRL_ATTR_FAMILY_ID"))
}
