// Generic netlink: family resolution (CTRL_CMD_GETFAMILY).
// Used to discover the family ID for ethtool before sending ethtool commands.

use std::mem::size_of;

use crate::error::ParseError;
use crate::protocol::netlink::*;
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Header ---

/// Generic netlink message header, follows the netlink header.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct GeNlMsgHeader {
    pub cmd: u8,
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

/// One command of a generic-netlink family: its command number, its
/// netlink flags, and the attributes it carries. Sent by wrapping it in
/// [`GenlMessage`] with the family's resolved id.
pub trait GenlCommand {
    const CMD: u8;
    const FLAGS: u16;
    fn attrs(&self, buf: &mut Vec<u8>);

    /// Check the command's caller input, as [`Request::validate`] does.
    fn validate(&self) -> Result<(), ParseError> {
        Ok(())
    }
}

/// A [`GenlCommand`] addressed to a resolved family, as a [`Request`].
pub struct GenlMessage<'c, C> {
    pub family_id: u16,
    pub cmd: &'c C,
}

impl<C: GenlCommand> Request for GenlMessage<'_, C> {
    fn write(&self, buf: &mut Vec<u8>, seq: u32) {
        genl_message(buf, self.family_id, seq, C::CMD, C::FLAGS, |buf| {
            self.cmd.attrs(buf)
        });
    }

    fn validate(&self) -> Result<(), ParseError> {
        self.cmd.validate()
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

/// CTRL_CMD_GETFAMILY: resolve a family name to its numeric id.
pub struct ResolveFamily<'a> {
    pub name: &'a str,
}

impl Request for ResolveFamily<'_> {
    fn write(&self, buf: &mut Vec<u8>, seq: u32) {
        genl_message(
            buf,
            GENL_ID_CTRL,
            seq,
            CTRL_CMD_GETFAMILY,
            NLM_F_REQUEST,
            |buf| {
                write_attr_str(buf, CTRL_ATTR_FAMILY_NAME, self.name);
            },
        );
    }

    fn validate(&self) -> Result<(), ParseError> {
        check_name(
            self.name,
            GENL_NAME_MAX,
            "genl family name must be 1-15 bytes with no NUL",
        )
    }
}

/// Parse a CTRL_CMD_GETFAMILY response to extract the family ID.
pub fn parse_family_id(data: &[u8]) -> Result<u16, ParseError> {
    let mut family_id: Option<u16> = None;

    for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(ParseError::TruncatedMessage);
        }

        let attr_data = &payload[GENLMSG_HEADER_SIZE..];
        let mut visitor = FamilyIdVisitor { family_id: None };
        walk_attributes(attr_data, &mut visitor)?;

        // Last non-empty wins across a multi-message reply.
        if visitor.family_id.is_some() {
            family_id = visitor.family_id;
        }
        Ok(())
    })?;

    family_id.ok_or(ParseError::MissingAttribute("CTRL_ATTR_FAMILY_ID"))
}

struct FamilyIdVisitor {
    family_id: Option<u16>,
}

impl AttributeVisitor for FamilyIdVisitor {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        if attr_type == CTRL_ATTR_FAMILY_ID {
            self.family_id = Some(attr_u16(data)?);
        }
        Ok(())
    }
}
