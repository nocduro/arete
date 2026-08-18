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

// --- Request building ---

/// Envelope of one generic-netlink request: the family it targets and
/// its sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenlRequest {
    pub family_id: u16,
    pub seq: u32,
}

/// Write one generic-netlink message: netlink header, genl header for
/// `cmd`, whatever `body` writes, then the patched length. Genl version
/// 1 — what the control, ethtool, and devlink families speak.
pub fn genl_message(
    buf: &mut Vec<u8>,
    req: GenlRequest,
    cmd: u8,
    flags: u16,
    body: impl FnOnce(&mut Vec<u8>),
) {
    message(buf, req.family_id, flags, req.seq, |buf| {
        GeNlMsgHeader {
            cmd,
            version: 1,
            reserved: 0,
        }
        .write_to(buf);
        body(buf);
    });
}

/// Build a CTRL_CMD_GETFAMILY request for the given family name.
pub fn build_resolve_family_request(buf: &mut Vec<u8>, seq: u32, family_name: &str) {
    let req = GenlRequest {
        family_id: GENL_ID_CTRL,
        seq,
    };
    genl_message(buf, req, CTRL_CMD_GETFAMILY, NLM_F_REQUEST, |buf| {
        write_attr_str(buf, CTRL_ATTR_FAMILY_NAME, family_name);
    });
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
