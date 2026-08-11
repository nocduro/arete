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

/// Build a CTRL_CMD_GETFAMILY request for the given family name.
/// Returns the total message length.
pub fn build_resolve_family_request(buf: &mut Vec<u8>, seq: u32, family_name: &str) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, GENL_ID_CTRL, NLM_F_REQUEST, seq);

    let genlhdr = GeNlMsgHeader {
        cmd: CTRL_CMD_GETFAMILY,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(buf);

    write_attr_str(buf, CTRL_ATTR_FAMILY_NAME, family_name);

    patch_length(buf, header_offset);
    buf.len() - start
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
