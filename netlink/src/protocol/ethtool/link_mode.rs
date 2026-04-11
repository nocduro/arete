// Ethtool link mode dump via generic netlink.
// Parses speed, duplex, autoneg, and lanes per interface.

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::ParseError;
use crate::protocol::genetlink::*;
use crate::protocol::netlink::*;
use crate::types::Duplex;
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Ethtool command constants ---

pub const ETHTOOL_MSG_LINKMODES_GET: u8 = 4;

// --- Ethtool linkmodes attribute constants ---

pub const ETHTOOL_A_LINKMODES_HEADER: u16 = 1;
pub const ETHTOOL_A_LINKMODES_AUTONEG: u16 = 2;
pub const ETHTOOL_A_LINKMODES_OURS: u16 = 3;
pub const ETHTOOL_A_LINKMODES_PEER: u16 = 4;
pub const ETHTOOL_A_LINKMODES_SPEED: u16 = 5;
pub const ETHTOOL_A_LINKMODES_DUPLEX: u16 = 6;
pub const ETHTOOL_A_LINKMODES_MASTER_SLAVE_CFG: u16 = 7;
pub const ETHTOOL_A_LINKMODES_MASTER_SLAVE_STATE: u16 = 8;
pub const ETHTOOL_A_LINKMODES_LANES: u16 = 9;

// --- Ethtool header attribute constants ---

pub const ETHTOOL_A_HEADER_DEV_INDEX: u16 = 1;
pub const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
pub const ETHTOOL_A_HEADER_FLAGS: u16 = 3;

// --- Output type ---

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct EthtoolLinkMode<'a> {
    pub dev_name: Option<&'a str>,
    pub dev_index: Option<u32>,
    pub speed: Option<u32>,
    pub duplex: Option<Duplex>,
    pub autoneg: Option<bool>,
    pub lanes: Option<u32>,
}

// --- Builder ---

#[derive(Default)]
struct EthtoolLinkModeBuilder<'a> {
    dev_name: Option<&'a str>,
    dev_index: Option<u32>,
    speed: Option<u32>,
    duplex: Option<u8>,
    autoneg: Option<u8>,
    lanes: Option<u32>,
}

impl<'a> EthtoolLinkModeBuilder<'a> {
    fn finish(self) -> EthtoolLinkMode<'a> {
        EthtoolLinkMode {
            dev_name: self.dev_name,
            dev_index: self.dev_index,
            speed: self.speed,
            duplex: self.duplex.map(Duplex::from),
            autoneg: self.autoneg.map(|v| v != 0),
            lanes: self.lanes,
        }
    }
}

/// Visitor for top-level ETHTOOL_A_LINKMODES_* attributes.
struct LinkModeVisitor<'a> {
    arena: &'a Bump,
    builder: EthtoolLinkModeBuilder<'a>,
}

impl<'a> LinkModeVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            builder: EthtoolLinkModeBuilder::default(),
        }
    }
}

impl<'a> AttributeVisitor for LinkModeVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            ETHTOOL_A_LINKMODES_HEADER => {
                let mut hdr_visitor = EthtoolHeaderVisitor::new(self.arena);
                walk_attributes(data, &mut hdr_visitor)?;
                self.builder.dev_name = hdr_visitor.dev_name;
                self.builder.dev_index = hdr_visitor.dev_index;
            }
            ETHTOOL_A_LINKMODES_SPEED => {
                self.builder.speed = Some(attr_u32(data)?);
            }
            ETHTOOL_A_LINKMODES_DUPLEX => {
                self.builder.duplex = Some(attr_u8(data)?);
            }
            ETHTOOL_A_LINKMODES_AUTONEG => {
                self.builder.autoneg = Some(attr_u8(data)?);
            }
            ETHTOOL_A_LINKMODES_LANES => {
                self.builder.lanes = Some(attr_u32(data)?);
            }
            // Skip OURS, PEER — expensive bitset parsing, not needed for basic info
            _ => {}
        }
        Ok(())
    }
}

/// Visitor for the nested ETHTOOL_A_*_HEADER attributes.
struct EthtoolHeaderVisitor<'a> {
    arena: &'a Bump,
    dev_name: Option<&'a str>,
    dev_index: Option<u32>,
}

impl<'a> EthtoolHeaderVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            dev_name: None,
            dev_index: None,
        }
    }
}

impl<'a> AttributeVisitor for EthtoolHeaderVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            ETHTOOL_A_HEADER_DEV_NAME => {
                self.dev_name = Some(attr_str_arena(self.arena, data)?);
            }
            ETHTOOL_A_HEADER_DEV_INDEX => {
                self.dev_index = Some(attr_u32(data)?);
            }
            _ => {}
        }
        Ok(())
    }
}

// --- Request building ---

/// Build an ETHTOOL_MSG_LINKMODES_GET dump request.
/// `family_id` is the ethtool generic netlink family ID resolved at startup.
/// Returns the total message length.
pub fn build_linkmodes_dump_request(buf: &mut Vec<u8>, seq: u32, family_id: u16) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, family_id, NLM_F_REQUEST | NLM_F_DUMP, seq);

    let genlhdr = GeNlMsgHeader {
        cmd: ETHTOOL_MSG_LINKMODES_GET,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(buf);

    // No attributes needed for a dump of all interfaces

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Parse an ethtool linkmodes dump response.
pub fn parse_linkmodes_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BVec<'a, EthtoolLinkMode<'a>>, ParseError> {
    let mut results = BVec::new_in(arena);

    for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(ParseError::TruncatedMessage);
        }

        let attr_data = &payload[GENLMSG_HEADER_SIZE..];
        let mut visitor = LinkModeVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;
        results.push(visitor.builder.finish());
        Ok(())
    })?;

    Ok(results)
}
