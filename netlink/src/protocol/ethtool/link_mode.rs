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

/// Result of a full ethtool linkmodes dump, with O(1) index lookup.
pub struct EthtoolLinkModeDump<'a> {
    pub modes: BVec<'a, EthtoolLinkMode<'a>>,
    /// Maps ifindex -> position in `modes`. u16::MAX means absent.
    index_to_pos: &'a [u16],
}

impl<'a> EthtoolLinkModeDump<'a> {
    pub fn by_index(&self, index: u32) -> Option<&EthtoolLinkMode<'a>> {
        let pos = *self.index_to_pos.get(index as usize)?;
        if pos == u16::MAX {
            return None;
        }
        self.modes.get(pos as usize)
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct EthtoolLinkMode<'a> {
    pub dev_name: &'a str,
    pub dev_index: u32,
    pub speed: u32,
    pub duplex: Duplex,
    pub autoneg: bool,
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
    fn finish(self) -> Result<EthtoolLinkMode<'a>, ParseError> {
        Ok(EthtoolLinkMode {
            dev_name: self
                .dev_name
                .ok_or(ParseError::MissingAttribute("dev_name"))?,
            dev_index: self
                .dev_index
                .ok_or(ParseError::MissingAttribute("dev_index"))?,
            speed: self.speed.ok_or(ParseError::MissingAttribute("speed"))?,
            duplex: Duplex::from(self.duplex.ok_or(ParseError::MissingAttribute("duplex"))?),
            autoneg: self
                .autoneg
                .ok_or(ParseError::MissingAttribute("autoneg"))?
                != 0,
            lanes: self.lanes,
        })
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

/// Build an ETHTOOL_MSG_LINKMODES_GET request for a single interface by index.
///
/// Unlike the dump request, this uses NLM_F_REQUEST without NLM_F_DUMP,
/// and includes a nested ETHTOOL_A_LINKMODES_HEADER with the target
/// ETHTOOL_A_HEADER_DEV_INDEX. The kernel returns a single response,
/// or NLMSG_ERROR(-ENODEV) if the interface doesn't exist.
pub fn build_linkmodes_get_request(
    buf: &mut Vec<u8>,
    seq: u32,
    family_id: u16,
    index: u32,
) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, family_id, NLM_F_REQUEST, seq);

    let genlhdr = GeNlMsgHeader {
        cmd: ETHTOOL_MSG_LINKMODES_GET,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(buf);

    // Nested header with dev_index to select the interface
    let nested = begin_nested(buf, ETHTOOL_A_LINKMODES_HEADER);
    write_attr_u32(buf, ETHTOOL_A_HEADER_DEV_INDEX, index);
    let len = buf.len();
    finish_nested(buf, nested, len);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Build an ETHTOOL_MSG_LINKMODES_GET request for a single interface by name.
///
/// Uses NLM_F_REQUEST (no NLM_F_DUMP) with a nested ETHTOOL_A_LINKMODES_HEADER
/// containing ETHTOOL_A_HEADER_DEV_NAME. The kernel returns a single response,
/// or NLMSG_ERROR(-ENODEV) if the interface doesn't exist.
pub fn build_linkmodes_get_by_name_request(
    buf: &mut Vec<u8>,
    seq: u32,
    family_id: u16,
    name: &str,
) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, family_id, NLM_F_REQUEST, seq);

    let genlhdr = GeNlMsgHeader {
        cmd: ETHTOOL_MSG_LINKMODES_GET,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(buf);

    // Nested header with dev_name to select the interface
    let nested = begin_nested(buf, ETHTOOL_A_LINKMODES_HEADER);
    write_attr_str(buf, ETHTOOL_A_HEADER_DEV_NAME, name);
    let len = buf.len();
    finish_nested(buf, nested, len);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Parse a single-interface ethtool linkmodes response.
///
/// Returns `Ok(None)` if the kernel responded with ENODEV (-19),
/// meaning the interface doesn't exist or doesn't support ethtool.
pub fn parse_linkmodes_get<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<Option<EthtoolLinkMode<'a>>, ParseError> {
    let mut result: Option<EthtoolLinkMode<'a>> = None;

    match for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(ParseError::TruncatedMessage);
        }

        let attr_data = &payload[GENLMSG_HEADER_SIZE..];
        let mut visitor = LinkModeVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;
        result = Some(visitor.builder.finish()?);
        Ok(())
    }) {
        Ok(()) => Ok(result),
        Err(ParseError::NetlinkError(-19)) => Ok(None), // ENODEV
        Err(ParseError::NetlinkError(-95)) => Ok(None), // EOPNOTSUPP (e.g. loopback)
        Err(e) => Err(e),
    }
}

/// Parse an ethtool linkmodes dump response.
pub fn parse_linkmodes_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<EthtoolLinkModeDump<'a>, ParseError> {
    let mut modes = BVec::new_in(arena);
    let mut max_index: u32 = 0;

    for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(ParseError::TruncatedMessage);
        }

        let attr_data = &payload[GENLMSG_HEADER_SIZE..];
        let mut visitor = LinkModeVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;
        let mode = visitor.builder.finish()?;
        max_index = max_index.max(mode.dev_index);
        modes.push(mode);
        Ok(())
    })?;

    // Build index lookup table
    let table_size = max_index as usize + 1;
    let table = arena.alloc_slice_fill_copy(table_size, u16::MAX);
    for (pos, mode) in modes.iter().enumerate() {
        let idx = mode.dev_index as usize;
        if idx < table_size {
            table[idx] = pos as u16;
        }
    }

    Ok(EthtoolLinkModeDump {
        modes,
        index_to_pos: table,
    })
}
