// Ethtool FEC (Forward Error Correction) via generic netlink.
//
// Queries ETHTOOL_MSG_FEC_GET to determine the active FEC encoding and
// which modes are configured on each interface. FEC is critical on
// high-speed links (25G+) where bit error rates require correction.
//
// The kernel response contains:
//   ETHTOOL_A_FEC_HEADER  — nested ethtool header (dev_name, dev_index)
//   ETHTOOL_A_FEC_MODES   — bitset of configured FEC modes (verbose form)
//   ETHTOOL_A_FEC_AUTO    — u8 bool, auto-select FEC from SFP module
//   ETHTOOL_A_FEC_ACTIVE  — u32 bit index of the currently active mode
//
// The MODES bitset uses verbose form by default, so the kernel sends
// entries with a bit index, name, and value. We match the names to our
// typed FecMode enum, and use the bit index to resolve which mode is active.

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::ParseError;
use crate::protocol::ethtool::bitset::{parse_bitset_verbose, write_bitset_verbose_nomask};
use crate::protocol::ethtool::link_mode::{ETHTOOL_A_HEADER_DEV_INDEX, ETHTOOL_A_HEADER_DEV_NAME};
use crate::protocol::genetlink::*;
use crate::protocol::netlink::*;
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Ethtool command constant ---

pub const ETHTOOL_MSG_FEC_GET: u8 = 29;
pub const ETHTOOL_MSG_FEC_SET: u8 = 30;

// --- FEC attribute constants ---

pub const ETHTOOL_A_FEC_HEADER: u16 = 1;
pub const ETHTOOL_A_FEC_MODES: u16 = 2;
pub const ETHTOOL_A_FEC_AUTO: u16 = 3;
pub const ETHTOOL_A_FEC_ACTIVE: u16 = 4;
pub const ETHTOOL_A_FEC_STATS: u16 = 5;

// --- FEC mode type ---

/// Forward error correction modes supported by the kernel.
///
/// Each variant corresponds to a named bit in the ETHTOOL_A_FEC_MODES
/// bitset. The kernel sends names like "None", "BaseR/Reed-Solomon", etc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum FecMode {
    /// No FEC encoding.
    None,
    /// Base-R FEC (clause 74, also called FC-FEC). Common on 25G links.
    BaseR,
    /// Reed-Solomon FEC (clause 108). Common on 100G+ links.
    Rs,
    /// Low-Latency Reed-Solomon FEC (clause 162). For latency-sensitive 100G+.
    Llrs,
    /// A FEC mode the kernel reported that we don't recognize yet.
    /// Carries the bit index so callers can still identify it.
    Unknown(u32),
}

impl FecMode {
    /// Match a kernel bitset name to a known FEC mode, falling back to
    /// `Unknown(index)` for unrecognized names.
    fn from_kernel_name(name: &str, index: u32) -> Self {
        match name {
            "None" => Self::None,
            s if s.starts_with("BaseR") => Self::BaseR,
            s if s.starts_with("RS") => Self::Rs,
            s if s.starts_with("LLRS") => Self::Llrs,
            _ => Self::Unknown(index),
        }
    }

    /// The kernel bitset name for this FEC mode, used in SET requests.
    /// Returns `None` for `Unknown` since we don't know the name.
    pub fn kernel_name(&self) -> Option<&'static str> {
        match self {
            Self::None => Some("None"),
            Self::BaseR => Some("BaseR/Reed-Solomon"),
            Self::Rs => Some("RS/Reed-Solomon"),
            Self::Llrs => Some("LLRS/Reed-Solomon"),
            Self::Unknown(_) => Option::None,
        }
    }
}

// --- Output type ---

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct EthtoolFec<'a> {
    pub dev_name: Option<&'a str>,
    pub dev_index: Option<u32>,
    /// Which FEC modes are configured on this interface.
    pub modes: BVec<'a, FecMode>,
    /// The currently active FEC mode on the link. None if the link is down,
    /// the device doesn't support FEC, or ETHTOOL_A_FEC_ACTIVE wasn't present.
    pub active: Option<FecMode>,
    /// Whether the driver auto-selects FEC mode based on the SFP module.
    pub auto_mode: Option<bool>,
}

// --- Builder ---

struct FecBuilder<'a> {
    dev_name: Option<&'a str>,
    dev_index: Option<u32>,
    /// Configured modes with their kernel bit indices, for resolving active.
    mode_entries: BVec<'a, (u32, FecMode)>,
    active_index: Option<u32>,
    auto_mode: Option<bool>,
}

impl<'a> FecBuilder<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            dev_name: None,
            dev_index: None,
            mode_entries: BVec::new_in(arena),
            active_index: None,
            auto_mode: None,
        }
    }

    fn finish(self, arena: &'a Bump) -> EthtoolFec<'a> {
        // Resolve active mode by matching the active bit index against the
        // MODES entries. The kernel sends both the index and name for each
        // mode in verbose form, so this is an exact match.
        let active = self.active_index.and_then(|idx| {
            self.mode_entries
                .iter()
                .find(|(entry_idx, _)| *entry_idx == idx)
                .map(|(_, mode)| *mode)
        });

        let mut modes = BVec::with_capacity_in(self.mode_entries.len(), arena);
        for (_, mode) in self.mode_entries.iter() {
            modes.push(*mode);
        }

        EthtoolFec {
            dev_name: self.dev_name,
            dev_index: self.dev_index,
            modes,
            active,
            auto_mode: self.auto_mode,
        }
    }
}

// --- Visitors ---

/// Visitor for top-level ETHTOOL_A_FEC_* attributes.
struct FecVisitor<'a> {
    arena: &'a Bump,
    builder: FecBuilder<'a>,
}

impl<'a> FecVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            builder: FecBuilder::new(arena),
        }
    }
}

impl<'a> AttributeVisitor for FecVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            ETHTOOL_A_FEC_HEADER => {
                let mut hdr = FecHeaderVisitor::new(self.arena);
                walk_attributes(data, &mut hdr)?;
                self.builder.dev_name = hdr.dev_name;
                self.builder.dev_index = hdr.dev_index;
            }
            ETHTOOL_A_FEC_MODES => {
                let entries = parse_bitset_verbose(self.arena, data)?;
                for entry in entries.iter() {
                    if entry.value {
                        let mode = FecMode::from_kernel_name(entry.name, entry.index);
                        self.builder.mode_entries.push((entry.index, mode));
                    }
                }
            }
            ETHTOOL_A_FEC_AUTO => {
                self.builder.auto_mode = Some(attr_u8(data)? != 0);
            }
            ETHTOOL_A_FEC_ACTIVE => {
                self.builder.active_index = Some(attr_u32(data)?);
            }
            _ => {} // skip ETHTOOL_A_FEC_STATS for now
        }
        Ok(())
    }
}

/// Visitor for the nested ETHTOOL_A_FEC_HEADER (same format as other headers).
struct FecHeaderVisitor<'a> {
    arena: &'a Bump,
    dev_name: Option<&'a str>,
    dev_index: Option<u32>,
}

impl<'a> FecHeaderVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            dev_name: None,
            dev_index: None,
        }
    }
}

impl<'a> AttributeVisitor for FecHeaderVisitor<'a> {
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

/// Build an ETHTOOL_MSG_FEC_GET dump request for all interfaces.
///
/// Uses the resolved ethtool family ID. The kernel returns one response per
/// interface that supports FEC, terminated by NLMSG_DONE.
pub fn build_fec_dump_request(buf: &mut Vec<u8>, seq: u32, family_id: u16) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, family_id, NLM_F_REQUEST | NLM_F_DUMP, seq);

    let genlhdr = GeNlMsgHeader {
        cmd: ETHTOOL_MSG_FEC_GET,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(buf);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Build an ETHTOOL_MSG_FEC_GET request for a single interface by index.
///
/// Includes a nested ETHTOOL_A_FEC_HEADER with ETHTOOL_A_HEADER_DEV_INDEX.
/// The kernel returns a single response, or NLMSG_ERROR(-ENODEV/-EOPNOTSUPP)
/// if the interface doesn't exist or doesn't support FEC.
pub fn build_fec_get_request(buf: &mut Vec<u8>, seq: u32, family_id: u16, index: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, family_id, NLM_F_REQUEST, seq);

    let genlhdr = GeNlMsgHeader {
        cmd: ETHTOOL_MSG_FEC_GET,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(buf);

    let nested = begin_nested(buf, ETHTOOL_A_FEC_HEADER);
    write_attr_u32(buf, ETHTOOL_A_HEADER_DEV_INDEX, index);
    let len = buf.len();
    finish_nested(buf, nested, len);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Build an ETHTOOL_MSG_FEC_GET request for a single interface by name.
///
/// Includes a nested ETHTOOL_A_FEC_HEADER with ETHTOOL_A_HEADER_DEV_NAME.
pub fn build_fec_get_by_name_request(
    buf: &mut Vec<u8>,
    seq: u32,
    family_id: u16,
    name: &str,
) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, family_id, NLM_F_REQUEST, seq);

    let genlhdr = GeNlMsgHeader {
        cmd: ETHTOOL_MSG_FEC_GET,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(buf);

    let nested = begin_nested(buf, ETHTOOL_A_FEC_HEADER);
    write_attr_str(buf, ETHTOOL_A_HEADER_DEV_NAME, name);
    let len = buf.len();
    finish_nested(buf, nested, len);

    patch_length(buf, header_offset);
    buf.len() - start
}

// --- FEC configuration for SET ---

/// What FEC configuration to apply to a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FecConfig {
    /// Force a specific FEC mode, disable auto-negotiation.
    /// The driver ignores the SFP module and uses exactly this mode.
    Manual(FecMode),
    /// Enable auto-negotiation: the driver reads the SFP module's EEPROM
    /// to determine which FEC encoding the cable/optic needs.
    Auto,
}

// --- SET request building ---

/// Build an ETHTOOL_MSG_FEC_SET request for an interface by name.
///
/// `FecConfig::Manual(mode)` sets that mode and disables auto.
/// `FecConfig::Auto` enables auto and clears manual modes.
///
/// `FecConfig::Manual(FecMode::Unknown(_))` returns
/// [`ParseError::UnsupportedValue`] — Unknown has no kernel name, so
/// encoding it would send only `AUTO=0`.
pub fn build_fec_set_request(
    buf: &mut Vec<u8>,
    seq: u32,
    family_id: u16,
    name: &str,
    config: FecConfig,
) -> Result<usize, ParseError> {
    // Reject before writing so a failed call leaves `buf` untouched.
    let manual_name = match config {
        FecConfig::Manual(mode) => Some(
            mode.kernel_name()
                .ok_or(ParseError::UnsupportedValue("unknown FEC mode"))?,
        ),
        FecConfig::Auto => None,
    };

    let start = buf.len();
    let header_offset = write_header(buf, family_id, NLM_F_REQUEST | NLM_F_ACK, seq);

    let genlhdr = GeNlMsgHeader {
        cmd: ETHTOOL_MSG_FEC_SET,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(buf);

    let nested = begin_nested(buf, ETHTOOL_A_FEC_HEADER);
    write_attr_str(buf, ETHTOOL_A_HEADER_DEV_NAME, name);
    let len = buf.len();
    finish_nested(buf, nested, len);

    match manual_name {
        Some(kernel_name) => {
            write_bitset_verbose_nomask(buf, ETHTOOL_A_FEC_MODES, &[kernel_name]);
            write_attr_u8(buf, ETHTOOL_A_FEC_AUTO, 0);
        }
        None => {
            write_bitset_verbose_nomask(buf, ETHTOOL_A_FEC_MODES, &[]);
            write_attr_u8(buf, ETHTOOL_A_FEC_AUTO, 1);
        }
    }

    patch_length(buf, header_offset);
    Ok(buf.len() - start)
}

/// Parse a FEC SET response. The kernel responds with NLMSG_ERROR where
/// code=0 means success (ACK). Returns `Ok(())` on success, or the
/// appropriate error.
pub fn parse_fec_set_response(data: &[u8]) -> Result<(), ParseError> {
    parse_ack(data)
}

// --- Parsing ---

/// Parse a single-interface FEC response.
///
/// Returns `Ok(None)` if the kernel responded with ENODEV (-19) or
/// EOPNOTSUPP (-95), meaning the interface doesn't exist or doesn't
/// support FEC (e.g. loopback).
pub fn parse_fec_get<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<Option<EthtoolFec<'a>>, ParseError> {
    let mut result: Option<EthtoolFec<'a>> = None;

    match for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(ParseError::TruncatedMessage);
        }

        let attr_data = &payload[GENLMSG_HEADER_SIZE..];
        let mut visitor = FecVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;
        result = Some(visitor.builder.finish(arena));
        Ok(())
    }) {
        Ok(()) => Ok(result),
        Err(ParseError::NetlinkError(-19)) => Ok(None), // ENODEV
        Err(ParseError::NetlinkError(-95)) => Ok(None), // EOPNOTSUPP
        Err(e) => Err(e),
    }
}

/// Parse an FEC dump response for all interfaces.
pub fn parse_fec_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BVec<'a, EthtoolFec<'a>>, ParseError> {
    let mut results = BVec::new_in(arena);

    for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(ParseError::TruncatedMessage);
        }

        let attr_data = &payload[GENLMSG_HEADER_SIZE..];
        let mut visitor = FecVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;
        results.push(visitor.builder.finish(arena));
        Ok(())
    })?;

    Ok(results)
}
