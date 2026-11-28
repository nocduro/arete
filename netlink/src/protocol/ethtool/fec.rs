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

use crate::error::Error;
use crate::protocol::ethtool::ETHTOOL_GENL_NAME;
use crate::protocol::ethtool::bitset::{parse_bitset_verbose, write_bitset_verbose_nomask};
use crate::protocol::ethtool::link_mode::{
    ETHTOOL_A_HEADER_DEV_INDEX, ETHTOOL_A_HEADER_DEV_NAME, check_ethtool_target,
    write_ethtool_header,
};
use crate::protocol::genetlink::*;
use crate::protocol::netlink::*;
use crate::sys::{ENODEV, EOPNOTSUPP};
use crate::types::Target;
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
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), Error> {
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
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), Error> {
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

// --- Requests ---

/// ETHTOOL_MSG_FEC_GET dump: FEC settings of every interface that
/// supports FEC.
pub struct DumpFec;

impl GenlCommand for DumpFec {
    const CMD: u8 = ETHTOOL_MSG_FEC_GET;
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_DUMP;
    const FAMILY: &'static str = ETHTOOL_GENL_NAME;
    type Reply<'a> = BVec<'a, EthtoolFec<'a>>;
    fn attrs(&self, _buf: &mut Vec<u8>) {}

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<BVec<'a, EthtoolFec<'a>>, Error> {
        parse_fec_dump(arena, reply)
    }
}

/// ETHTOOL_MSG_FEC_GET for one interface. The kernel returns one reply,
/// or ENODEV / EOPNOTSUPP.
pub struct GetFec<'a> {
    pub target: Target<'a>,
}

impl GenlCommand for GetFec<'_> {
    const CMD: u8 = ETHTOOL_MSG_FEC_GET;
    const FLAGS: u16 = NLM_F_REQUEST;
    const FAMILY: &'static str = ETHTOOL_GENL_NAME;
    type Reply<'a> = Option<EthtoolFec<'a>>;
    fn attrs(&self, buf: &mut Vec<u8>) {
        write_ethtool_header(buf, ETHTOOL_A_FEC_HEADER, Some(self.target), 0);
    }

    fn validate(&self) -> Result<(), Error> {
        check_ethtool_target(self.target)
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<Option<EthtoolFec<'a>>, Error> {
        parse_fec_get(arena, reply)
    }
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

// --- SET request ---

/// ETHTOOL_MSG_FEC_SET for one interface by name.
///
/// `FecConfig::Manual(mode)` sets that mode and disables auto;
/// `FecConfig::Auto` enables auto and clears manual modes.
pub struct SetFec<'a> {
    name: &'a str,
    /// Kernel bitset name of the manual mode; `None` means auto.
    manual: Option<&'static str>,
}

impl<'a> SetFec<'a> {
    /// `FecConfig::Manual(FecMode::Unknown(_))` is
    /// [`Error::InvalidRequest`]: Unknown has no kernel name, so
    /// encoding it would send only `AUTO=0`.
    pub fn new(name: &'a str, config: FecConfig) -> Result<Self, Error> {
        check_ethtool_target(Target::Name(name))?;
        let manual = match config {
            FecConfig::Manual(mode) => Some(
                mode.kernel_name()
                    .ok_or(Error::InvalidRequest("unknown FEC mode"))?,
            ),
            FecConfig::Auto => None,
        };
        Ok(Self { name, manual })
    }
}

impl GenlCommand for SetFec<'_> {
    const CMD: u8 = ETHTOOL_MSG_FEC_SET;
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;
    const FAMILY: &'static str = ETHTOOL_GENL_NAME;
    type Reply<'a> = ();
    fn attrs(&self, buf: &mut Vec<u8>) {
        write_ethtool_header(buf, ETHTOOL_A_FEC_HEADER, Some(Target::Name(self.name)), 0);
        match self.manual {
            Some(kernel_name) => {
                write_bitset_verbose_nomask(buf, ETHTOOL_A_FEC_MODES, &[kernel_name]);
                write_attr_u8(buf, ETHTOOL_A_FEC_AUTO, 0);
            }
            None => {
                write_bitset_verbose_nomask(buf, ETHTOOL_A_FEC_MODES, &[]);
                write_attr_u8(buf, ETHTOOL_A_FEC_AUTO, 1);
            }
        }
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

// --- Parsing ---

/// Parse a single-interface FEC response.
///
/// Returns `Ok(None)` if the kernel responded with ENODEV or
/// EOPNOTSUPP, meaning the interface doesn't exist or doesn't
/// support FEC (e.g. loopback).
pub fn parse_fec_get<'a>(arena: &'a Bump, data: &[u8]) -> Result<Option<EthtoolFec<'a>>, Error> {
    let mut result: Option<EthtoolFec<'a>> = None;

    match for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(Error::TruncatedMessage);
        }

        let attr_data = &payload[GENLMSG_HEADER_SIZE..];
        let mut visitor = FecVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;
        result = Some(visitor.builder.finish(arena));
        Ok(())
    }) {
        Ok(()) => Ok(result),
        Err(Error::Kernel { errno: ENODEV, .. }) => Ok(None),
        Err(Error::Kernel {
            errno: EOPNOTSUPP, ..
        }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Parse an FEC dump response for all interfaces.
pub fn parse_fec_dump<'a>(arena: &'a Bump, data: &[u8]) -> Result<BVec<'a, EthtoolFec<'a>>, Error> {
    let mut results = BVec::new_in(arena);

    for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(Error::TruncatedMessage);
        }

        let attr_data = &payload[GENLMSG_HEADER_SIZE..];
        let mut visitor = FecVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;
        results.push(visitor.builder.finish(arena));
        Ok(())
    })?;

    Ok(results)
}
