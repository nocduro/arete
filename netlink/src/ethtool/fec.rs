//! Ethtool FEC (Forward Error Correction) via generic netlink.
//!
//! Queries ETHTOOL_MSG_FEC_GET to determine the active FEC encoding and
//! which modes are configured on each interface. FEC is critical on
//! high-speed links (25G+) where bit error rates require correction.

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
use crate::ethtool::ETHTOOL_GENL_NAME;
use crate::ethtool::bitset::{verbose_bits, write_bitset_verbose_nomask};
use crate::ethtool::link_mode::{
    EthtoolHeader, check_ethtool_target, parse_ethtool_header, write_ethtool_header,
};
use crate::genetlink::*;
use crate::netlink::*;
use crate::sys::{ENODEV, EOPNOTSUPP};
use crate::types::Target;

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
    pub modes: &'a [FecMode],
    /// The currently active FEC mode on the link. None if the link is down,
    /// the device doesn't support FEC, or ETHTOOL_A_FEC_ACTIVE wasn't present.
    pub active: Option<FecMode>,
    /// Whether the driver auto-selects FEC mode based on the SFP module.
    pub auto_mode: Option<bool>,
}

// --- Parsing ---

/// Parse one FEC_GET reply message.
fn parse_fec_message<'a>(arena: &'a Bump, payload: &[u8]) -> Result<EthtoolFec<'a>, Error> {
    let mut dev = EthtoolHeader::default();
    let mut modes_attr = None;
    let mut active_index = None;
    let mut auto_mode = None;
    for a in genl_attrs(payload)? {
        let a = a?;
        match a.ty {
            ETHTOOL_A_FEC_HEADER => dev = parse_ethtool_header(a)?,
            ETHTOOL_A_FEC_MODES => modes_attr = Some(a.data),
            ETHTOOL_A_FEC_AUTO => auto_mode = Some(a.u8()? != 0),
            ETHTOOL_A_FEC_ACTIVE => active_index = Some(a.u32()?),
            _ => {} // skip ETHTOOL_A_FEC_STATS for now
        }
    }

    // The configured modes are the set bits of MODES; the active mode is
    // the one whose bit index ACTIVE names.
    let mut modes = BVec::new_in(arena);
    let mut active = None;
    if let Some(data) = modes_attr {
        for entry in verbose_bits(data)? {
            let entry = entry?;
            if !entry.value {
                continue;
            }
            let mode = FecMode::from_kernel_name(entry.name, entry.index);
            if active.is_none() && active_index == Some(entry.index) {
                active = Some(mode);
            }
            modes.push(mode);
        }
    }

    Ok(EthtoolFec {
        dev_name: dev.name.map(|n| &*arena.alloc_str(n)),
        dev_index: dev.index,
        modes: modes.into_bump_slice(),
        active,
        auto_mode,
    })
}

// --- Requests ---

/// ETHTOOL_MSG_FEC_GET dump: FEC settings of every interface that
/// supports FEC.
///
/// ```no_run
/// # use netlink_arena::ethtool::fec::DumpFec;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// for fec in netlink.get(&arena, &DumpFec)? {
///     let name = fec.dev_name.unwrap_or("?");
///     println!("{name}: active {:?}, configured {:?}", fec.active, fec.modes);
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct DumpFec;

impl GenlCommand for DumpFec {
    const CMD: u8 = ETHTOOL_MSG_FEC_GET;
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_DUMP;
    const FAMILY: &'static str = ETHTOOL_GENL_NAME;
    type Reply<'a> = &'a [EthtoolFec<'a>];
    fn attrs(&self, _buf: &mut Vec<u8>) {}

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<&'a [EthtoolFec<'a>], Error> {
        parse_fec_dump(arena, reply)
    }
}

/// ETHTOOL_MSG_FEC_GET for one interface. The kernel returns one reply,
/// or ENODEV / EOPNOTSUPP.
///
/// ```no_run
/// # use netlink_arena::ethtool::fec::GetFec;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// use netlink_arena::types::Target;
///
/// if let Some(fec) = netlink.get(&arena, &GetFec { target: Target::Name("eth0") })? {
///     println!("eth0: active {:?}, auto {:?}", fec.active, fec.auto_mode);
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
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
///
/// ```no_run
/// # use netlink_arena::ethtool::fec::SetFec;
/// # use netlink_arena::Netlink;
/// # let mut netlink = Netlink::new()?;
/// use netlink_arena::ethtool::fec::{FecConfig, FecMode};
///
/// netlink.apply(&SetFec::new("eth0", FecConfig::Manual(FecMode::Rs))?)?;
/// netlink.apply(&SetFec::new("eth0", FecConfig::Auto)?)?;
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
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
    parse_single(data, &[ENODEV, EOPNOTSUPP], |_, p| {
        parse_fec_message(arena, p).map(Some)
    })
}

/// Parse an FEC dump response for all interfaces.
pub fn parse_fec_dump<'a>(arena: &'a Bump, data: &[u8]) -> Result<&'a [EthtoolFec<'a>], Error> {
    Ok(collect_messages(arena, data, |_, p| {
        parse_fec_message(arena, p).map(Some)
    })?)
}
