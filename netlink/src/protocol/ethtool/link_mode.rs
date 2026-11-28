// Ethtool link mode dump via generic netlink.
// Parses speed, duplex, autoneg, lanes, and the supported/advertised
// link-mode speeds per interface.

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::Error;
use crate::protocol::ethtool::ETHTOOL_GENL_NAME;
use crate::protocol::ethtool::bitset::{Bitset, parse_bitset, write_bitset_verbose_set_indices};
use crate::protocol::genetlink::*;
use crate::protocol::netlink::*;
use crate::sys::{ENODEV, EOPNOTSUPP};
use crate::types::{Duplex, Target};
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Ethtool command constants ---

pub const ETHTOOL_MSG_LINKMODES_GET: u8 = 4;
pub const ETHTOOL_MSG_LINKMODES_SET: u8 = 5;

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

/// Request compact (SIZE/VALUE/MASK bitmap) bitsets in replies instead of
/// the verbose bit-by-bit form — ~10× smaller LINKMODES replies per port.
pub const ETHTOOL_FLAG_COMPACT_BITSETS: u32 = 1 << 0;

/// Write the nested ethtool request header `nla_type`: the device
/// selector (`None` for a dump of every device) and, if non-zero, the
/// header flags.
pub fn write_ethtool_header(
    buf: &mut Vec<u8>,
    nla_type: u16,
    target: Option<Target<'_>>,
    flags: u32,
) {
    nested(buf, nla_type, |buf| {
        match target {
            Some(Target::Index(index)) => write_attr_u32(buf, ETHTOOL_A_HEADER_DEV_INDEX, index),
            Some(Target::Name(name)) => write_attr_str(buf, ETHTOOL_A_HEADER_DEV_NAME, name),
            None => {}
        }
        if flags != 0 {
            write_attr_u32(buf, ETHTOOL_A_HEADER_FLAGS, flags);
        }
    });
}

/// Longest device name an ethtool header can carry, in bytes
/// (ALTIFNAMSIZ - 1): the kernel also matches alternative names.
pub const ETHTOOL_DEV_NAME_MAX: usize = 127;

/// Check a `Name` target for an ethtool header: 1 to
/// [`ETHTOOL_DEV_NAME_MAX`] bytes, no NUL. `Index` always passes.
pub fn check_ethtool_target(target: Target<'_>) -> Result<(), Error> {
    match target {
        Target::Index(_) => Ok(()),
        Target::Name(name) => check_name(
            name,
            ETHTOOL_DEV_NAME_MAX,
            "ethtool device name must be 1-127 bytes with no NUL",
        ),
    }
}

/// Sentinel the kernel reports when the link speed is not known
/// (e.g. link down) — `SPEED_UNKNOWN` in `<linux/ethtool.h>`, (u32)-1.
pub const SPEED_UNKNOWN: u32 = u32::MAX;

// --- Output type ---

/// Result of a full ethtool linkmodes dump. `modes` is sorted by interface
/// index, so [`by_index`](EthtoolLinkModeDump::by_index) is an O(log n) binary
/// search.
pub struct EthtoolLinkModeDump<'a> {
    pub modes: BVec<'a, EthtoolLinkMode<'a>>,
}

impl<'a> EthtoolLinkModeDump<'a> {
    pub fn by_index(&self, index: u32) -> Option<&EthtoolLinkMode<'a>> {
        let pos = self
            .modes
            .binary_search_by_key(&index, |m| m.dev_index)
            .ok()?;
        self.modes.get(pos)
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct EthtoolLinkMode<'a> {
    pub dev_name: &'a str,
    pub dev_index: u32,
    /// Link speed in Mb/s. `None` when the kernel reports [`SPEED_UNKNOWN`]
    /// (e.g. link down) or omits the attribute.
    pub speed: Option<u32>,
    pub duplex: Duplex,
    pub autoneg: bool,
    pub lanes: Option<u32>,
    /// Speeds (Mb/s) the device supports, from the OURS bitset mask.
    /// Sorted ascending, deduplicated across lane/media variants.
    pub supported_speeds: BVec<'a, u32>,
    /// Speeds (Mb/s) currently advertised (the admin/configured mask, from
    /// the OURS bitset values). With autoneg on this reflects configuration
    /// even when the link is down. Driver caveat: mlxsw reports an empty
    /// advertising mask whenever autoneg is off, so a forced speed is not
    /// visible here.
    pub advertised_speeds: BVec<'a, u32>,
    /// Link-mode bit indices of the supported *speed* modes only (bits
    /// that map to a speed in [`speed_for_mode_bit`]; flag bits like Pause,
    /// FEC, and port types are excluded). This is what `LinkModesConfig::Auto`
    /// wants: setting exactly these bits in the advertising mask restores
    /// "autonegotiate every speed" while leaving the flag bits untouched.
    pub supported_speed_bits: BVec<'a, u32>,
}

/// Speed in Mb/s for a link-mode bit, per the uapi
/// `ethtool_link_mode_bit_indices` enum in `<linux/ethtool.h>`. Bit
/// meanings are stable ABI — new modes only append — so unknown bits are
/// simply newer than this table (current through v6.15, bit 124) and
/// return `None`, as do flag bits (Autoneg, port types, Pause, FEC).
pub fn speed_for_mode_bit(bit: u32) -> Option<u32> {
    Some(match bit {
        0..=1 => 10,            // 10baseT Half/Full
        2..=3 => 100,           // 100baseT Half/Full
        4..=5 => 1_000,         // 1000baseT Half/Full
        6..=11 => return None,  // Autoneg, TP, AUI, MII, FIBRE, BNC
        12 => 10_000,           // 10000baseT
        13..=14 => return None, // Pause, Asym_Pause
        15 => 2_500,            // 2500baseX
        16 => return None,      // Backplane
        17 => 1_000,            // 1000baseKX
        18..=20 => 10_000,      // 10000baseKX4/KR/R_FEC
        21..=22 => 20_000,      // 20000baseMLD2/KR2
        23..=26 => 40_000,      // 40000baseKR4/CR4/SR4/LR4
        27..=30 => 56_000,      // 56000baseKR4/CR4/SR4/LR4
        31..=33 => 25_000,      // 25000baseCR/KR/SR
        34..=35 => 50_000,      // 50000baseCR2/KR2
        36..=39 => 100_000,     // 100000baseKR4/SR4/CR4/LR4_ER4
        40 => 50_000,           // 50000baseSR2
        41 => 1_000,            // 1000baseX
        42..=46 => 10_000,      // 10000baseCR/SR/LR/LRM/ER
        47 => 2_500,            // 2500baseT
        48 => 5_000,            // 5000baseT
        49..=51 => return None, // FEC_NONE/RS/BASER
        52..=56 => 50_000,      // 50000baseKR/SR/CR/LR_ER_FR/DR
        57..=61 => 100_000,     // 100000baseKR2/SR2/CR2/LR2_ER2_FR2/DR2
        62..=66 => 200_000,     // 200000baseKR4/SR4/LR4_ER4_FR4/DR4/CR4
        67 => 100,              // 100baseT1
        68 => 1_000,            // 1000baseT1
        69..=73 => 400_000,     // 400000baseKR8/SR8/LR8_ER8_FR8/DR8/CR8
        74 => return None,      // FEC_LLRS
        75..=79 => 100_000,     // 100000baseKR/SR/LR_ER_FR/CR/DR
        80..=84 => 200_000,     // 200000baseKR2/SR2/LR2_ER2_FR2/DR2/CR2
        85..=89 => 400_000,     // 400000baseKR4/SR4/LR4_ER4_FR4/DR4/CR4
        90..=91 => 100,         // 100baseFX Half/Full
        92 => 10,               // 10baseT1L
        93..=98 => 800_000,     // 800000baseCR8/KR8/DR8/DR8_2/SR8/VR8
        99..=102 => 10,         // 10baseT1S Full/Half/P2MP_Half, 10baseT1BRR
        103..=108 => 200_000,   // 200000baseCR/KR/DR/DR_2/SR/VR
        109..=114 => 400_000,   // 400000baseCR2/KR2/DR2/DR2_2/SR2/VR2
        115..=120 => 800_000,   // 800000baseCR4/KR4/DR4/DR4_2/SR4/VR4
        121..=124 => 1_600_000, // 1600000baseCR8/KR8/DR8/DR8_2
        _ => return None,       // newer than this table
    })
}

/// Push `speed` into a sorted, deduplicated speed list.
fn insert_speed(speeds: &mut BVec<'_, u32>, speed: u32) {
    if let Err(pos) = speeds.binary_search(&speed) {
        speeds.insert(pos, speed);
    }
}

// --- Builder ---

struct EthtoolLinkModeBuilder<'a> {
    dev_name: Option<&'a str>,
    dev_index: Option<u32>,
    speed: Option<u32>,
    duplex: Option<u8>,
    autoneg: Option<u8>,
    lanes: Option<u32>,
    supported_speeds: BVec<'a, u32>,
    advertised_speeds: BVec<'a, u32>,
    supported_speed_bits: BVec<'a, u32>,
}

impl<'a> EthtoolLinkModeBuilder<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            dev_name: None,
            dev_index: None,
            speed: None,
            duplex: None,
            autoneg: None,
            lanes: None,
            supported_speeds: BVec::new_in(arena),
            advertised_speeds: BVec::new_in(arena),
            supported_speed_bits: BVec::new_in(arena),
        }
    }

    fn finish(self) -> Result<EthtoolLinkMode<'a>, Error> {
        Ok(EthtoolLinkMode {
            dev_name: self.dev_name.ok_or(Error::MissingAttribute("dev_name"))?,
            dev_index: self.dev_index.ok_or(Error::MissingAttribute("dev_index"))?,
            speed: self.speed.filter(|&s| s != SPEED_UNKNOWN),
            duplex: Duplex::from(self.duplex.ok_or(Error::MissingAttribute("duplex"))?),
            autoneg: self.autoneg.ok_or(Error::MissingAttribute("autoneg"))? != 0,
            lanes: self.lanes,
            supported_speeds: self.supported_speeds,
            advertised_speeds: self.advertised_speeds,
            supported_speed_bits: self.supported_speed_bits,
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
            builder: EthtoolLinkModeBuilder::new(arena),
        }
    }
}

impl<'a> AttributeVisitor for LinkModeVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), Error> {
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
            ETHTOOL_A_LINKMODES_OURS => {
                // Supported bits with the advertised ones flagged — mask/value
                // in compact form (what our GETs request), listed-bit/value
                // in verbose form. Collapse the mode bits (media/lane
                // variants) down to unique speeds.
                match parse_bitset(self.arena, data)? {
                    Bitset::Compact(bits) => {
                        for bit in 0..bits.nbits() {
                            let Some(speed) = speed_for_mode_bit(bit) else {
                                continue;
                            };
                            if !bits.mask_bit(bit) {
                                continue;
                            }
                            self.builder.supported_speed_bits.push(bit);
                            insert_speed(&mut self.builder.supported_speeds, speed);
                            if bits.value_bit(bit) {
                                insert_speed(&mut self.builder.advertised_speeds, speed);
                            }
                        }
                    }
                    Bitset::Verbose(entries) => {
                        for entry in entries.iter() {
                            let Some(speed) = speed_for_mode_bit(entry.index) else {
                                continue;
                            };
                            self.builder.supported_speed_bits.push(entry.index);
                            insert_speed(&mut self.builder.supported_speeds, speed);
                            if entry.value {
                                insert_speed(&mut self.builder.advertised_speeds, speed);
                            }
                        }
                    }
                }
            }
            // Skip PEER — the link partner's advertisement, not needed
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

/// ETHTOOL_MSG_LINKMODES_GET dump: link modes of every interface, with
/// compact bitsets.
pub struct DumpLinkModes;

impl GenlCommand for DumpLinkModes {
    const CMD: u8 = ETHTOOL_MSG_LINKMODES_GET;
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_DUMP;
    const FAMILY: &'static str = ETHTOOL_GENL_NAME;
    type Reply<'a> = EthtoolLinkModeDump<'a>;
    fn attrs(&self, buf: &mut Vec<u8>) {
        write_ethtool_header(
            buf,
            ETHTOOL_A_LINKMODES_HEADER,
            None,
            ETHTOOL_FLAG_COMPACT_BITSETS,
        );
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<EthtoolLinkModeDump<'a>, Error> {
        parse_linkmodes_dump(arena, reply)
    }
}

/// ETHTOOL_MSG_LINKMODES_GET for one interface, with compact bitsets. The
/// kernel returns one reply, or ENODEV.
pub struct GetLinkModes<'a> {
    pub target: Target<'a>,
}

impl GenlCommand for GetLinkModes<'_> {
    const CMD: u8 = ETHTOOL_MSG_LINKMODES_GET;
    const FLAGS: u16 = NLM_F_REQUEST;
    const FAMILY: &'static str = ETHTOOL_GENL_NAME;
    type Reply<'a> = Option<EthtoolLinkMode<'a>>;
    fn attrs(&self, buf: &mut Vec<u8>) {
        write_ethtool_header(
            buf,
            ETHTOOL_A_LINKMODES_HEADER,
            Some(self.target),
            ETHTOOL_FLAG_COMPACT_BITSETS,
        );
    }

    fn validate(&self) -> Result<(), Error> {
        check_ethtool_target(self.target)
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<Option<EthtoolLinkMode<'a>>, Error> {
        parse_linkmodes_get(arena, reply)
    }
}

// --- Link mode configuration for SET ---

/// What link mode configuration to apply to a port.
///
/// Semantics verified against the v6.18 kernel (`net/ethtool/linkmodes.c`,
/// `ethnl_set_linkmodes`): the kernel read-modify-writes the driver's
/// current ksettings and no-ops when nothing changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkModesConfig<'a> {
    /// Disable autoneg and force a fixed speed (Mb/s). Sends AUTONEG=0 +
    /// SPEED; duplex and lanes are omitted (drivers like mlxsw pick every
    /// mode matching the speed and ignore duplex).
    Forced { speed_mbps: u32 },
    /// Enable autoneg, additionally advertising these link-mode bit
    /// indices. Listed bits are set in the advertising mask; every other
    /// bit — Pause, FEC, port types, already-advertised speeds — is
    /// preserved (the masked update [`write_bitset_verbose_set_indices`]
    /// documents).
    ///
    /// Pass the port's `supported_speed_bits` from a GET to advertise
    /// every speed. It cannot be empty: bare AUTONEG=1 leaves the
    /// advertising mask untouched, and on drivers like mlxsw — which
    /// report an empty mask while autoneg is off — the driver then
    /// rejects the request with EINVAL.
    Auto { advertise: &'a [u32] },
}

/// Most bits one `Auto` SET can advertise: each takes 16 bytes inside the
/// u16-sized OURS and BITS nests.
pub const MAX_ADVERTISE_BITS: usize = (u16::MAX as usize - 2 * NL_ATTR_HEADER_SIZE) / 16;

/// ETHTOOL_MSG_LINKMODES_SET for one interface by index. NLM_F_ACK is
/// required (see its doc). The kernel no-ops a request identical to the
/// current state; on a real change drivers like mlxsw bounce the port.
pub struct SetLinkModes<'a> {
    pub index: u32,
    pub config: LinkModesConfig<'a>,
}

impl GenlCommand for SetLinkModes<'_> {
    const CMD: u8 = ETHTOOL_MSG_LINKMODES_SET;
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;
    const FAMILY: &'static str = ETHTOOL_GENL_NAME;
    type Reply<'a> = ();
    fn attrs(&self, buf: &mut Vec<u8>) {
        write_ethtool_header(
            buf,
            ETHTOOL_A_LINKMODES_HEADER,
            Some(Target::Index(self.index)),
            0,
        );
        match self.config {
            LinkModesConfig::Forced { speed_mbps } => {
                write_attr_u8(buf, ETHTOOL_A_LINKMODES_AUTONEG, 0);
                write_attr_u32(buf, ETHTOOL_A_LINKMODES_SPEED, speed_mbps);
            }
            LinkModesConfig::Auto { advertise } => {
                write_attr_u8(buf, ETHTOOL_A_LINKMODES_AUTONEG, 1);
                write_bitset_verbose_set_indices(buf, ETHTOOL_A_LINKMODES_OURS, advertise);
            }
        }
    }

    fn validate(&self) -> Result<(), Error> {
        match self.config {
            LinkModesConfig::Auto { advertise } if advertise.len() > MAX_ADVERTISE_BITS => {
                Err(Error::InvalidRequest("more than 4095 advertise bits"))
            }
            _ => Ok(()),
        }
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

/// Parse a single-interface ethtool linkmodes response.
///
/// Returns `Ok(None)` if the kernel responded with ENODEV,
/// meaning the interface doesn't exist or doesn't support ethtool.
pub fn parse_linkmodes_get<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<Option<EthtoolLinkMode<'a>>, Error> {
    let mut result: Option<EthtoolLinkMode<'a>> = None;

    match for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(Error::TruncatedMessage);
        }

        let attr_data = &payload[GENLMSG_HEADER_SIZE..];
        let mut visitor = LinkModeVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;
        result = Some(visitor.builder.finish()?);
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

/// Parse an ethtool linkmodes dump response.
pub fn parse_linkmodes_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<EthtoolLinkModeDump<'a>, Error> {
    let mut modes = BVec::new_in(arena);

    for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(Error::TruncatedMessage);
        }

        let attr_data = &payload[GENLMSG_HEADER_SIZE..];
        let mut visitor = LinkModeVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;
        modes.push(visitor.builder.finish()?);
        Ok(())
    })?;

    // Sort by index so by_index can binary-search.
    modes.sort_unstable_by_key(|m| m.dev_index);

    Ok(EthtoolLinkModeDump { modes })
}
