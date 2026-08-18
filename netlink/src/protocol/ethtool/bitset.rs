// Ethtool bitset attribute parsing.
//
// Ethtool uses nested "bitset" attributes for variable-length bitmaps
// (FEC modes, link modes, features, etc.). The kernel can send two forms:
//
// **Verbose (bit-by-bit):** The default for GET replies. Each relevant bit
// is a nested entry with a u32 index, a human-readable name string, and
// a flag indicating whether the bit is set. The kernel only includes
// bits that are meaningful for the attribute — not all 100+ link mode bits.
//
// **Compact (binary bitmap):** Used by notifications and when the request
// sets ETHTOOL_FLAG_COMPACT_BITSETS. The bitmap is a packed array of u32
// words. Bit names are not included; the caller needs an external mapping.
//
// FEC uses verbose form (it maps bit names to typed enums); link modes
// request compact form (speed mapping is by bit index).

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::ParseError;
use crate::protocol::netlink::*;
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Bitset attribute constants (from <linux/ethtool_netlink.h>) ---

const ETHTOOL_A_BITSET_NOMASK: u16 = 1;
const ETHTOOL_A_BITSET_SIZE: u16 = 2;
const ETHTOOL_A_BITSET_BITS: u16 = 3;
const ETHTOOL_A_BITSET_VALUE: u16 = 4;
const ETHTOOL_A_BITSET_MASK: u16 = 5;

const ETHTOOL_A_BITSET_BITS_BIT: u16 = 1;

const ETHTOOL_A_BITSET_BIT_INDEX: u16 = 1;
const ETHTOOL_A_BITSET_BIT_NAME: u16 = 2;
const ETHTOOL_A_BITSET_BIT_VALUE: u16 = 3;

// --- Output type ---

/// A single bit entry parsed from a verbose-form ethtool bitset.
pub(crate) struct BitEntry<'a> {
    /// Bit index in the kernel's link mode enum.
    pub index: u32,
    /// Human-readable bit name from the kernel.
    pub name: &'a str,
    /// Whether the bit is set.
    pub value: bool,
}

/// A compact-form ethtool bitset: packed u32-word bitmaps. In GET replies
/// the mask is the supported set and the value the active/advertised set.
pub(crate) struct CompactBitset<'a> {
    /// Number of meaningful bits.
    pub size: u32,
    value: &'a [u8],
    mask: Option<&'a [u8]>,
}

impl CompactBitset<'_> {
    /// Bit `i` of a packed-u32-word bitmap (crate is little-endian-only,
    /// so this is plain byte order).
    fn bit(words: &[u8], i: u32) -> bool {
        words
            .get((i / 8) as usize)
            .is_some_and(|b| b & (1 << (i % 8)) != 0)
    }

    /// Whether bit `i` is set in the mask. NOMASK bitsets have no mask;
    /// the value bitmap is the entire set.
    pub fn mask_bit(&self, i: u32) -> bool {
        Self::bit(self.mask.unwrap_or(self.value), i)
    }

    pub fn value_bit(&self, i: u32) -> bool {
        Self::bit(self.value, i)
    }

    /// Bits to walk: declared SIZE, capped to the VALUE bitmap. A
    /// corrupt SIZE of `u32::MAX` must not become a 4-billion-iteration
    /// loop — `speed_for_mode_bit` returns `None` quickly past bit 124,
    /// but the iteration itself would still run to completion.
    pub fn nbits(&self) -> u32 {
        let bitmap_bits = (self.value.len() as u32).saturating_mul(8);
        self.size.min(bitmap_bits)
    }
}

/// An ethtool bitset in whichever form the kernel sent.
pub(crate) enum Bitset<'a> {
    Verbose(BVec<'a, BitEntry<'a>>),
    Compact(CompactBitset<'a>),
}

// --- Parsing ---

/// Parse an ethtool bitset attribute payload, either form.
pub(crate) fn parse_bitset<'a>(arena: &'a Bump, data: &[u8]) -> Result<Bitset<'a>, ParseError> {
    let mut top = BitsetTopVisitor::new(arena);
    walk_attributes(data, &mut top)?;
    match top.value {
        Some(value) => Ok(Bitset::Compact(CompactBitset {
            size: top
                .size
                .ok_or(ParseError::MissingAttribute("bitset size"))?,
            value,
            mask: top.mask,
        })),
        None => Ok(Bitset::Verbose(top.bits)),
    }
}

/// Parse a verbose-form ethtool bitset attribute payload.
///
/// Returns the list of bit entries with their index, name, and value.
/// Only meaningful for verbose form (the default for GET replies).
pub(crate) fn parse_bitset_verbose<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BVec<'a, BitEntry<'a>>, ParseError> {
    let mut top = BitsetTopVisitor::new(arena);
    walk_attributes(data, &mut top)?;
    Ok(top.bits)
}

// --- Visitors ---

struct BitsetTopVisitor<'a> {
    arena: &'a Bump,
    bits: BVec<'a, BitEntry<'a>>,
    size: Option<u32>,
    value: Option<&'a [u8]>,
    mask: Option<&'a [u8]>,
}

impl<'a> BitsetTopVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            bits: BVec::new_in(arena),
            size: None,
            value: None,
            mask: None,
        }
    }
}

impl<'a> AttributeVisitor for BitsetTopVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            ETHTOOL_A_BITSET_BITS => {
                let mut visitor = BitsetBitsVisitor::new(self.arena);
                walk_attributes(data, &mut visitor)?;
                self.bits = visitor.bits;
            }
            ETHTOOL_A_BITSET_SIZE => {
                self.size = Some(attr_u32(data)?);
            }
            // The bitmaps must outlive this call, so copy them into the
            // arena. Size is not bounded here: a huge attr is copied in
            // full. Link-mode bitmaps are typically ≤32 bytes, but that
            // is not enforced.
            ETHTOOL_A_BITSET_VALUE => {
                self.value = Some(self.arena.alloc_slice_copy(data));
            }
            ETHTOOL_A_BITSET_MASK => {
                self.mask = Some(self.arena.alloc_slice_copy(data));
            }
            _ => {}
        }
        Ok(())
    }
}

/// Visitor for the ETHTOOL_A_BITSET_BITS nested array.
struct BitsetBitsVisitor<'a> {
    arena: &'a Bump,
    bits: BVec<'a, BitEntry<'a>>,
}

impl<'a> BitsetBitsVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            bits: BVec::new_in(arena),
        }
    }
}

impl<'a> AttributeVisitor for BitsetBitsVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        if attr_type == ETHTOOL_A_BITSET_BITS_BIT {
            let mut visitor = SingleBitVisitor::new(self.arena);
            walk_attributes(data, &mut visitor)?;
            if let (Some(index), Some(name)) = (visitor.index, visitor.name) {
                self.bits.push(BitEntry {
                    index,
                    name,
                    value: visitor.value,
                });
            }
        }
        Ok(())
    }
}

/// Visitor for a single ETHTOOL_A_BITSET_BITS_BIT entry.
struct SingleBitVisitor<'a> {
    arena: &'a Bump,
    index: Option<u32>,
    name: Option<&'a str>,
    value: bool,
}

impl<'a> SingleBitVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            index: None,
            name: None,
            value: false,
        }
    }
}

impl<'a> AttributeVisitor for SingleBitVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            ETHTOOL_A_BITSET_BIT_INDEX => {
                self.index = Some(attr_u32(data)?);
            }
            ETHTOOL_A_BITSET_BIT_NAME => {
                self.name = Some(attr_str_arena(self.arena, data)?);
            }
            ETHTOOL_A_BITSET_BIT_VALUE => {
                // Flag type: presence means the bit is set, no payload needed.
                self.value = true;
            }
            _ => {}
        }
        Ok(())
    }
}

// --- Writing ---

/// Write a verbose-form bitset (with NOMASK) into `buf` as a nested attribute.
///
/// Uses NOMASK mode: the names listed with value=true are the complete desired
/// state. The kernel resolves names to bit indices internally.
///
/// `nla_type` is the outer attribute (e.g. ETHTOOL_A_FEC_MODES).
/// `names` is the list of kernel bitset name strings to set.
pub(crate) fn write_bitset_verbose_nomask(buf: &mut Vec<u8>, nla_type: u16, names: &[&str]) {
    use crate::protocol::netlink::*;

    let bitset_start = begin_nested(buf, nla_type);

    // ETHTOOL_A_BITSET_NOMASK — flag attribute, presence means nomask mode
    write_attr(buf, ETHTOOL_A_BITSET_NOMASK, &[]);

    let bits_start = begin_nested(buf, ETHTOOL_A_BITSET_BITS);
    for name in names {
        let bit_start = begin_nested(buf, ETHTOOL_A_BITSET_BITS_BIT);
        write_attr_str(buf, ETHTOOL_A_BITSET_BIT_NAME, name);
        write_attr(buf, ETHTOOL_A_BITSET_BIT_VALUE, &[]);
        let len = buf.len();
        finish_nested(buf, bit_start, len);
    }
    let len = buf.len();
    finish_nested(buf, bits_start, len);

    let len = buf.len();
    finish_nested(buf, bitset_start, len);
}

/// Write a verbose-form bitset addressing bits by index, WITHOUT the
/// NOMASK flag: the kernel sets exactly the listed bits and preserves
/// every unlisted bit. This is the masked-update form the ethtool CLI
/// uses for `autoneg on` — modify the speed modes, leave flag bits
/// (Pause, FEC, port types) alone.
pub(crate) fn write_bitset_verbose_set_indices(buf: &mut Vec<u8>, nla_type: u16, bits: &[u32]) {
    use crate::protocol::netlink::*;

    let bitset_start = begin_nested(buf, nla_type);

    let bits_start = begin_nested(buf, ETHTOOL_A_BITSET_BITS);
    for &bit in bits {
        let bit_start = begin_nested(buf, ETHTOOL_A_BITSET_BITS_BIT);
        write_attr_u32(buf, ETHTOOL_A_BITSET_BIT_INDEX, bit);
        write_attr(buf, ETHTOOL_A_BITSET_BIT_VALUE, &[]);
        let len = buf.len();
        finish_nested(buf, bit_start, len);
    }
    let len = buf.len();
    finish_nested(buf, bits_start, len);

    let len = buf.len();
    finish_nested(buf, bitset_start, len);
}
