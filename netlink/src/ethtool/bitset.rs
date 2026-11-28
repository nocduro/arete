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

use crate::attr::{Attr, Attrs, attrs};
use crate::error::Error;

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
pub(crate) struct BitEntry<'d> {
    /// Bit index in the kernel's link mode enum.
    pub index: u32,
    /// Human-readable bit name from the kernel.
    pub name: &'d str,
    /// Whether the bit is set.
    pub value: bool,
}

/// A compact-form ethtool bitset: packed u32-word bitmaps borrowed from
/// the reply. In GET replies the mask is the supported set and the value
/// the active/advertised set.
pub(crate) struct CompactBitset<'d> {
    /// Number of meaningful bits.
    pub size: u32,
    value: &'d [u8],
    mask: Option<&'d [u8]>,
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

/// The bit entries of a verbose-form bitset, read lazily from the reply.
/// Entries without an index or a name are skipped.
pub(crate) struct VerboseBits<'d> {
    bits: Attrs<'d>,
}

impl<'d> Iterator for VerboseBits<'d> {
    type Item = Result<BitEntry<'d>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let bit = match self.bits.next()? {
                Ok(a) if a.ty == ETHTOOL_A_BITSET_BITS_BIT => a,
                Ok(_) => continue,
                Err(e) => return Some(Err(e)),
            };
            match parse_bit(bit) {
                Ok(Some(entry)) => return Some(Ok(entry)),
                Ok(None) => continue,
                Err(e) => return Some(Err(e)),
            }
        }
    }
}

/// An ethtool bitset in whichever form the kernel sent.
pub(crate) enum Bitset<'d> {
    Verbose(VerboseBits<'d>),
    Compact(CompactBitset<'d>),
}

// --- Parsing ---

/// Parse an ethtool bitset attribute payload, either form. A VALUE
/// bitmap means compact form; otherwise the bits are verbose entries.
pub(crate) fn parse_bitset(data: &[u8]) -> Result<Bitset<'_>, Error> {
    let mut size = None;
    let mut value = None;
    let mut mask = None;
    let mut bits = attrs(&[]);
    for a in attrs(data) {
        let a = a?;
        match a.ty {
            ETHTOOL_A_BITSET_SIZE => size = Some(a.u32()?),
            ETHTOOL_A_BITSET_VALUE => value = Some(a.data),
            ETHTOOL_A_BITSET_MASK => mask = Some(a.data),
            ETHTOOL_A_BITSET_BITS => bits = a.nested(),
            _ => {}
        }
    }
    match value {
        Some(value) => Ok(Bitset::Compact(CompactBitset {
            size: size.ok_or(Error::MissingAttribute("bitset size"))?,
            value,
            mask,
        })),
        None => Ok(Bitset::Verbose(VerboseBits { bits })),
    }
}

/// The verbose bit entries of a bitset attribute payload, whatever else
/// it carries.
pub(crate) fn verbose_bits(data: &[u8]) -> Result<VerboseBits<'_>, Error> {
    let mut bits = attrs(&[]);
    for a in attrs(data) {
        let a = a?;
        if a.ty == ETHTOOL_A_BITSET_BITS {
            bits = a.nested();
        }
    }
    Ok(VerboseBits { bits })
}

/// Parse one ETHTOOL_A_BITSET_BITS_BIT entry. `None` when it lacks an
/// index or a name.
fn parse_bit(bit: Attr<'_>) -> Result<Option<BitEntry<'_>>, Error> {
    let mut index = None;
    let mut name = None;
    let mut value = false;
    for a in bit.nested() {
        let a = a?;
        match a.ty {
            ETHTOOL_A_BITSET_BIT_INDEX => index = Some(a.u32()?),
            ETHTOOL_A_BITSET_BIT_NAME => name = Some(a.str()?),
            // Flag attribute: presence means the bit is set.
            ETHTOOL_A_BITSET_BIT_VALUE => value = true,
            _ => {}
        }
    }
    let (Some(index), Some(name)) = (index, name) else {
        return Ok(None);
    };
    Ok(Some(BitEntry { index, name, value }))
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
    use crate::netlink::*;

    nested(buf, nla_type, |buf| {
        // ETHTOOL_A_BITSET_NOMASK — flag attribute, presence means nomask mode
        write_attr(buf, ETHTOOL_A_BITSET_NOMASK, &[]);

        nested(buf, ETHTOOL_A_BITSET_BITS, |buf| {
            for name in names {
                nested(buf, ETHTOOL_A_BITSET_BITS_BIT, |buf| {
                    write_attr_str(buf, ETHTOOL_A_BITSET_BIT_NAME, name);
                    write_attr(buf, ETHTOOL_A_BITSET_BIT_VALUE, &[]);
                });
            }
        });
    });
}

/// Write a verbose-form bitset addressing bits by index, WITHOUT the
/// NOMASK flag: the kernel sets exactly the listed bits and preserves
/// every unlisted bit. This is the masked-update form the ethtool CLI
/// uses for `autoneg on` — modify the speed modes, leave flag bits
/// (Pause, FEC, port types) alone.
pub(crate) fn write_bitset_verbose_set_indices(buf: &mut Vec<u8>, nla_type: u16, bits: &[u32]) {
    use crate::netlink::*;

    nested(buf, nla_type, |buf| {
        nested(buf, ETHTOOL_A_BITSET_BITS, |buf| {
            for &bit in bits {
                nested(buf, ETHTOOL_A_BITSET_BITS_BIT, |buf| {
                    write_attr_u32(buf, ETHTOOL_A_BITSET_BIT_INDEX, bit);
                    write_attr(buf, ETHTOOL_A_BITSET_BIT_VALUE, &[]);
                });
            }
        });
    });
}
