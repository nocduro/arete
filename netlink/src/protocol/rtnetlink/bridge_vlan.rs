// Bridge VLAN dump: RTM_GETLINK with AF_BRIDGE + RTEXT_FILTER_BRVLAN.
//
// This is a separate request from the normal link dump. The kernel only
// includes IFLA_AF_SPEC with bridge VLAN entries when the request uses
// AF_BRIDGE family and sets the RTEXT_FILTER_BRVLAN ext mask.
//
// Wire format of each VLAN entry (IFLA_BRIDGE_VLAN_INFO):
//   struct bridge_vlan_info {
//       __u16 flags;   // BRIDGE_VLAN_INFO_PVID, BRIDGE_VLAN_INFO_UNTAGGED, etc.
//       __u16 vid;     // VLAN ID
//   };

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::ParseError;
use crate::protocol::netlink::*;
use crate::protocol::rtnetlink::link::{
    IFINFOMSG_SIZE, IfInfoMsg, RTM_DELLINK, RTM_GETLINK, RTM_NEWLINK, RTM_SETLINK,
};
use crate::sys::AF_BRIDGE;
use crate::types::BridgeVlanEntry;
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Constants ---

/// IFLA_AF_SPEC — address-family-specific attributes.
pub const IFLA_AF_SPEC: u16 = 26;

/// IFLA_EXT_MASK — extended info mask to request additional data.
pub const IFLA_EXT_MASK: u16 = 29;

/// RTEXT_FILTER_BRVLAN — request bridge VLAN info in the dump.
pub const RTEXT_FILTER_BRVLAN: u32 = 1 << 1;

/// IFLA_BRIDGE_FLAGS inside IFLA_AF_SPEC: where the operation applies.
pub const IFLA_BRIDGE_FLAGS: u16 = 0;

/// IFLA_BRIDGE_VLAN_INFO inside IFLA_AF_SPEC when AF_BRIDGE is used.
pub const IFLA_BRIDGE_VLAN_INFO: u16 = 2;

/// BRIDGE_FLAGS_SELF — apply the operation to the addressed device
/// itself instead of routing it through its bridge master. The only way
/// to manage the VLAN entries of the bridge *device*: with no flags the
/// kernel looks for the device's master, and a bridge has none
/// (EOPNOTSUPP).
pub const BRIDGE_FLAGS_SELF: u16 = 2;

// --- Output types ---

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct BridgeVlanDumpEntry<'a> {
    pub index: u32,
    pub vlans: BVec<'a, BridgeVlanEntry>,
}

/// Result of a bridge VLAN dump. `entries` is sorted by interface index, so
/// [`by_index`](BridgeVlanDump::by_index) is an O(log n) binary search.
pub struct BridgeVlanDump<'a> {
    pub entries: BVec<'a, BridgeVlanDumpEntry<'a>>,
}

impl<'a> BridgeVlanDump<'a> {
    pub fn by_index(&self, index: u32) -> Option<&BridgeVlanDumpEntry<'a>> {
        let pos = self
            .entries
            .binary_search_by_key(&index, |e| e.index)
            .ok()?;
        self.entries.get(pos)
    }
}

// --- Visitors ---

struct AfSpecBridgeVisitor<'a> {
    vlans: BVec<'a, BridgeVlanEntry>,
}

impl<'a> AfSpecBridgeVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            vlans: BVec::new_in(arena),
        }
    }
}

impl<'a> AttributeVisitor for AfSpecBridgeVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        if attr_type == IFLA_BRIDGE_VLAN_INFO {
            if data.len() < 4 {
                return Err(ParseError::TruncatedMessage);
            }
            let flags = u16::from_ne_bytes([data[0], data[1]]);
            let vid = u16::from_ne_bytes([data[2], data[3]]);
            self.vlans.push(BridgeVlanEntry { vid, flags });
        }
        Ok(())
    }
}

struct BridgeVlanAttrVisitor<'a> {
    arena: &'a Bump,
    vlans: BVec<'a, BridgeVlanEntry>,
}

impl<'a> BridgeVlanAttrVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            vlans: BVec::new_in(arena),
        }
    }
}

impl<'a> AttributeVisitor for BridgeVlanAttrVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        if attr_type == IFLA_AF_SPEC {
            let mut visitor = AfSpecBridgeVisitor::new(self.arena);
            walk_attributes(data, &mut visitor)?;
            self.vlans.append(&mut visitor.vlans);
        }
        Ok(())
    }
}

// --- Request building ---

/// Build a bridge VLAN dump request (RTM_GETLINK with AF_BRIDGE + BRVLAN filter).
pub fn build_bridge_vlan_dump_request(buf: &mut Vec<u8>, seq: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq);

    let ifinfo = IfInfoMsg {
        family: AF_BRIDGE,
        _pad: 0,
        r#type: 0,
        index: 0,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(buf);

    // Request bridge VLAN info via ext mask
    write_attr_u32(buf, IFLA_EXT_MASK, RTEXT_FILTER_BRVLAN);

    patch_length(buf, header_offset);
    buf.len() - start
}

// --- Parsing ---

/// Parse a bridge VLAN dump response.
pub fn parse_bridge_vlan_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BridgeVlanDump<'a>, ParseError> {
    let mut entries = BVec::new_in(arena);

    for_each_message(data, |header, payload| {
        if header.r#type != RTM_NEWLINK {
            return Ok(());
        }

        let ifinfo = IfInfoMsg::read_from(payload)?;
        if ifinfo.index <= 0 {
            return Ok(());
        }
        let index = ifinfo.index as u32;

        let attr_data = &payload[IFINFOMSG_SIZE..];
        let mut visitor = BridgeVlanAttrVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;

        if !visitor.vlans.is_empty() {
            visitor.vlans.sort_unstable_by_key(|v| v.vid);
            entries.push(BridgeVlanDumpEntry {
                index,
                vlans: visitor.vlans,
            });
        }
        Ok(())
    })?;

    // Sort by index so by_index can binary-search. Memory is O(entries),
    // independent of how large the index values are.
    entries.sort_unstable_by_key(|e| e.index);

    Ok(BridgeVlanDump { entries })
}

// --- Write support: add/remove VLANs on bridge ports ---

/// Write a single IFLA_BRIDGE_VLAN_INFO entry into the buffer.
fn write_vlan_info(buf: &mut Vec<u8>, vid: u16, flags: u16) {
    let mut data = [0u8; 4];
    data[0..2].copy_from_slice(&flags.to_ne_bytes());
    data[2..4].copy_from_slice(&vid.to_ne_bytes());
    write_attr(buf, IFLA_BRIDGE_VLAN_INFO, &data);
}

/// Build an RTM_SETLINK request to add one or more VLANs to a bridge port.
///
/// Each entry's `flags` should be a combination of `BridgeVlanEntry::PVID`
/// and/or `BridgeVlanEntry::UNTAGGED`, or 0 for a plain tagged VLAN. With
/// `on_self` false the operation applies to the given interface only
/// (matching `bridge vlan add` semantics); OR in `BridgeVlanEntry::MASTER`
/// to also apply it to the bridge device itself. With `on_self` true the
/// addressed device's own entries are edited — required when `index` *is*
/// the bridge (see [`BRIDGE_FLAGS_SELF`]).
pub fn build_vlan_add_request(
    buf: &mut Vec<u8>,
    seq: u32,
    index: u32,
    vlans: &[BridgeVlanEntry],
    on_self: bool,
) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);

    let ifinfo = IfInfoMsg {
        family: AF_BRIDGE,
        _pad: 0,
        r#type: 0,
        index: index as i32,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(buf);

    let af_spec = begin_nested(buf, IFLA_AF_SPEC);
    if on_self {
        write_attr(buf, IFLA_BRIDGE_FLAGS, &BRIDGE_FLAGS_SELF.to_ne_bytes());
    }
    for vlan in vlans {
        write_vlan_info(buf, vlan.vid, vlan.flags);
    }
    let len = buf.len();
    finish_nested(buf, af_spec, len);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Build an RTM_DELLINK request to remove one or more VLANs from a bridge
/// port (`on_self` false) or from the addressed device's own entries
/// (`on_self` true — the bridge-device case, see [`BRIDGE_FLAGS_SELF`]).
pub fn build_vlan_del_request(
    buf: &mut Vec<u8>,
    seq: u32,
    index: u32,
    vids: &[u16],
    on_self: bool,
) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);

    let ifinfo = IfInfoMsg {
        family: AF_BRIDGE,
        _pad: 0,
        r#type: 0,
        index: index as i32,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(buf);

    let af_spec = begin_nested(buf, IFLA_AF_SPEC);
    if on_self {
        write_attr(buf, IFLA_BRIDGE_FLAGS, &BRIDGE_FLAGS_SELF.to_ne_bytes());
    }
    for &vid in vids {
        write_vlan_info(buf, vid, 0);
    }
    let len = buf.len();
    finish_nested(buf, af_spec, len);

    patch_length(buf, header_offset);
    buf.len() - start
}
