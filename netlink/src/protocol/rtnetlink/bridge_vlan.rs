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
    IFINFOMSG_SIZE, IFLA_IFNAME, IfInfoMsg, RTM_DELLINK, RTM_GETLINK, RTM_NEWLINK, RTM_SETLINK,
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

/// IFLA_BRIDGE_VLAN_INFO inside IFLA_AF_SPEC when AF_BRIDGE is used.
pub const IFLA_BRIDGE_VLAN_INFO: u16 = 2;

// --- Output types ---

#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct BridgeVlanDumpEntry<'a> {
    pub index: u32,
    pub vlans: BVec<'a, BridgeVlanEntry>,
}

/// Result of a bridge VLAN dump, with O(1) index lookup.
pub struct BridgeVlanDump<'a> {
    pub entries: BVec<'a, BridgeVlanDumpEntry<'a>>,
    /// Maps ifindex -> position in `entries`. u16::MAX means absent.
    index_to_pos: &'a [u16],
}

impl<'a> BridgeVlanDump<'a> {
    pub fn by_index(&self, index: u32) -> Option<&BridgeVlanDumpEntry<'a>> {
        let pos = *self.index_to_pos.get(index as usize)?;
        if pos == u16::MAX {
            return None;
        }
        self.entries.get(pos as usize)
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

/// Build a bridge VLAN request for a single interface by index.
///
/// Same as the dump request (AF_BRIDGE + RTEXT_FILTER_BRVLAN) but uses
/// NLM_F_REQUEST without NLM_F_DUMP and sets IfInfoMsg.index to the
/// target ifindex. The kernel returns a single RTM_NEWLINK with VLAN
/// entries, or NLMSG_ERROR(-ENODEV) if the interface doesn't exist.
pub fn build_bridge_vlan_get_request(buf: &mut Vec<u8>, seq: u32, index: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETLINK, NLM_F_REQUEST, seq);

    let ifinfo = IfInfoMsg {
        family: AF_BRIDGE,
        _pad: 0,
        r#type: 0,
        index: index as i32,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(buf);

    write_attr_u32(buf, IFLA_EXT_MASK, RTEXT_FILTER_BRVLAN);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Build a bridge VLAN request for a single interface by name.
///
/// Same as the by-index variant but leaves IfInfoMsg.index at 0 and adds
/// an IFLA_IFNAME attribute. The kernel's rtnl_getlink handler supports
/// name lookup regardless of address family (AF_BRIDGE here).
pub fn build_bridge_vlan_get_by_name_request(buf: &mut Vec<u8>, seq: u32, name: &str) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETLINK, NLM_F_REQUEST, seq);

    let ifinfo = IfInfoMsg {
        family: AF_BRIDGE,
        _pad: 0,
        r#type: 0,
        index: 0,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(buf);

    write_attr_str(buf, IFLA_IFNAME, name);
    write_attr_u32(buf, IFLA_EXT_MASK, RTEXT_FILTER_BRVLAN);

    patch_length(buf, header_offset);
    buf.len() - start
}

// --- Parsing ---

/// Parse a single-interface bridge VLAN response.
///
/// Returns `Ok(None)` if the kernel responded with ENODEV (-19),
/// or if the interface has no VLAN entries.
pub fn parse_bridge_vlan_get<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<Option<BridgeVlanDumpEntry<'a>>, ParseError> {
    let mut result: Option<BridgeVlanDumpEntry<'a>> = None;

    match for_each_message(data, |header, payload| {
        if header.r#type != RTM_NEWLINK {
            return Ok(());
        }

        let ifinfo = IfInfoMsg::read_from(payload)?;
        if ifinfo.index <= 0 {
            return Ok(());
        }

        let attr_data = &payload[IFINFOMSG_SIZE..];
        let mut visitor = BridgeVlanAttrVisitor::new(arena);
        walk_attributes(attr_data, &mut visitor)?;

        if !visitor.vlans.is_empty() {
            result = Some(BridgeVlanDumpEntry {
                index: ifinfo.index as u32,
                vlans: visitor.vlans,
            });
        }
        Ok(())
    }) {
        Ok(()) => Ok(result),
        Err(ParseError::NetlinkError(-19)) => Ok(None), // ENODEV
        Err(ParseError::NetlinkError(-95)) => Ok(None), // EOPNOTSUPP
        Err(e) => Err(e),
    }
}

/// Parse a bridge VLAN dump response.
pub fn parse_bridge_vlan_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BridgeVlanDump<'a>, ParseError> {
    let mut entries = BVec::new_in(arena);
    let mut max_index: u32 = 0;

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
            if index > max_index {
                max_index = index;
            }
            entries.push(BridgeVlanDumpEntry {
                index,
                vlans: visitor.vlans,
            });
        }
        Ok(())
    })?;

    // Build index lookup table
    let table_size = if entries.is_empty() {
        0
    } else {
        max_index as usize + 1
    };
    let table = arena.alloc_slice_fill_copy(table_size, u16::MAX);
    for (pos, entry) in entries.iter().enumerate() {
        if (entry.index as usize) < table_size {
            table[entry.index as usize] = pos as u16;
        }
    }

    Ok(BridgeVlanDump {
        entries,
        index_to_pos: table,
    })
}

// --- Write support: add/remove VLANs on bridge ports ---

/// Flags for BRIDGE_VLAN_INFO used in write requests.
const BRIDGE_VLAN_INFO_MASTER: u16 = 1 << 0;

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
/// and/or `BridgeVlanEntry::UNTAGGED`, or 0 for a plain tagged VLAN.
pub fn build_vlan_add_request(
    buf: &mut Vec<u8>,
    seq: u32,
    index: u32,
    vlans: &[BridgeVlanEntry],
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
    for vlan in vlans {
        write_vlan_info(buf, vlan.vid, vlan.flags | BRIDGE_VLAN_INFO_MASTER);
    }
    let len = buf.len();
    finish_nested(buf, af_spec, len);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Build an RTM_DELLINK request to remove one or more VLANs from a bridge port.
pub fn build_vlan_del_request(buf: &mut Vec<u8>, seq: u32, index: u32, vids: &[u16]) -> usize {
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
    for &vid in vids {
        write_vlan_info(buf, vid, BRIDGE_VLAN_INFO_MASTER);
    }
    let len = buf.len();
    finish_nested(buf, af_spec, len);

    patch_length(buf, header_offset);
    buf.len() - start
}
