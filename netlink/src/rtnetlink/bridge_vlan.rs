//! Bridge VLAN membership: which VLANs each bridge port carries, tagged or
//! untagged. Read with [`DumpBridgeVlans`]; change with [`AddBridgeVlans`]
//! and [`DelBridgeVlans`].
//!
//! This is a separate request from the normal link dump. The kernel only
//! includes IFLA_AF_SPEC with bridge VLAN entries when the request uses
//! AF_BRIDGE family and sets the RTEXT_FILTER_BRVLAN ext mask.

// Wire format of each VLAN entry (IFLA_BRIDGE_VLAN_INFO):
//   struct bridge_vlan_info {
//       __u16 flags;   // BRIDGE_VLAN_INFO_PVID, BRIDGE_VLAN_INFO_UNTAGGED, etc.
//       __u16 vid;     // VLAN ID
//   };

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::attr::attrs;
use crate::error::Error;
use crate::netlink::*;
use crate::rtnetlink::link::{
    IFINFOMSG_SIZE, IfInfoMsg, RTM_DELLINK, RTM_GETLINK, RTM_NEWLINK, RTM_SETLINK,
};
use crate::sys::AF_BRIDGE;
use crate::types::BridgeVlanEntry;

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
    pub vlans: &'a [BridgeVlanEntry],
}

/// Result of a bridge VLAN dump, sorted by interface index, so
/// [`by_index`](BridgeVlanDump::by_index) is an O(log n) binary search.
pub struct BridgeVlanDump<'a> {
    entries: &'a [BridgeVlanDumpEntry<'a>],
}

impl<'a> BridgeVlanDump<'a> {
    /// Every entry, sorted by interface index.
    pub fn as_slice(&self) -> &'a [BridgeVlanDumpEntry<'a>] {
        self.entries
    }

    pub fn iter(&self) -> std::slice::Iter<'a, BridgeVlanDumpEntry<'a>> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn by_index(&self, index: u32) -> Option<&BridgeVlanDumpEntry<'a>> {
        let pos = self
            .entries
            .binary_search_by_key(&index, |e| e.index)
            .ok()?;
        self.entries.get(pos)
    }
}

impl<'a> IntoIterator for &BridgeVlanDump<'a> {
    type Item = &'a BridgeVlanDumpEntry<'a>;
    type IntoIter = std::slice::Iter<'a, BridgeVlanDumpEntry<'a>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

// --- Request building ---

/// RTM_GETLINK dump with AF_BRIDGE and the BRVLAN filter: every port's VLANs.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::bridge_vlan::DumpBridgeVlans;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// let ports = netlink.get(&arena, &DumpBridgeVlans)?;
/// for port in &ports {
///     for vlan in port.vlans {
///         println!("index {} vlan {} untagged={}", port.index, vlan.vid, vlan.is_untagged());
///     }
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct DumpBridgeVlans;

impl Request for DumpBridgeVlans {
    type Reply<'a> = BridgeVlanDump<'a>;

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq, |buf| {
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
        });
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<BridgeVlanDump<'a>, Error> {
        parse_bridge_vlan_dump(arena, reply)
    }
}

// --- Parsing ---

/// Parse a bridge VLAN dump response. Ports with no VLANs are left out.
pub fn parse_bridge_vlan_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BridgeVlanDump<'a>, Error> {
    let entries = collect_messages(arena, data, |header, payload| {
        if header.r#type != RTM_NEWLINK {
            return Ok(None);
        }
        let ifinfo = IfInfoMsg::read_from(payload)?;
        if ifinfo.index <= 0 {
            return Ok(None);
        }
        let mut vlans = BVec::new_in(arena);
        for a in attrs(&payload[IFINFOMSG_SIZE..]) {
            let a = a?;
            if a.ty != IFLA_AF_SPEC {
                continue;
            }
            for info in a.nested() {
                let info = info?;
                if info.ty == IFLA_BRIDGE_VLAN_INFO {
                    if info.data.len() < 4 {
                        return Err(Error::TruncatedMessage);
                    }
                    let flags = u16::from_ne_bytes([info.data[0], info.data[1]]);
                    let vid = u16::from_ne_bytes([info.data[2], info.data[3]]);
                    vlans.push(BridgeVlanEntry { vid, flags });
                }
            }
        }
        if vlans.is_empty() {
            return Ok(None);
        }
        vlans.sort_unstable_by_key(|v| v.vid);
        Ok(Some(BridgeVlanDumpEntry {
            index: ifinfo.index as u32,
            vlans: vlans.into_bump_slice(),
        }))
    })?;

    // Sort by index so by_index can binary-search.
    entries.sort_unstable_by_key(|e| e.index);

    Ok(BridgeVlanDump { entries })
}

// --- Write support: add/remove VLANs on bridge ports ---

/// Most VLAN entries one request carries: one per valid VLAN id.
pub const MAX_VLANS_PER_REQUEST: usize = 4094;

/// Check that `n` entries fit in one request.
fn check_vlan_count(n: usize) -> Result<(), Error> {
    if n > MAX_VLANS_PER_REQUEST {
        return Err(Error::InvalidRequest("more than 4094 VLANs in one request"));
    }
    Ok(())
}

/// Write a single IFLA_BRIDGE_VLAN_INFO entry into the buffer.
fn write_vlan_info(buf: &mut Vec<u8>, vid: u16, flags: u16) {
    let mut data = [0u8; 4];
    data[0..2].copy_from_slice(&flags.to_ne_bytes());
    data[2..4].copy_from_slice(&vid.to_ne_bytes());
    write_attr(buf, IFLA_BRIDGE_VLAN_INFO, &data);
}

/// RTM_SETLINK adding one or more VLANs to a bridge port.
///
/// Each entry's `flags` is a combination of `BridgeVlanEntry::PVID`
/// and/or `BridgeVlanEntry::UNTAGGED`, or 0 for a plain tagged VLAN. With
/// `on_self` false the operation applies to the given interface only
/// (matching `bridge vlan add` semantics); OR in `BridgeVlanEntry::MASTER`
/// to also apply it to the bridge device itself. With `on_self` true the
/// addressed device's own entries are edited — required when `index` *is*
/// the bridge (see [`BRIDGE_FLAGS_SELF`]).
///
/// ```no_run
/// # use netlink_arena::rtnetlink::bridge_vlan::AddBridgeVlans;
/// # use netlink_arena::rtnetlink::link::GetLink;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// use netlink_arena::types::BridgeVlanEntry;
///
/// // eth0 is a port of a VLAN-filtering bridge.
/// let eth0 = netlink.get(&arena, &GetLink::by_name("eth0"))?.expect("eth0 exists");
/// netlink.apply(&AddBridgeVlans {
///     index: eth0.index,
///     // Untagged in VLAN 10, tagged in VLAN 20.
///     vlans: &[BridgeVlanEntry::access(10), BridgeVlanEntry::trunk_tagged(20)],
///     on_self: false,
/// })?;
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct AddBridgeVlans<'a> {
    pub index: u32,
    pub vlans: &'a [BridgeVlanEntry],
    pub on_self: bool,
}

impl Request for AddBridgeVlans<'_> {
    type Reply<'a> = ();

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq, |buf| {
            let ifinfo = IfInfoMsg {
                family: AF_BRIDGE,
                _pad: 0,
                r#type: 0,
                index: self.index as i32,
                flags: 0,
                change: 0,
            };
            ifinfo.write_to(buf);

            nested(buf, IFLA_AF_SPEC, |buf| {
                if self.on_self {
                    write_attr(buf, IFLA_BRIDGE_FLAGS, &BRIDGE_FLAGS_SELF.to_ne_bytes());
                }
                for vlan in self.vlans {
                    write_vlan_info(buf, vlan.vid, vlan.flags);
                }
            });
        });
    }

    fn validate(&self) -> Result<(), Error> {
        check_vlan_count(self.vlans.len())
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

/// RTM_DELLINK removing one or more VLANs from a bridge port (`on_self`
/// false) or from the addressed device's own entries (`on_self` true —
/// the bridge-device case, see [`BRIDGE_FLAGS_SELF`]).
///
/// ```no_run
/// # use netlink_arena::rtnetlink::bridge_vlan::DelBridgeVlans;
/// # use netlink_arena::rtnetlink::link::GetLink;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// let eth0 = netlink.get(&arena, &GetLink::by_name("eth0"))?.expect("eth0 exists");
/// netlink.apply(&DelBridgeVlans { index: eth0.index, vids: &[20], on_self: false })?;
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct DelBridgeVlans<'a> {
    pub index: u32,
    pub vids: &'a [u16],
    pub on_self: bool,
}

impl Request for DelBridgeVlans<'_> {
    type Reply<'a> = ();

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq, |buf| {
            let ifinfo = IfInfoMsg {
                family: AF_BRIDGE,
                _pad: 0,
                r#type: 0,
                index: self.index as i32,
                flags: 0,
                change: 0,
            };
            ifinfo.write_to(buf);

            nested(buf, IFLA_AF_SPEC, |buf| {
                if self.on_self {
                    write_attr(buf, IFLA_BRIDGE_FLAGS, &BRIDGE_FLAGS_SELF.to_ne_bytes());
                }
                for &vid in self.vids {
                    write_vlan_info(buf, vid, 0);
                }
            });
        });
    }

    fn validate(&self) -> Result<(), Error> {
        check_vlan_count(self.vids.len())
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}
