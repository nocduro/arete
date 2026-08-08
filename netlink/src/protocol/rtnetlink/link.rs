// RTM_GETLINK dump: parse all interfaces with their attributes.
// Build link dump requests and parse multipart responses.

use std::mem::size_of;

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::ParseError;
use crate::protocol::netlink::*;
use crate::sys::AF_UNSPEC;
use crate::types::*;
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Kernel structs ---

/// Interface info message, follows the netlink header in RTM_*LINK messages.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct IfInfoMsg {
    pub family: u8,
    pub _pad: u8,
    pub r#type: u16,
    pub index: i32,
    pub flags: u32,
    pub change: u32,
}

pub const IFINFOMSG_SIZE: usize = size_of::<IfInfoMsg>();

impl IfInfoMsg {
    pub fn read_from(data: &[u8]) -> Result<Self, ParseError> {
        if data.len() < IFINFOMSG_SIZE {
            return Err(ParseError::TruncatedMessage);
        }
        Ok(Self {
            family: data[0],
            _pad: data[1],
            r#type: u16::from_ne_bytes([data[2], data[3]]),
            index: i32::from_ne_bytes([data[4], data[5], data[6], data[7]]),
            flags: u32::from_ne_bytes([data[8], data[9], data[10], data[11]]),
            change: u32::from_ne_bytes([data[12], data[13], data[14], data[15]]),
        })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        buf.push(self.family);
        buf.push(self._pad);
        buf.extend_from_slice(&self.r#type.to_ne_bytes());
        buf.extend_from_slice(&self.index.to_ne_bytes());
        buf.extend_from_slice(&self.flags.to_ne_bytes());
        buf.extend_from_slice(&self.change.to_ne_bytes());
    }
}

// --- RTNetlink message types ---

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;

// --- Interface flags (from <linux/if.h>) ---

pub const IFF_UP: u32 = 1 << 0;

// --- IFLA attribute constants ---

pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_BROADCAST: u16 = 2;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_LINK: u16 = 5;
pub const IFLA_QDISC: u16 = 6;
pub const IFLA_STATS: u16 = 7;
pub const IFLA_MASTER: u16 = 10;
pub const IFLA_OPERSTATE: u16 = 16;
pub const IFLA_LINKMODE: u16 = 17;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_GROUP: u16 = 27;
pub const IFLA_CARRIER: u16 = 33;
pub const IFLA_STATS64: u16 = 23;

// --- IFLA_LINKINFO nested attributes ---

pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;

// --- Bridge attributes (inside IFLA_INFO_DATA when kind = "bridge") ---

pub const IFLA_BR_FORWARD_DELAY: u16 = 1;
pub const IFLA_BR_MAX_AGE: u16 = 4;
pub const IFLA_BR_VLAN_FILTERING: u16 = 7;
pub const IFLA_BR_VLAN_PROTOCOL: u16 = 14;

// --- VLAN attributes (inside IFLA_INFO_DATA when kind = "vlan") ---

pub const IFLA_VLAN_ID: u16 = 1;
pub const IFLA_VLAN_FLAGS: u16 = 2;
pub const IFLA_VLAN_PROTOCOL: u16 = 5;

// --- Output types ---

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct LinkInfo<'a> {
    pub name: &'a str,
    pub index: u32,
    pub flags: u32,
    pub mtu: u32,
    /// Hardware address. `None` for interfaces without one (`addr_len == 0`
    /// devices such as WireGuard and tun — the kernel omits IFLA_ADDRESS).
    pub mac: Option<Mac>,
    pub oper_state: OperState,
    pub carrier: Option<u8>,
    pub master_index: Option<u32>,
    /// Lower device ifindex for stacked links (`IFLA_LINK`): the parent
    /// of a vlan. `None` for links that sit on nothing.
    pub link_index: Option<u32>,
    pub link_kind: Option<&'a str>,
    pub link_data: Option<LinkData>,
    pub stats: Option<LinkStats>,
}

/// Result of a full link dump. `interfaces` is sorted by interface index, so
/// [`by_index`](LinkDump::by_index) is an O(log n) binary search.
pub struct LinkDump<'a> {
    pub interfaces: BVec<'a, LinkInfo<'a>>,
}

impl<'a> LinkDump<'a> {
    pub fn by_index(&self, index: u32) -> Option<&LinkInfo<'a>> {
        let pos = self
            .interfaces
            .binary_search_by_key(&index, |i| i.index)
            .ok()?;
        self.interfaces.get(pos)
    }

    pub fn master_of(&self, iface: &LinkInfo<'a>) -> Option<&LinkInfo<'a>> {
        self.by_index(iface.master_index?)
    }
}

// --- Builders ---

#[derive(Default)]
struct LinkInfoBuilder<'a> {
    name: Option<&'a str>,
    index: Option<u32>,
    flags: u32,
    mtu: Option<u32>,
    mac: Option<[u8; 6]>,
    oper_state: Option<u8>,
    carrier: Option<u8>,
    master_index: Option<u32>,
    link_index: Option<u32>,
    link_kind: Option<&'a str>,
    link_data: Option<LinkData>,
    stats: Option<LinkStats>,
}

impl<'a> LinkInfoBuilder<'a> {
    fn finish(self) -> Result<LinkInfo<'a>, ParseError> {
        Ok(LinkInfo {
            name: self
                .name
                .ok_or(ParseError::MissingAttribute("IFLA_IFNAME"))?,
            index: self.index.ok_or(ParseError::MissingAttribute("ifindex"))?,
            flags: self.flags,
            mtu: self.mtu.ok_or(ParseError::MissingAttribute("IFLA_MTU"))?,
            mac: self.mac.map(Mac),
            oper_state: OperState::from(
                self.oper_state
                    .ok_or(ParseError::MissingAttribute("IFLA_OPERSTATE"))?,
            ),
            carrier: self.carrier,
            master_index: self.master_index,
            link_index: self.link_index,
            link_kind: self.link_kind,
            link_data: self.link_data,
            stats: self.stats,
        })
    }
}

/// Top-level attribute visitor for a single link message.
struct LinkAttrVisitor<'a> {
    arena: &'a Bump,
    builder: LinkInfoBuilder<'a>,
}

impl<'a> LinkAttrVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            builder: LinkInfoBuilder::default(),
        }
    }
}

impl<'a> AttributeVisitor for LinkAttrVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            IFLA_IFNAME => {
                self.builder.name = Some(attr_str_arena(self.arena, data)?);
            }
            IFLA_MTU => {
                self.builder.mtu = Some(attr_u32(data)?);
            }
            IFLA_ADDRESS => {
                if data.len() >= 6 {
                    self.builder.mac = Some(attr_mac(data)?);
                }
            }
            IFLA_OPERSTATE => {
                self.builder.oper_state = Some(attr_u8(data)?);
            }
            IFLA_CARRIER => {
                self.builder.carrier = Some(attr_u8(data)?);
            }
            IFLA_MASTER => {
                self.builder.master_index = Some(attr_u32(data)?);
            }
            IFLA_LINK => {
                self.builder.link_index = Some(attr_u32(data)?);
            }
            IFLA_STATS64 => {
                self.builder.stats = parse_link_stats64(data);
            }
            IFLA_LINKINFO => {
                let mut visitor = LinkInfoAttrVisitor::new(self.arena);
                walk_attributes(data, &mut visitor)?;
                self.builder.link_kind = visitor.kind;
                self.builder.link_data = visitor.link_data;
            }
            _ => {} // skip unknown attributes
        }
        Ok(())
    }
}

/// Visitor for IFLA_LINKINFO nested attributes.
struct LinkInfoAttrVisitor<'a> {
    arena: &'a Bump,
    kind: Option<&'a str>,
    link_data: Option<LinkData>,
    // We need kind before we can parse IFLA_INFO_DATA, but they may arrive
    // in either order. If DATA arrives first, stash the raw bytes.
    pending_data: Option<&'a [u8]>,
}

impl<'a> LinkInfoAttrVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            kind: None,
            link_data: None,
            pending_data: None,
        }
    }

    fn parse_info_data(&mut self, kind: &str, data: &[u8]) -> Result<(), ParseError> {
        match kind {
            "bridge" => {
                let mut v = BridgeDataVisitor::default();
                walk_attributes(data, &mut v)?;
                self.link_data = Some(LinkData::Bridge(BridgeData {
                    vlan_filtering: v.vlan_filtering.unwrap_or(false),
                    vlan_protocol: v.vlan_protocol.unwrap_or(0),
                }));
            }
            "vlan" => {
                let mut v = VlanDataVisitor::default();
                walk_attributes(data, &mut v)?;
                self.link_data = Some(LinkData::Vlan(VlanData {
                    id: v.id.unwrap_or(0),
                    protocol: v.protocol.unwrap_or(0),
                }));
            }
            _ => {} // skip unknown link kinds
        }
        Ok(())
    }
}

impl<'a> AttributeVisitor for LinkInfoAttrVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            IFLA_INFO_KIND => {
                let kind = attr_str_arena(self.arena, data)?;
                self.kind = Some(kind);
                // If we had pending data, parse it now
                if let Some(pending) = self.pending_data.take() {
                    self.parse_info_data(kind, pending)?;
                }
            }
            IFLA_INFO_DATA => {
                if let Some(kind) = self.kind {
                    self.parse_info_data(kind, data)?;
                } else {
                    // Stash data; we'll parse when kind arrives.
                    // Copy into arena since `data` borrows the recv buf.
                    let buf = self.arena.alloc_slice_copy(data);
                    self.pending_data = Some(buf);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Default)]
struct BridgeDataVisitor {
    vlan_filtering: Option<bool>,
    vlan_protocol: Option<u16>,
}

impl AttributeVisitor for BridgeDataVisitor {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            IFLA_BR_VLAN_FILTERING => {
                self.vlan_filtering = Some(attr_u8(data)? != 0);
            }
            IFLA_BR_VLAN_PROTOCOL => {
                // Stored as big-endian (network byte order) in the kernel
                if data.len() >= 2 {
                    self.vlan_protocol = Some(u16::from_be_bytes([data[0], data[1]]));
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Default)]
struct VlanDataVisitor {
    id: Option<u16>,
    protocol: Option<u16>,
}

impl AttributeVisitor for VlanDataVisitor {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            IFLA_VLAN_ID => {
                self.id = Some(attr_u16(data)?);
            }
            IFLA_VLAN_PROTOCOL => {
                if data.len() >= 2 {
                    self.protocol = Some(u16::from_be_bytes([data[0], data[1]]));
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Parse an IFLA_STATS64 payload. Fields are native-endian u64s laid out in
/// the order of `struct rtnl_link_stats64`. The struct has grown over kernel
/// versions, so we bounds-check before each read and return None if truncated.
fn parse_link_stats64(data: &[u8]) -> Option<LinkStats> {
    // We read the first 10 u64s. Every kernel since stats64 was introduced has
    // at least this many fields, but the struct has grown over versions, so we
    // bounds-check the 80 bytes up front and return None on a truncated attr
    // rather than panicking. chunks_exact then yields exactly-8-byte slices,
    // so the try_into can't fail and the unwrap is infallible by construction.
    let mut it = data
        .get(..80)?
        .chunks_exact(8)
        .map(|c| u64::from_ne_bytes(c.try_into().unwrap()));
    Some(LinkStats {
        rx_packets: it.next()?,
        tx_packets: it.next()?,
        rx_bytes: it.next()?,
        tx_bytes: it.next()?,
        rx_errors: it.next()?,
        tx_errors: it.next()?,
        rx_dropped: it.next()?,
        tx_dropped: it.next()?,
        multicast: it.next()?,
        collisions: it.next()?,
    })
}

// --- Request building ---

/// Build an RTM_GETLINK dump request into `buf`.
/// Returns the total message length.
pub fn build_link_dump_request(buf: &mut Vec<u8>, seq: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq);

    // IfInfoMsg — all zeros for a dump of everything
    let ifinfo = IfInfoMsg {
        family: AF_UNSPEC,
        _pad: 0,
        r#type: 0,
        index: 0,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(buf);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Build an RTM_GETLINK request for a single interface by index.
///
/// Unlike the dump request, this uses NLM_F_REQUEST without NLM_F_DUMP,
/// and sets IfInfoMsg.index to the target ifindex. The kernel returns
/// a single RTM_NEWLINK message, or NLMSG_ERROR(-ENODEV) if not found.
pub fn build_link_get_request(buf: &mut Vec<u8>, seq: u32, index: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETLINK, NLM_F_REQUEST, seq);

    let ifinfo = IfInfoMsg {
        family: AF_UNSPEC,
        _pad: 0,
        r#type: 0,
        index: index as i32,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(buf);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Build an RTM_GETLINK request for a single interface by name.
///
/// Uses NLM_F_REQUEST (no NLM_F_DUMP) with IfInfoMsg.index left at 0.
/// The IFLA_IFNAME attribute tells the kernel which interface to look up.
/// Returns a single RTM_NEWLINK, or NLMSG_ERROR(-ENODEV) if not found.
pub fn build_link_get_by_name_request(buf: &mut Vec<u8>, seq: u32, name: &str) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_GETLINK, NLM_F_REQUEST, seq);

    let ifinfo = IfInfoMsg {
        family: AF_UNSPEC,
        _pad: 0,
        r#type: 0,
        index: 0,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(buf);

    write_attr_str(buf, IFLA_IFNAME, name);

    patch_length(buf, header_offset);
    buf.len() - start
}

// --- Write support: create, delete, modify links ---

// --- NewLink typestate kinds ---

/// No specific link kind. `NewLink::new()` starts here. There is no `build`
/// in this state: the kernel rejects an RTM_NEWLINK without IFLA_INFO_KIND,
/// so a kind transition (e.g. `.bridge()`) is required first.
pub struct Generic;

/// Bridge link kind. Obtained via `.bridge()`, exposes `vlan_filtering()`.
pub struct Bridge {
    vlan_filtering: Option<bool>,
}

/// Dummy link kind. Obtained via `.dummy()`. Carries no kind-specific
/// data: a dummy is a software netdev that accepts the attribute and
/// enslavement operations a physical port does, which is what makes it
/// a switch-port stand-in for tests inside a network namespace.
pub struct Dummy;

/// VLAN link kind. Obtained via `.vlan(parent_index, vid)`.
///
/// Both values are taken by the transition rather than by later setters: the
/// kernel rejects a vlan RTM_NEWLINK that is missing either IFLA_LINK or
/// IFLA_VLAN_ID, so requiring them up front makes a half-specified vlan
/// unrepresentable instead of a runtime EINVAL.
pub struct Vlan {
    parent: u32,
    vid: u16,
}

/// Builder for RTM_NEWLINK requests, parameterized by link kind.
///
/// Shared methods (`mtu`, `up`) are available on all variants.
/// Kind-specific methods are only available after transitioning:
///
/// ```ignore
/// // Bridge with VLAN filtering
/// NewLink::new("br0").bridge().vlan_filtering(true).up().build(&mut buf, seq);
/// // VLAN subinterface: br0.100 on the bridge, or eth0.100 on a mgmt port
/// NewLink::new("br0.100").vlan(br0_index, 100).up().build(&mut buf, seq);
/// ```
pub struct NewLink<'a, K = Generic> {
    name: &'a str,
    mtu: Option<u32>,
    up: bool,
    kind: K,
}

// Methods available on all NewLink<K>
impl<'a, K> NewLink<'a, K> {
    pub fn mtu(mut self, mtu: u32) -> Self {
        self.mtu = Some(mtu);
        self
    }

    pub fn up(mut self) -> Self {
        self.up = true;
        self
    }

    fn ifinfo(&self) -> IfInfoMsg {
        IfInfoMsg {
            family: AF_UNSPEC,
            _pad: 0,
            r#type: 0,
            index: 0,
            flags: if self.up { IFF_UP } else { 0 },
            change: if self.up { IFF_UP } else { 0 },
        }
    }

    fn write_common(&self, buf: &mut Vec<u8>) {
        write_attr_str(buf, IFLA_IFNAME, self.name);
        if let Some(mtu) = self.mtu {
            write_attr_u32(buf, IFLA_MTU, mtu);
        }
    }

    fn begin_msg(&self, buf: &mut Vec<u8>, seq: u32) -> (usize, usize) {
        let start = buf.len();
        let header_offset = write_header(
            buf,
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        self.ifinfo().write_to(buf);
        self.write_common(buf);
        (start, header_offset)
    }
}

impl<'a> NewLink<'a, Generic> {
    pub fn new(name: &'a str) -> Self {
        Self {
            name,
            mtu: None,
            up: false,
            kind: Generic,
        }
    }

    /// Transition to a bridge-specific builder.
    pub fn bridge(self) -> NewLink<'a, Bridge> {
        NewLink {
            name: self.name,
            mtu: self.mtu,
            up: self.up,
            kind: Bridge {
                vlan_filtering: None,
            },
        }
    }

    /// Transition to a dummy-kind builder.
    pub fn dummy(self) -> NewLink<'a, Dummy> {
        NewLink {
            name: self.name,
            mtu: self.mtu,
            up: self.up,
            kind: Dummy,
        }
    }

    /// Transition to a vlan-specific builder over `parent_index`.
    ///
    /// `parent_index` is an ifindex, not a name, because the caller has
    /// already resolved the parent to decide it exists — the same reason
    /// [`SetLink::controller`] takes one.
    pub fn vlan(self, parent_index: u32, vid: u16) -> NewLink<'a, Vlan> {
        NewLink {
            name: self.name,
            mtu: self.mtu,
            up: self.up,
            kind: Vlan {
                parent: parent_index,
                vid,
            },
        }
    }
}

impl<'a> NewLink<'a, Bridge> {
    /// Enable or disable VLAN filtering on the bridge.
    pub fn vlan_filtering(mut self, enabled: bool) -> Self {
        self.kind.vlan_filtering = Some(enabled);
        self
    }

    /// Serialize the RTM_NEWLINK message into `buf`. Returns the message length.
    pub fn build(self, buf: &mut Vec<u8>, seq: u32) -> usize {
        let (start, header_offset) = self.begin_msg(buf, seq);

        let linkinfo = begin_nested(buf, IFLA_LINKINFO);
        write_attr_str(buf, IFLA_INFO_KIND, "bridge");

        if let Some(vf) = self.kind.vlan_filtering {
            let info_data = begin_nested(buf, IFLA_INFO_DATA);
            write_attr_u8(buf, IFLA_BR_VLAN_FILTERING, vf as u8);
            let len = buf.len();
            finish_nested(buf, info_data, len);
        }

        let len = buf.len();
        finish_nested(buf, linkinfo, len);

        patch_length(buf, header_offset);
        buf.len() - start
    }
}

impl<'a> NewLink<'a, Dummy> {
    /// Serialize the RTM_NEWLINK message into `buf`. Returns the message length.
    pub fn build(self, buf: &mut Vec<u8>, seq: u32) -> usize {
        let (start, header_offset) = self.begin_msg(buf, seq);

        let linkinfo = begin_nested(buf, IFLA_LINKINFO);
        write_attr_str(buf, IFLA_INFO_KIND, "dummy");
        let len = buf.len();
        finish_nested(buf, linkinfo, len);

        patch_length(buf, header_offset);
        buf.len() - start
    }
}

impl<'a> NewLink<'a, Vlan> {
    /// Serialize the RTM_NEWLINK message into `buf`. Returns the message length.
    ///
    /// No IFLA_VLAN_PROTOCOL is written: the kernel defaults to 802.1Q, which
    /// is the only protocol a management VLAN uses here. Writing it explicitly
    /// would mean carrying a field with exactly one possible value.
    pub fn build(self, buf: &mut Vec<u8>, seq: u32) -> usize {
        let (start, header_offset) = self.begin_msg(buf, seq);

        // The lower device. A vlan link with no IFLA_LINK is rejected with
        // EINVAL, which is why `vlan()` demands it.
        write_attr_u32(buf, IFLA_LINK, self.kind.parent);

        let linkinfo = begin_nested(buf, IFLA_LINKINFO);
        write_attr_str(buf, IFLA_INFO_KIND, "vlan");

        let info_data = begin_nested(buf, IFLA_INFO_DATA);
        write_attr_u16(buf, IFLA_VLAN_ID, self.kind.vid);
        let len = buf.len();
        finish_nested(buf, info_data, len);

        let len = buf.len();
        finish_nested(buf, linkinfo, len);

        patch_length(buf, header_offset);
        buf.len() - start
    }
}

/// Builder for RTM_SETLINK (modify existing interface) requests.
#[derive(Debug)]
pub struct SetLink {
    index: u32,
    up: Option<bool>,
    mtu: Option<u32>,
    controller: Option<u32>,
}

impl SetLink {
    pub fn new(index: u32) -> Self {
        Self {
            index,
            up: None,
            mtu: None,
            controller: None,
        }
    }

    /// Set admin state up.
    pub fn up(mut self) -> Self {
        self.up = Some(true);
        self
    }

    /// Set admin state down.
    pub fn down(mut self) -> Self {
        self.up = Some(false);
        self
    }

    /// Set the MTU.
    pub fn mtu(mut self, mtu: u32) -> Self {
        self.mtu = Some(mtu);
        self
    }

    /// Set the controller/master index (add port to bridge/bond).
    pub fn controller(mut self, master_index: u32) -> Self {
        self.controller = Some(master_index);
        self
    }

    /// Remove from any controller (bridge/bond).
    pub fn nomaster(self) -> Self {
        self.controller(0)
    }

    /// Serialize the RTM_SETLINK message into `buf`. Returns the message length.
    pub fn build(self, buf: &mut Vec<u8>, seq: u32) -> usize {
        let start = buf.len();
        let header_offset = write_header(buf, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);

        let (flags, change) = match self.up {
            Some(true) => (IFF_UP, IFF_UP),
            Some(false) => (0, IFF_UP),
            None => (0, 0),
        };

        let ifinfo = IfInfoMsg {
            family: AF_UNSPEC,
            _pad: 0,
            r#type: 0,
            index: self.index as i32,
            flags,
            change,
        };
        ifinfo.write_to(buf);

        if let Some(mtu) = self.mtu {
            write_attr_u32(buf, IFLA_MTU, mtu);
        }

        if let Some(master) = self.controller {
            write_attr_u32(buf, IFLA_MASTER, master);
        }

        patch_length(buf, header_offset);
        buf.len() - start
    }
}

pub const RTM_SETLINK: u16 = 19;

/// Builder for modifying attributes of an existing bridge.
///
/// Sends RTM_NEWLINK addressed by ifindex without NLM_F_CREATE | NLM_F_EXCL,
/// which the kernel treats as a modify of the existing device (what
/// `ip link set dev br0 type bridge ...` does). Member ports, MAC, and
/// addresses are untouched.
#[derive(Debug)]
pub struct SetBridge {
    index: u32,
    vlan_filtering: Option<bool>,
}

impl SetBridge {
    pub fn new(index: u32) -> Self {
        Self {
            index,
            vlan_filtering: None,
        }
    }

    /// Enable or disable VLAN filtering on the bridge.
    pub fn vlan_filtering(mut self, enabled: bool) -> Self {
        self.vlan_filtering = Some(enabled);
        self
    }

    /// Serialize the RTM_NEWLINK message into `buf`. Returns the message length.
    pub fn build(self, buf: &mut Vec<u8>, seq: u32) -> usize {
        let start = buf.len();
        let header_offset = write_header(buf, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);

        let ifinfo = IfInfoMsg {
            family: AF_UNSPEC,
            _pad: 0,
            r#type: 0,
            index: self.index as i32,
            flags: 0,
            change: 0,
        };
        ifinfo.write_to(buf);

        let linkinfo = begin_nested(buf, IFLA_LINKINFO);
        write_attr_str(buf, IFLA_INFO_KIND, "bridge");

        let info_data = begin_nested(buf, IFLA_INFO_DATA);
        if let Some(vf) = self.vlan_filtering {
            write_attr_u8(buf, IFLA_BR_VLAN_FILTERING, vf as u8);
        }
        let len = buf.len();
        finish_nested(buf, info_data, len);

        let len = buf.len();
        finish_nested(buf, linkinfo, len);

        patch_length(buf, header_offset);
        buf.len() - start
    }
}

/// Build an RTM_DELLINK request to delete an interface by index.
/// Returns the message length.
pub fn build_link_delete_request(buf: &mut Vec<u8>, seq: u32, index: u32) -> usize {
    let start = buf.len();
    let header_offset = write_header(buf, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);

    let ifinfo = IfInfoMsg {
        family: AF_UNSPEC,
        _pad: 0,
        r#type: 0,
        index: index as i32,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(buf);

    patch_length(buf, header_offset);
    buf.len() - start
}

/// Parse an RTM_NEWLINK/SETLINK/DELLINK response (ACK or error).
pub fn parse_link_ack(data: &[u8]) -> Result<(), ParseError> {
    for_each_message(data, |_header, _payload| Ok(()))
}

/// Parse a single-interface RTM_GETLINK response.
///
/// Returns `Ok(None)` if the kernel responded with ENODEV (-19),
/// meaning the interface doesn't exist.
pub fn parse_link_get<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<Option<LinkInfo<'a>>, ParseError> {
    let mut result: Option<LinkInfo<'a>> = None;

    match for_each_message(data, |header, payload| {
        if header.r#type != RTM_NEWLINK {
            return Ok(());
        }

        let ifinfo = IfInfoMsg::read_from(payload)?;
        let attr_data = &payload[IFINFOMSG_SIZE..];

        // Valid indices are always positive; a non-positive value is malformed.
        if ifinfo.index <= 0 {
            return Ok(());
        }

        let mut visitor = LinkAttrVisitor::new(arena);
        visitor.builder.index = Some(ifinfo.index as u32);
        visitor.builder.flags = ifinfo.flags;

        walk_attributes(attr_data, &mut visitor)?;
        result = Some(visitor.builder.finish()?);
        Ok(())
    }) {
        Ok(()) => Ok(result),
        Err(ParseError::NetlinkError(-19)) => Ok(None), // ENODEV
        Err(e) => Err(e),
    }
}

/// Parse a link dump response from the receive buffer.
pub fn parse_link_dump<'a>(arena: &'a Bump, data: &[u8]) -> Result<LinkDump<'a>, ParseError> {
    let mut interfaces = BVec::new_in(arena);

    for_each_message(data, |header, payload| {
        if header.r#type != RTM_NEWLINK {
            return Ok(());
        }

        let ifinfo = IfInfoMsg::read_from(payload)?;
        let attr_data = &payload[IFINFOMSG_SIZE..];

        // Wire format is i32 but valid indices are always positive; a
        // non-positive value (which would wrap to a huge u32) is malformed.
        if ifinfo.index <= 0 {
            return Ok(());
        }

        let mut visitor = LinkAttrVisitor::new(arena);
        visitor.builder.index = Some(ifinfo.index as u32);
        visitor.builder.flags = ifinfo.flags;

        walk_attributes(attr_data, &mut visitor)?;
        interfaces.push(visitor.builder.finish()?);
        Ok(())
    })?;

    // Sort by index so by_index can binary-search. The kernel usually dumps in
    // ascending index order already, making this close to a no-op, but we don't
    // rely on that. Memory is O(interfaces), independent of the index values.
    interfaces.sort_unstable_by_key(|i| i.index);

    Ok(LinkDump { interfaces })
}
