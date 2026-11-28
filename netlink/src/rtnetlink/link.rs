//! Interfaces (links): list them with [`DumpLinks`], look one up with
//! [`GetLink`], create one with [`NewLink`], change one with [`SetLink`] or
//! [`SetBridge`], and delete one with [`DeleteLink`].

use std::mem::size_of;

use bumpalo::Bump;

use crate::attr::{Attr, attrs};
use crate::error::Error;
use crate::netlink::*;
use crate::sys::AF_UNSPEC;
use crate::sys::ENODEV;
use crate::types::*;

// --- Kernel structs ---

/// `struct ifinfomsg`: follows the netlink header in RTM_*LINK messages.
/// See rtnetlink(7):
/// <https://man7.org/linux/man-pages/man7/rtnetlink.7.html>
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct IfInfoMsg {
    /// Address family: AF_UNSPEC, or AF_BRIDGE for bridge VLAN requests.
    pub family: u8,
    pub _pad: u8,
    /// Hardware type (ARPHRD_*, e.g. 1 = Ethernet), not the link kind.
    pub r#type: u16,
    /// Interface index; 0 in a request that names the link instead.
    pub index: i32,
    /// IFF_* flags, e.g. IFF_UP.
    pub flags: u32,
    /// In a SET: which `flags` bits to change. Unused in replies.
    pub change: u32,
}

pub const IFINFOMSG_SIZE: usize = size_of::<IfInfoMsg>();

impl IfInfoMsg {
    pub fn read_from(data: &[u8]) -> Result<Self, Error> {
        if data.len() < IFINFOMSG_SIZE {
            return Err(Error::TruncatedMessage);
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
pub const IFLA_BR_MAX_AGE: u16 = 3;
pub const IFLA_BR_VLAN_FILTERING: u16 = 7;
pub const IFLA_BR_VLAN_PROTOCOL: u16 = 8;

// --- VLAN attributes (inside IFLA_INFO_DATA when kind = "vlan") ---

pub const IFLA_VLAN_ID: u16 = 1;
pub const IFLA_VLAN_FLAGS: u16 = 2;
pub const IFLA_VLAN_PROTOCOL: u16 = 5;

// --- Output types ---

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
/// One interface, from [`DumpLinks`] or [`GetLink`].
pub struct LinkInfo<'a> {
    /// Interface name, e.g. "eth0".
    pub name: &'a str,
    /// Interface index (ifindex): the number other replies and requests
    /// use to name this interface.
    pub index: u32,
    /// IFF_* flags from `<linux/if.h>`. [`is_admin_up`](Self::is_admin_up)
    /// reads IFF_UP.
    pub flags: u32,
    /// Largest packet the link sends, in bytes.
    pub mtu: u32,
    /// Hardware address. `None` for interfaces without one (`addr_len == 0`
    /// devices such as WireGuard and tun — the kernel omits IFLA_ADDRESS).
    pub mac: Option<Mac>,
    /// Whether the link can pass traffic. Whether someone set it up is
    /// [`is_admin_up`](Self::is_admin_up).
    pub oper_state: OperState,
    /// 1 if the link has a carrier (cable in, signal present), 0 if not.
    pub carrier: Option<u8>,
    /// Index of the bridge or bond this link is a port of.
    /// [`LinkDump::master_of`] looks it up.
    pub master_index: Option<u32>,
    /// Lower device ifindex for stacked links (`IFLA_LINK`): the parent
    /// of a vlan. `None` for links that sit on nothing.
    pub link_index: Option<u32>,
    /// Kind of virtual link, e.g. "bridge", "vlan", "dummy". `None` for
    /// physical NICs.
    pub link_kind: Option<&'a str>,
    /// Bridge or vlan settings, when `link_kind` is "bridge" or "vlan".
    pub link_data: Option<LinkData>,
    /// Byte, packet, error and drop counters. They only grow, so a rate
    /// is the difference between two readings.
    pub stats: Option<LinkStats>,
}

impl LinkInfo<'_> {
    /// Whether the interface is administratively up (IFF_UP): someone set
    /// it up. Whether it can pass traffic is `oper_state`.
    pub fn is_admin_up(&self) -> bool {
        self.flags & IFF_UP != 0
    }
}

/// Result of a full link dump, sorted by interface index, so
/// [`by_index`](LinkDump::by_index) is an O(log n) binary search.
pub struct LinkDump<'a> {
    interfaces: &'a [LinkInfo<'a>],
}

impl<'a> LinkDump<'a> {
    /// Every interface, sorted by interface index.
    pub fn as_slice(&self) -> &'a [LinkInfo<'a>] {
        self.interfaces
    }

    pub fn iter(&self) -> std::slice::Iter<'a, LinkInfo<'a>> {
        self.interfaces.iter()
    }

    pub fn len(&self) -> usize {
        self.interfaces.len()
    }

    pub fn is_empty(&self) -> bool {
        self.interfaces.is_empty()
    }

    /// The link with this index, if it is in the dump.
    pub fn by_index(&self, index: u32) -> Option<&LinkInfo<'a>> {
        let pos = self
            .interfaces
            .binary_search_by_key(&index, |i| i.index)
            .ok()?;
        self.interfaces.get(pos)
    }

    /// The bridge or bond `iface` is a port of, if it is in the dump.
    pub fn master_of(&self, iface: &LinkInfo<'a>) -> Option<&LinkInfo<'a>> {
        self.by_index(iface.master_index?)
    }
}

impl<'a> IntoIterator for &LinkDump<'a> {
    type Item = &'a LinkInfo<'a>;
    type IntoIter = std::slice::Iter<'a, LinkInfo<'a>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

// --- Parsing ---

/// Parse one RTM_NEWLINK message. `None` for another message type, or a
/// non-positive ifindex: the wire field is i32 but valid indices are
/// positive, and a negative one would wrap to a huge u32.
fn parse_link_message<'a>(
    arena: &'a Bump,
    header: NlMsgHeader,
    payload: &[u8],
) -> Result<Option<LinkInfo<'a>>, Error> {
    if header.r#type != RTM_NEWLINK {
        return Ok(None);
    }
    let ifinfo = IfInfoMsg::read_from(payload)?;
    if ifinfo.index <= 0 {
        return Ok(None);
    }

    let mut name = None;
    let mut mtu = None;
    let mut oper_state = None;
    let mut link = LinkInfo {
        name: "",
        index: ifinfo.index as u32,
        flags: ifinfo.flags,
        mtu: 0,
        mac: None,
        oper_state: OperState::Unknown,
        carrier: None,
        master_index: None,
        link_index: None,
        link_kind: None,
        link_data: None,
        stats: None,
    };
    for a in attrs(&payload[IFINFOMSG_SIZE..]) {
        let a = a?;
        match a.ty {
            IFLA_IFNAME => name = Some(a.str_in(arena)?),
            IFLA_MTU => mtu = Some(a.u32()?),
            IFLA_ADDRESS if a.data.len() >= 6 => link.mac = Some(Mac(a.mac()?)),
            IFLA_OPERSTATE => oper_state = Some(a.u8()?),
            IFLA_CARRIER => link.carrier = Some(a.u8()?),
            IFLA_MASTER => link.master_index = Some(a.u32()?),
            IFLA_LINK => link.link_index = Some(a.u32()?),
            IFLA_STATS64 => link.stats = parse_link_stats64(a.data),
            IFLA_LINKINFO => {
                let (kind, data) = parse_linkinfo(a)?;
                link.link_kind = kind.map(|k| &*arena.alloc_str(k));
                link.link_data = data;
            }
            _ => {}
        }
    }
    link.name = name.ok_or(Error::MissingAttribute("IFLA_IFNAME"))?;
    link.mtu = mtu.ok_or(Error::MissingAttribute("IFLA_MTU"))?;
    link.oper_state = OperState::from(oper_state.ok_or(Error::MissingAttribute("IFLA_OPERSTATE"))?);
    Ok(Some(link))
}

/// Parse IFLA_LINKINFO into the link kind and, for bridges and vlans, its
/// IFLA_INFO_DATA. KIND and DATA may arrive in either order.
fn parse_linkinfo<'d>(linkinfo: Attr<'d>) -> Result<(Option<&'d str>, Option<LinkData>), Error> {
    let mut kind = None;
    let mut info_data = None;
    for a in linkinfo.nested() {
        let a = a?;
        match a.ty {
            IFLA_INFO_KIND => kind = Some(a.str()?),
            IFLA_INFO_DATA => info_data = Some(a),
            _ => {}
        }
    }
    let data = match (kind, info_data) {
        (Some("bridge"), Some(d)) => Some(LinkData::Bridge(parse_bridge_data(d)?)),
        (Some("vlan"), Some(d)) => Some(LinkData::Vlan(parse_vlan_data(d)?)),
        _ => None,
    };
    Ok((kind, data))
}

fn parse_bridge_data(info_data: Attr<'_>) -> Result<BridgeData, Error> {
    let mut bridge = BridgeData {
        vlan_filtering: false,
        vlan_protocol: 0,
    };
    for a in info_data.nested() {
        let a = a?;
        match a.ty {
            IFLA_BR_VLAN_FILTERING => bridge.vlan_filtering = a.u8()? != 0,
            IFLA_BR_VLAN_PROTOCOL if a.data.len() >= 2 => bridge.vlan_protocol = a.u16_be()?,
            _ => {}
        }
    }
    Ok(bridge)
}

fn parse_vlan_data(info_data: Attr<'_>) -> Result<VlanData, Error> {
    let mut vlan = VlanData { id: 0, protocol: 0 };
    for a in info_data.nested() {
        let a = a?;
        match a.ty {
            IFLA_VLAN_ID => vlan.id = a.u16()?,
            IFLA_VLAN_PROTOCOL if a.data.len() >= 2 => vlan.protocol = a.u16_be()?,
            _ => {}
        }
    }
    Ok(vlan)
}

/// Parse an IFLA_STATS64 payload. Fields are native-endian u64s laid out in
/// the order of `struct rtnl_link_stats64`. The struct has grown over kernel
/// versions, so the 80 bytes we read are bounds-checked up front; None if
/// truncated.
fn parse_link_stats64(data: &[u8]) -> Option<LinkStats> {
    // chunks_exact yields exactly-8-byte slices, so the try_into can't
    // fail and the unwrap is infallible by construction.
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

// --- Requests ---

/// RTM_GETLINK dump: every link.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::link::DumpLinks;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// let links = netlink.get(&arena, &DumpLinks)?;
/// for link in &links {
///     println!("{} {} mtu {}", link.index, link.name, link.mtu);
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct DumpLinks;

impl Request for DumpLinks {
    type Reply<'a> = LinkDump<'a>;

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq, |buf| {
            IfInfoMsg {
                family: AF_UNSPEC,
                _pad: 0,
                r#type: 0,
                index: 0,
                flags: 0,
                change: 0,
            }
            .write_to(buf);
        });
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<LinkDump<'a>, Error> {
        parse_link_dump(arena, reply)
    }
}

/// RTM_GETLINK for one link, by index (`ifinfomsg.ifi_index`) or by name
/// (`IFLA_IFNAME`). The kernel returns one RTM_NEWLINK, or ENODEV.
pub struct GetLink<'a> {
    pub target: Target<'a>,
}

impl<'a> GetLink<'a> {
    /// Look a link up by name. `None` if there is no such link.
    ///
    /// ```no_run
    /// # use netlink_arena::rtnetlink::link::GetLink;
    /// # use netlink_arena::{Bump, Netlink};
    /// # let mut netlink = Netlink::new()?;
    /// # let arena = Bump::new();
    /// if let Some(eth0) = netlink.get(&arena, &GetLink::by_name("eth0"))? {
    ///     println!("eth0 is index {}, mtu {}", eth0.index, eth0.mtu);
    /// }
    /// # Ok::<(), netlink_arena::error::Error>(())
    /// ```
    pub fn by_name(name: &'a str) -> Self {
        Self {
            target: Target::Name(name),
        }
    }

    /// Look a link up by index. `None` if there is no such link.
    ///
    /// ```no_run
    /// # use netlink_arena::rtnetlink::link::GetLink;
    /// # use netlink_arena::{Bump, Netlink};
    /// # let mut netlink = Netlink::new()?;
    /// # let arena = Bump::new();
    /// // Index 1 is the loopback interface.
    /// if let Some(link) = netlink.get(&arena, &GetLink::by_index(1))? {
    ///     println!("index 1 is {}", link.name);
    /// }
    /// # Ok::<(), netlink_arena::error::Error>(())
    /// ```
    pub fn by_index(index: u32) -> Self {
        Self {
            target: Target::Index(index),
        }
    }
}

impl Request for GetLink<'_> {
    type Reply<'a> = Option<LinkInfo<'a>>;

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_GETLINK, NLM_F_REQUEST, seq, |buf| {
            let index = match self.target {
                Target::Index(i) => i as i32,
                Target::Name(_) => 0,
            };
            IfInfoMsg {
                family: AF_UNSPEC,
                _pad: 0,
                r#type: 0,
                index,
                flags: 0,
                change: 0,
            }
            .write_to(buf);
            if let Target::Name(name) = self.target {
                write_attr_str(buf, IFLA_IFNAME, name);
            }
        });
    }

    fn validate(&self) -> Result<(), Error> {
        match self.target {
            Target::Index(_) => Ok(()),
            Target::Name(name) => check_ifname(name),
        }
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<Option<LinkInfo<'a>>, Error> {
        parse_link_get(arena, reply)
    }
}

// --- Write support: create, delete, modify links ---

// --- NewLink typestate kinds ---

/// No specific link kind. `NewLink::new()` starts here. It is not a
/// [`Request`] in this state: the kernel rejects an RTM_NEWLINK without
/// IFLA_INFO_KIND, so a kind transition (e.g. `.bridge()`) is required first.
pub struct Generic;

/// Bridge link kind. Obtained via `.bridge()`, exposes `vlan_filtering()`.
pub struct Bridge {
    vlan_filtering: Option<bool>,
}

/// Dummy link kind. Obtained via `.dummy()`. Carries no kind-specific
/// data.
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

/// Create a link. Pick its kind with [`bridge`](Self::bridge),
/// [`dummy`](Self::dummy) or [`vlan`](Self::vlan); `apply` doesn't accept
/// a `NewLink` until it has one. [`mtu`](Self::mtu) and [`up`](Self::up)
/// work on every kind.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::link::{GetLink, NewLink, SetLink};
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// // Bridge with VLAN filtering, created up.
/// netlink.apply(&NewLink::new("br0").bridge().vlan_filtering(true).up())?;
///
/// // A vlan names its parent by index, so look the bridge up.
/// let br0 = netlink.get(&arena, &GetLink::by_name("br0"))?.expect("created above");
///
/// // VLAN 100 on the bridge (any link can be the parent, e.g. eth0 for
/// // eth0.100). Create it down, then bring it up: see `vlan`.
/// netlink.apply(&NewLink::new("br0.100").vlan(br0.index, 100))?;
/// let vlan = netlink.get(&arena, &GetLink::by_name("br0.100"))?.expect("created above");
/// netlink.apply(&SetLink::new(vlan.index).up())?;
/// # Ok::<(), netlink_arena::error::Error>(())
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

    /// Write the RTM_NEWLINK message: ifinfomsg, common attributes, then
    /// whatever `body` writes.
    fn message(&self, buf: &mut Vec<u8>, seq: u32, body: impl FnOnce(&mut Vec<u8>)) {
        message(
            buf,
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            seq,
            |buf| {
                self.ifinfo().write_to(buf);
                self.write_common(buf);
                body(buf);
            },
        );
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

    /// Transition to a bridge-specific builder. Create bridges with
    /// `.up()`: an admin-down bridge forwards nothing, and with no lower
    /// device the up can't fail.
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

    /// Transition to a dummy-kind builder: a software netdev that takes
    /// the same attribute and enslavement operations a physical port does,
    /// used as a port stand-in for tests in a network namespace.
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
    ///
    /// Leave a vlan admin-down at create: asking for IFF_UP fails with
    /// ENETDOWN while the parent is down. Up it afterwards (the kernel also
    /// ups every vlan when its lower device comes up).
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
}

impl Request for NewLink<'_, Bridge> {
    type Reply<'a> = ();

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        self.message(buf, seq, |buf| {
            nested(buf, IFLA_LINKINFO, |buf| {
                write_attr_str(buf, IFLA_INFO_KIND, "bridge");
                if let Some(vf) = self.kind.vlan_filtering {
                    nested(buf, IFLA_INFO_DATA, |buf| {
                        write_attr_u8(buf, IFLA_BR_VLAN_FILTERING, vf as u8);
                    });
                }
            });
        });
    }

    fn validate(&self) -> Result<(), Error> {
        check_ifname(self.name)
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

impl Request for NewLink<'_, Dummy> {
    type Reply<'a> = ();

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        self.message(buf, seq, |buf| {
            nested(buf, IFLA_LINKINFO, |buf| {
                write_attr_str(buf, IFLA_INFO_KIND, "dummy");
            });
        });
    }

    fn validate(&self) -> Result<(), Error> {
        check_ifname(self.name)
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

/// No IFLA_VLAN_PROTOCOL is written: the kernel defaults to 802.1Q, which
/// is the only protocol a management VLAN uses here.
impl Request for NewLink<'_, Vlan> {
    type Reply<'a> = ();

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        self.message(buf, seq, |buf| {
            // The lower device.
            write_attr_u32(buf, IFLA_LINK, self.kind.parent);
            nested(buf, IFLA_LINKINFO, |buf| {
                write_attr_str(buf, IFLA_INFO_KIND, "vlan");
                nested(buf, IFLA_INFO_DATA, |buf| {
                    write_attr_u16(buf, IFLA_VLAN_ID, self.kind.vid);
                });
            });
        });
    }

    fn validate(&self) -> Result<(), Error> {
        check_ifname(self.name)
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

/// Builder for RTM_SETLINK (modify existing interface) requests.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::link::{GetLink, SetLink};
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// let eth0 = netlink.get(&arena, &GetLink::by_name("eth0"))?.expect("eth0 exists");
/// netlink.apply(&SetLink::new(eth0.index).mtu(9000).up())?;
///
/// // Make eth0 a port of br0.
/// let br0 = netlink.get(&arena, &GetLink::by_name("br0"))?.expect("br0 exists");
/// netlink.apply(&SetLink::new(eth0.index).controller(br0.index))?;
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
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
}

impl Request for SetLink {
    type Reply<'a> = ();

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq, |buf| {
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
        });
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

pub const RTM_SETLINK: u16 = 19;

/// Builder for modifying attributes of an existing bridge.
///
/// Sends RTM_NEWLINK addressed by ifindex without NLM_F_CREATE | NLM_F_EXCL,
/// which the kernel treats as a modify of the existing device (what
/// `ip link set dev br0 type bridge ...` does). Member ports, MAC, and
/// addresses are untouched.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::link::{GetLink, SetBridge};
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// let br0 = netlink.get(&arena, &GetLink::by_name("br0"))?.expect("br0 exists");
/// netlink.apply(&SetBridge::new(br0.index).vlan_filtering(true))?;
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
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
}

impl Request for SetBridge {
    type Reply<'a> = ();

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq, |buf| {
            let ifinfo = IfInfoMsg {
                family: AF_UNSPEC,
                _pad: 0,
                r#type: 0,
                index: self.index as i32,
                flags: 0,
                change: 0,
            };
            ifinfo.write_to(buf);

            nested(buf, IFLA_LINKINFO, |buf| {
                write_attr_str(buf, IFLA_INFO_KIND, "bridge");

                nested(buf, IFLA_INFO_DATA, |buf| {
                    if let Some(vf) = self.vlan_filtering {
                        write_attr_u8(buf, IFLA_BR_VLAN_FILTERING, vf as u8);
                    }
                });
            });
        });
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

/// RTM_DELLINK: delete the link with this index.
///
/// ```no_run
/// # use netlink_arena::rtnetlink::link::{DeleteLink, GetLink};
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// let br0 = netlink.get(&arena, &GetLink::by_name("br0"))?.expect("br0 exists");
/// netlink.apply(&DeleteLink { index: br0.index })?;
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct DeleteLink {
    pub index: u32,
}

impl Request for DeleteLink {
    type Reply<'a> = ();

    fn write(&self, buf: &mut Vec<u8>, seq: u32, _family_id: u16) {
        message(buf, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq, |buf| {
            IfInfoMsg {
                family: AF_UNSPEC,
                _pad: 0,
                r#type: 0,
                index: self.index as i32,
                flags: 0,
                change: 0,
            }
            .write_to(buf);
        });
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

/// Parse a single-interface RTM_GETLINK response.
///
/// Returns `Ok(None)` if the kernel responded with ENODEV,
/// meaning the interface doesn't exist.
pub fn parse_link_get<'a>(arena: &'a Bump, data: &[u8]) -> Result<Option<LinkInfo<'a>>, Error> {
    parse_single(data, &[ENODEV], |h, p| parse_link_message(arena, h, p))
}

/// Parse a link dump response from the receive buffer.
pub fn parse_link_dump<'a>(arena: &'a Bump, data: &[u8]) -> Result<LinkDump<'a>, Error> {
    let interfaces = collect_messages(arena, data, |h, p| parse_link_message(arena, h, p))?;
    // Sort by index so by_index can binary-search.
    interfaces.sort_unstable_by_key(|i| i.index);
    Ok(LinkDump { interfaces })
}
