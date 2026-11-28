//! Devlink ports: dump/get, split, unsplit.
//!
//! A port reply carries the device handle, `port_index`, the port type,
//! and — when the driver set port attributes — the flavour, front-panel
//! number, lane count, whether it can be split, and (only when it is a
//! split subport) the split group and subport number. The netdev
//! ifindex/name are present only for Ethernet ports that currently have
//! a netdev.

use bumpalo::Bump;

use crate::devlink::*;
use crate::error::Error;
use crate::genetlink::{GenlCommand, genl_attrs};
use crate::netlink::*;
use crate::sys::ENODEV;

// --- Port attributes ---

pub const DEVLINK_ATTR_PORT_INDEX: u16 = 3;
pub const DEVLINK_ATTR_PORT_TYPE: u16 = 4;
pub const DEVLINK_ATTR_PORT_DESIRED_TYPE: u16 = 5;
pub const DEVLINK_ATTR_PORT_NETDEV_IFINDEX: u16 = 6;
pub const DEVLINK_ATTR_PORT_NETDEV_NAME: u16 = 7;
pub const DEVLINK_ATTR_PORT_IBDEV_NAME: u16 = 8;
pub const DEVLINK_ATTR_PORT_SPLIT_COUNT: u16 = 9;
pub const DEVLINK_ATTR_PORT_SPLIT_GROUP: u16 = 10;
pub const DEVLINK_ATTR_PORT_FLAVOUR: u16 = 77;
pub const DEVLINK_ATTR_PORT_NUMBER: u16 = 78;
pub const DEVLINK_ATTR_PORT_SPLIT_SUBPORT_NUMBER: u16 = 79;
pub const DEVLINK_ATTR_PORT_LANES: u16 = 147;
pub const DEVLINK_ATTR_PORT_SPLITTABLE: u16 = 148;

// --- Enums ---

/// What kind of link the port carries (`DEVLINK_PORT_TYPE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum DevlinkPortType {
    NotSet,
    Auto,
    Eth,
    Ib,
    Unknown(u16),
}

impl From<u16> for DevlinkPortType {
    fn from(v: u16) -> Self {
        match v {
            0 => Self::NotSet,
            1 => Self::Auto,
            2 => Self::Eth,
            3 => Self::Ib,
            other => Self::Unknown(other),
        }
    }
}

/// What the port represents (`DEVLINK_PORT_FLAVOUR_*`). Front-panel
/// switch ports are `Physical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum DevlinkPortFlavour {
    Physical,
    Cpu,
    Dsa,
    PciPf,
    PciVf,
    Virtual,
    Unused,
    PciSf,
    Unknown(u16),
}

impl From<u16> for DevlinkPortFlavour {
    fn from(v: u16) -> Self {
        match v {
            0 => Self::Physical,
            1 => Self::Cpu,
            2 => Self::Dsa,
            3 => Self::PciPf,
            4 => Self::PciVf,
            5 => Self::Virtual,
            6 => Self::Unused,
            7 => Self::PciSf,
            other => Self::Unknown(other),
        }
    }
}

// --- Output type ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct DevlinkPort<'a> {
    pub handle: DevlinkHandle<'a>,
    /// Driver-assigned port index; the id split/unsplit requests address.
    pub port_index: u32,
    pub port_type: DevlinkPortType,
    /// Present for Ethernet ports that currently have a netdev.
    pub netdev_ifindex: Option<u32>,
    pub netdev_name: Option<&'a str>,
    /// Absent when the driver set no port attributes; the fields below
    /// are then absent too.
    pub flavour: Option<DevlinkPortFlavour>,
    /// Front-panel port number (physical/CPU/DSA flavours).
    pub port_number: Option<u32>,
    /// Number of lanes; a 100G QSFP28 port has 4. Absent when unknown.
    pub lanes: Option<u32>,
    /// Whether the port accepts a split request at all.
    pub splittable: Option<bool>,
    /// Front-panel number of the parent port; present only on a split
    /// subport.
    pub split_group: Option<u32>,
    /// Position within the split group; present only on a split subport.
    pub split_subport: Option<u32>,
}

impl<'a> DevlinkPort<'a> {
    /// Whether this port is one subport of a split port.
    pub fn is_split(&self) -> bool {
        self.split_subport.is_some()
    }
}

// --- Requests ---

/// DEVLINK_CMD_PORT_GET dump: every port of every device.
///
/// ```no_run
/// # use netlink_arena::devlink::port::DumpDevlinkPorts;
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// for port in netlink.get(&arena, &DumpDevlinkPorts)? {
///     let netdev = port.netdev_name.unwrap_or("-");
///     println!("port {} ({netdev}): lanes {:?}", port.port_index, port.lanes);
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct DumpDevlinkPorts;

impl GenlCommand for DumpDevlinkPorts {
    const CMD: u8 = DEVLINK_CMD_PORT_GET;
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_DUMP;
    const FAMILY: &'static str = DEVLINK_GENL_NAME;
    type Reply<'a> = &'a [DevlinkPort<'a>];
    fn attrs(&self, _buf: &mut Vec<u8>) {}

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<&'a [DevlinkPort<'a>], Error> {
        parse_port_dump(arena, reply)
    }
}

/// DEVLINK_CMD_PORT_GET for one port. The kernel returns one reply, or
/// ENODEV for an unknown device or port index.
///
/// ```no_run
/// # use netlink_arena::devlink::port::{DumpDevlinkPorts, GetDevlinkPort};
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// // Find eth0's device handle and port index.
/// let ports = netlink.get(&arena, &DumpDevlinkPorts)?;
/// let eth0 = ports
///     .iter()
///     .find(|p| p.netdev_name == Some("eth0"))
///     .expect("eth0 has a devlink port");
///
/// // Later, read just that port again.
/// let req = GetDevlinkPort { handle: eth0.handle, port_index: eth0.port_index };
/// if let Some(port) = netlink.get(&arena, &req)? {
///     println!("split: {}", port.is_split());
/// }
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct GetDevlinkPort<'a> {
    pub handle: DevlinkHandle<'a>,
    pub port_index: u32,
}

impl GenlCommand for GetDevlinkPort<'_> {
    const CMD: u8 = DEVLINK_CMD_PORT_GET;
    const FLAGS: u16 = NLM_F_REQUEST;
    const FAMILY: &'static str = DEVLINK_GENL_NAME;
    type Reply<'a> = Option<DevlinkPort<'a>>;
    fn attrs(&self, buf: &mut Vec<u8>) {
        write_handle(buf, &self.handle);
        write_attr_u32(buf, DEVLINK_ATTR_PORT_INDEX, self.port_index);
    }

    fn validate(&self) -> Result<(), Error> {
        self.handle.validate()
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<Option<DevlinkPort<'a>>, Error> {
        parse_port_get(arena, reply)
    }
}

/// DEVLINK_CMD_PORT_SPLIT: split one port into `count` subports. The
/// kernel rejects a count that is not a power of two in `2..=lanes`, and
/// any port that is not splittable, with EINVAL.
///
/// ```no_run
/// # use netlink_arena::devlink::port::{DumpDevlinkPorts, SplitPort};
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// let ports = netlink.get(&arena, &DumpDevlinkPorts)?;
/// let eth0 = ports
///     .iter()
///     .find(|p| p.netdev_name == Some("eth0"))
///     .expect("eth0 has a devlink port");
/// // eth0 goes away and its subports appear as new interfaces.
/// netlink.apply(&SplitPort { handle: eth0.handle, port_index: eth0.port_index, count: 4 })?;
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct SplitPort<'a> {
    pub handle: DevlinkHandle<'a>,
    pub port_index: u32,
    pub count: u32,
}

impl GenlCommand for SplitPort<'_> {
    const CMD: u8 = DEVLINK_CMD_PORT_SPLIT;
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;
    const FAMILY: &'static str = DEVLINK_GENL_NAME;
    type Reply<'a> = ();
    fn attrs(&self, buf: &mut Vec<u8>) {
        write_handle(buf, &self.handle);
        write_attr_u32(buf, DEVLINK_ATTR_PORT_INDEX, self.port_index);
        write_attr_u32(buf, DEVLINK_ATTR_PORT_SPLIT_COUNT, self.count);
    }

    fn validate(&self) -> Result<(), Error> {
        self.handle.validate()
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

/// DEVLINK_CMD_PORT_UNSPLIT: rejoin the split port that `port_index`
/// (any one of its subports) belongs to.
///
/// ```no_run
/// # use netlink_arena::devlink::port::{DumpDevlinkPorts, UnsplitPort};
/// # use netlink_arena::{Bump, Netlink};
/// # let mut netlink = Netlink::new()?;
/// # let arena = Bump::new();
/// // Any subport of front-panel port 1 will do.
/// let ports = netlink.get(&arena, &DumpDevlinkPorts)?;
/// let sub = ports.iter().find(|p| p.split_group == Some(1)).expect("port 1 is split");
/// netlink.apply(&UnsplitPort { handle: sub.handle, port_index: sub.port_index })?;
/// # Ok::<(), netlink_arena::error::Error>(())
/// ```
pub struct UnsplitPort<'a> {
    pub handle: DevlinkHandle<'a>,
    pub port_index: u32,
}

impl GenlCommand for UnsplitPort<'_> {
    const CMD: u8 = DEVLINK_CMD_PORT_UNSPLIT;
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;
    const FAMILY: &'static str = DEVLINK_GENL_NAME;
    type Reply<'a> = ();
    fn attrs(&self, buf: &mut Vec<u8>) {
        write_handle(buf, &self.handle);
        write_attr_u32(buf, DEVLINK_ATTR_PORT_INDEX, self.port_index);
    }

    fn validate(&self) -> Result<(), Error> {
        self.handle.validate()
    }

    fn parse(_: &Bump, reply: &[u8]) -> Result<(), Error> {
        parse_ack(reply)
    }
}

// --- Parsing ---

/// Parse one DEVLINK_CMD_PORT_GET reply message.
fn parse_port_message<'a>(arena: &'a Bump, payload: &[u8]) -> Result<DevlinkPort<'a>, Error> {
    let mut bus_name = None;
    let mut dev_name = None;
    let mut port_index = None;
    let mut port_type = None;
    let mut port = DevlinkPort {
        handle: DevlinkHandle {
            bus_name: "",
            dev_name: "",
        },
        port_index: 0,
        port_type: DevlinkPortType::NotSet,
        netdev_ifindex: None,
        netdev_name: None,
        flavour: None,
        port_number: None,
        lanes: None,
        splittable: None,
        split_group: None,
        split_subport: None,
    };
    for a in genl_attrs(payload)? {
        let a = a?;
        match a.ty {
            DEVLINK_ATTR_BUS_NAME => bus_name = Some(a.str_in(arena)?),
            DEVLINK_ATTR_DEV_NAME => dev_name = Some(a.str_in(arena)?),
            DEVLINK_ATTR_PORT_INDEX => port_index = Some(a.u32()?),
            DEVLINK_ATTR_PORT_TYPE => port_type = Some(a.u16()?.into()),
            DEVLINK_ATTR_PORT_NETDEV_IFINDEX => port.netdev_ifindex = Some(a.u32()?),
            DEVLINK_ATTR_PORT_NETDEV_NAME => port.netdev_name = Some(a.str_in(arena)?),
            DEVLINK_ATTR_PORT_FLAVOUR => port.flavour = Some(a.u16()?.into()),
            DEVLINK_ATTR_PORT_NUMBER => port.port_number = Some(a.u32()?),
            DEVLINK_ATTR_PORT_LANES => port.lanes = Some(a.u32()?),
            DEVLINK_ATTR_PORT_SPLITTABLE => port.splittable = Some(a.u8()? != 0),
            DEVLINK_ATTR_PORT_SPLIT_GROUP => port.split_group = Some(a.u32()?),
            DEVLINK_ATTR_PORT_SPLIT_SUBPORT_NUMBER => port.split_subport = Some(a.u32()?),
            _ => {}
        }
    }
    port.handle.bus_name = bus_name.ok_or(Error::MissingAttribute("DEVLINK_ATTR_BUS_NAME"))?;
    port.handle.dev_name = dev_name.ok_or(Error::MissingAttribute("DEVLINK_ATTR_DEV_NAME"))?;
    port.port_index = port_index.ok_or(Error::MissingAttribute("DEVLINK_ATTR_PORT_INDEX"))?;
    port.port_type = port_type.ok_or(Error::MissingAttribute("DEVLINK_ATTR_PORT_TYPE"))?;
    Ok(port)
}

/// Parse a DEVLINK_CMD_PORT_GET dump response.
pub fn parse_port_dump<'a>(arena: &'a Bump, data: &[u8]) -> Result<&'a [DevlinkPort<'a>], Error> {
    Ok(collect_messages(arena, data, |_, p| {
        parse_port_message(arena, p).map(Some)
    })?)
}

/// Parse a single-port DEVLINK_CMD_PORT_GET response. Returns `Ok(None)`
/// on ENODEV: no such device or no such port index.
pub fn parse_port_get<'a>(arena: &'a Bump, data: &[u8]) -> Result<Option<DevlinkPort<'a>>, Error> {
    parse_single(data, &[ENODEV], |_, p| {
        parse_port_message(arena, p).map(Some)
    })
}
