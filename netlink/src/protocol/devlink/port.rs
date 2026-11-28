// Devlink ports: dump/get, split, unsplit.
//
// A port reply carries the device handle, `port_index`, the port type,
// and — when the driver set port attributes — the flavour, front-panel
// number, lane count, whether it can be split, and (only when it is a
// split subport) the split group and subport number. The netdev
// ifindex/name are present only for Ethernet ports that currently have
// a netdev.

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::Error;
use crate::protocol::devlink::*;
use crate::protocol::genetlink::{GENLMSG_HEADER_SIZE, GenlCommand};
use crate::protocol::netlink::*;
use crate::sys::ENODEV;
use crate::visitor::{AttributeVisitor, walk_attributes};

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

// --- Visitor ---

struct PortVisitor<'a> {
    arena: &'a Bump,
    bus_name: Option<&'a str>,
    dev_name: Option<&'a str>,
    port_index: Option<u32>,
    port_type: Option<DevlinkPortType>,
    netdev_ifindex: Option<u32>,
    netdev_name: Option<&'a str>,
    flavour: Option<DevlinkPortFlavour>,
    port_number: Option<u32>,
    lanes: Option<u32>,
    splittable: Option<bool>,
    split_group: Option<u32>,
    split_subport: Option<u32>,
}

impl<'a> PortVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            bus_name: None,
            dev_name: None,
            port_index: None,
            port_type: None,
            netdev_ifindex: None,
            netdev_name: None,
            flavour: None,
            port_number: None,
            lanes: None,
            splittable: None,
            split_group: None,
            split_subport: None,
        }
    }

    fn finish(self) -> Result<DevlinkPort<'a>, Error> {
        Ok(DevlinkPort {
            handle: DevlinkHandle {
                bus_name: self
                    .bus_name
                    .ok_or(Error::MissingAttribute("DEVLINK_ATTR_BUS_NAME"))?,
                dev_name: self
                    .dev_name
                    .ok_or(Error::MissingAttribute("DEVLINK_ATTR_DEV_NAME"))?,
            },
            port_index: self
                .port_index
                .ok_or(Error::MissingAttribute("DEVLINK_ATTR_PORT_INDEX"))?,
            port_type: self
                .port_type
                .ok_or(Error::MissingAttribute("DEVLINK_ATTR_PORT_TYPE"))?,
            netdev_ifindex: self.netdev_ifindex,
            netdev_name: self.netdev_name,
            flavour: self.flavour,
            port_number: self.port_number,
            lanes: self.lanes,
            splittable: self.splittable,
            split_group: self.split_group,
            split_subport: self.split_subport,
        })
    }
}

impl<'a> AttributeVisitor for PortVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), Error> {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => self.bus_name = Some(attr_str_arena(self.arena, data)?),
            DEVLINK_ATTR_DEV_NAME => self.dev_name = Some(attr_str_arena(self.arena, data)?),
            DEVLINK_ATTR_PORT_INDEX => self.port_index = Some(attr_u32(data)?),
            DEVLINK_ATTR_PORT_TYPE => self.port_type = Some(attr_u16(data)?.into()),
            DEVLINK_ATTR_PORT_NETDEV_IFINDEX => self.netdev_ifindex = Some(attr_u32(data)?),
            DEVLINK_ATTR_PORT_NETDEV_NAME => {
                self.netdev_name = Some(attr_str_arena(self.arena, data)?)
            }
            DEVLINK_ATTR_PORT_FLAVOUR => self.flavour = Some(attr_u16(data)?.into()),
            DEVLINK_ATTR_PORT_NUMBER => self.port_number = Some(attr_u32(data)?),
            DEVLINK_ATTR_PORT_LANES => self.lanes = Some(attr_u32(data)?),
            DEVLINK_ATTR_PORT_SPLITTABLE => self.splittable = Some(attr_u8(data)? != 0),
            DEVLINK_ATTR_PORT_SPLIT_GROUP => self.split_group = Some(attr_u32(data)?),
            DEVLINK_ATTR_PORT_SPLIT_SUBPORT_NUMBER => self.split_subport = Some(attr_u32(data)?),
            _ => {}
        }
        Ok(())
    }
}

// --- Requests ---

/// DEVLINK_CMD_PORT_GET dump: every port of every device.
pub struct DumpDevlinkPorts;

impl GenlCommand for DumpDevlinkPorts {
    const CMD: u8 = DEVLINK_CMD_PORT_GET;
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_DUMP;
    const FAMILY: &'static str = DEVLINK_GENL_NAME;
    type Reply<'a> = BVec<'a, DevlinkPort<'a>>;
    fn attrs(&self, _buf: &mut Vec<u8>) {}

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<BVec<'a, DevlinkPort<'a>>, Error> {
        parse_port_dump(arena, reply)
    }
}

/// DEVLINK_CMD_PORT_GET for one port. The kernel returns one reply, or
/// ENODEV for an unknown device or port index.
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

fn parse_port_message<'a>(arena: &'a Bump, payload: &[u8]) -> Result<DevlinkPort<'a>, Error> {
    if payload.len() < GENLMSG_HEADER_SIZE {
        return Err(Error::TruncatedMessage);
    }
    let mut visitor = PortVisitor::new(arena);
    walk_attributes(&payload[GENLMSG_HEADER_SIZE..], &mut visitor)?;
    visitor.finish()
}

/// Parse a DEVLINK_CMD_PORT_GET dump response.
pub fn parse_port_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BVec<'a, DevlinkPort<'a>>, Error> {
    let mut ports = BVec::new_in(arena);
    for_each_message(data, |_header, payload| {
        ports.push(parse_port_message(arena, payload)?);
        Ok(())
    })?;
    Ok(ports)
}

/// Parse a single-port DEVLINK_CMD_PORT_GET response. Returns `Ok(None)`
/// on ENODEV: no such device or no such port index.
pub fn parse_port_get<'a>(arena: &'a Bump, data: &[u8]) -> Result<Option<DevlinkPort<'a>>, Error> {
    let mut result = None;
    match for_each_message(data, |_header, payload| {
        result = Some(parse_port_message(arena, payload)?);
        Ok(())
    }) {
        Ok(()) => Ok(result),
        Err(Error::Kernel { errno: ENODEV, .. }) => Ok(None),
        Err(e) => Err(e),
    }
}
