// Devlink device dump (DEVLINK_CMD_GET): the handles of every devlink
// device on the system.

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::Error;
use crate::protocol::devlink::*;
use crate::protocol::genetlink::{GENLMSG_HEADER_SIZE, GenlCommand};
use crate::protocol::netlink::*;
use crate::visitor::{AttributeVisitor, walk_attributes};

// --- Requests ---

/// DEVLINK_CMD_GET dump: every devlink device.
pub struct DumpDevlinkDevices;

impl GenlCommand for DumpDevlinkDevices {
    const CMD: u8 = DEVLINK_CMD_GET;
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_DUMP;
    const FAMILY: &'static str = DEVLINK_GENL_NAME;
    type Reply<'a> = BVec<'a, DevlinkHandle<'a>>;
    fn attrs(&self, _buf: &mut Vec<u8>) {}

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<BVec<'a, DevlinkHandle<'a>>, Error> {
        parse_dev_dump(arena, reply)
    }
}

// --- Parsing ---

/// Visitor collecting the handle attributes of one device message.
struct HandleVisitor<'a> {
    arena: &'a Bump,
    bus_name: Option<&'a str>,
    dev_name: Option<&'a str>,
}

impl<'a> HandleVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            bus_name: None,
            dev_name: None,
        }
    }

    fn finish(self) -> Result<DevlinkHandle<'a>, Error> {
        Ok(DevlinkHandle {
            bus_name: self
                .bus_name
                .ok_or(Error::MissingAttribute("DEVLINK_ATTR_BUS_NAME"))?,
            dev_name: self
                .dev_name
                .ok_or(Error::MissingAttribute("DEVLINK_ATTR_DEV_NAME"))?,
        })
    }
}

impl<'a> AttributeVisitor for HandleVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), Error> {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => self.bus_name = Some(attr_str_arena(self.arena, data)?),
            DEVLINK_ATTR_DEV_NAME => self.dev_name = Some(attr_str_arena(self.arena, data)?),
            _ => {}
        }
        Ok(())
    }
}

/// Parse a DEVLINK_CMD_GET dump response into device handles.
pub fn parse_dev_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BVec<'a, DevlinkHandle<'a>>, Error> {
    let mut devices = BVec::new_in(arena);

    for_each_message(data, |_header, payload| {
        if payload.len() < GENLMSG_HEADER_SIZE {
            return Err(Error::TruncatedMessage);
        }
        let mut visitor = HandleVisitor::new(arena);
        walk_attributes(&payload[GENLMSG_HEADER_SIZE..], &mut visitor)?;
        devices.push(visitor.finish()?);
        Ok(())
    })?;

    Ok(devices)
}
