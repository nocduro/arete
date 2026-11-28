// Devlink device dump (DEVLINK_CMD_GET): the handles of every devlink
// device on the system.

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::Error;
use crate::protocol::devlink::*;
use crate::protocol::genetlink::{GenlCommand, genl_attrs};
use crate::protocol::netlink::*;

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

/// Parse a DEVLINK_CMD_GET dump response into device handles.
pub fn parse_dev_dump<'a>(
    arena: &'a Bump,
    data: &[u8],
) -> Result<BVec<'a, DevlinkHandle<'a>>, Error> {
    collect_messages(arena, data, |_, payload| {
        let mut bus_name = None;
        let mut dev_name = None;
        for a in genl_attrs(payload)? {
            let a = a?;
            match a.ty {
                DEVLINK_ATTR_BUS_NAME => bus_name = Some(a.str_in(arena)?),
                DEVLINK_ATTR_DEV_NAME => dev_name = Some(a.str_in(arena)?),
                _ => {}
            }
        }
        Ok(Some(DevlinkHandle {
            bus_name: bus_name.ok_or(Error::MissingAttribute("DEVLINK_ATTR_BUS_NAME"))?,
            dev_name: dev_name.ok_or(Error::MissingAttribute("DEVLINK_ATTR_DEV_NAME"))?,
        }))
    })
}
