// Devlink via generic netlink: device handles and physical port control.
//
// Devlink is the kernel's device-level (as opposed to netdev-level)
// interface to a NIC or switch ASIC. This crate uses it for port
// splitting: breaking one physical port into several lower-lane ports
// (a 100G QSFP28 into 4x25G) and joining them back.
//
// The model, once, for the whole module:
//
// - A devlink *device* is identified by a handle: bus name + device
//   name, e.g. `pci` / `0000:03:00.0`. Every request that addresses a
//   device or a port starts with those two attributes.
// - A devlink *port* is addressed by handle + `port_index`, an opaque
//   driver-assigned u32. It is neither the front-panel number nor the
//   netdev ifindex — both are separate attributes on the port. Any
//   split/unsplit request must use `port_index`.
// - Splitting a port destroys its netdev and creates one per subport
//   (mlxsw names them `swp1s0..swp1s3`); unsplitting reverses that.
//   Netdev ifindexes are not preserved across either. Re-dump ports
//   and links afterwards rather than reusing stale indexes.
// - The kernel validates split requests: the port must be `splittable`
//   and `count` must be a power of two in `2..=lanes`; anything else is
//   EINVAL. Drivers may reject more (mlxsw: neighbouring port in use).
//
// Constants are stable kernel ABI from <linux/devlink.h>.

pub mod dev;
pub mod port;

use crate::protocol::genetlink::GeNlMsgHeader;
use crate::protocol::netlink::*;

/// Generic netlink family name to resolve for devlink requests.
pub const DEVLINK_GENL_NAME: &str = "devlink";
pub const DEVLINK_GENL_VERSION: u8 = 1;

// --- Commands ---

pub const DEVLINK_CMD_GET: u8 = 1;
pub const DEVLINK_CMD_PORT_GET: u8 = 5;
pub const DEVLINK_CMD_PORT_SET: u8 = 6;
pub const DEVLINK_CMD_PORT_NEW: u8 = 7;
pub const DEVLINK_CMD_PORT_DEL: u8 = 8;
pub const DEVLINK_CMD_PORT_SPLIT: u8 = 9;
pub const DEVLINK_CMD_PORT_UNSPLIT: u8 = 10;

// --- Handle attributes ---

pub const DEVLINK_ATTR_BUS_NAME: u16 = 1;
pub const DEVLINK_ATTR_DEV_NAME: u16 = 2;

/// Identifies one devlink device: bus name + device name
/// (e.g. `pci` / `0000:03:00.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct DevlinkHandle<'a> {
    pub bus_name: &'a str,
    pub dev_name: &'a str,
}

/// Write a devlink request header: netlink header + genl header, returning
/// the netlink header offset for `patch_length`.
pub(crate) fn write_devlink_header(
    buf: &mut Vec<u8>,
    family_id: u16,
    flags: u16,
    seq: u32,
    cmd: u8,
) -> usize {
    let header_offset = write_header(buf, family_id, flags, seq);
    GeNlMsgHeader {
        cmd,
        version: DEVLINK_GENL_VERSION,
        reserved: 0,
    }
    .write_to(buf);
    header_offset
}

/// Write the bus name + device name attributes that address a device.
pub(crate) fn write_handle(buf: &mut Vec<u8>, handle: &DevlinkHandle<'_>) {
    write_attr_str(buf, DEVLINK_ATTR_BUS_NAME, handle.bus_name);
    write_attr_str(buf, DEVLINK_ATTR_DEV_NAME, handle.dev_name);
}
