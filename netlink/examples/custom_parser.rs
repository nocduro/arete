// Example: a request of your own that only extracts interface names and
// indexes, without touching the library's built-in LinkInfo struct.
//
// Run with: cargo run --example custom_parser
// Requires root or CAP_NET_ADMIN.

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use netlink_arena::attr::attrs;
use netlink_arena::error::Error;
use netlink_arena::protocol::netlink::*;
use netlink_arena::protocol::rtnetlink::link::{
    DumpLinks, IFINFOMSG_SIZE, IFLA_IFNAME, IfInfoMsg, RTM_NEWLINK,
};
use netlink_arena::{Netlink, Request};

// ---- Step 1: Define your output type ----

/// A minimal view of a network interface — just name and index.
struct IfEntry<'a> {
    name: &'a str,
    index: u32,
}

// ---- Step 2: Parse one message ----

/// Parse one RTM_NEWLINK message into an `IfEntry`. `None` skips the
/// message. Attributes can arrive in any order, so required ones start
/// as `None` and are checked at the end.
fn parse_if_entry<'a>(
    arena: &'a Bump,
    header: NlMsgHeader,
    payload: &[u8],
) -> Result<Option<IfEntry<'a>>, Error> {
    if header.r#type != RTM_NEWLINK {
        return Ok(None);
    }
    // The fixed ifinfomsg header carries the interface index.
    let ifinfo = IfInfoMsg::read_from(payload)?;

    let mut name = None;
    for a in attrs(&payload[IFINFOMSG_SIZE..]) {
        let a = a?;
        // The kernel sends ~20 attributes per interface (MTU, MAC, stats,
        // operstate, etc). This parser looks at one and skips the rest.
        if a.ty == IFLA_IFNAME {
            name = Some(a.str_in(arena)?);
        }
    }
    Ok(Some(IfEntry {
        name: name.ok_or(Error::MissingAttribute("IFLA_IFNAME"))?,
        index: ifinfo.index as u32,
    }))
}

// ---- Step 3: Make it a request ----

/// The kernel's link dump, parsed into `IfEntry`s. Writing the request
/// is delegated to the library's `DumpLinks`.
struct DumpIfEntries;

impl Request for DumpIfEntries {
    type Reply<'a> = BVec<'a, IfEntry<'a>>;

    fn write(&self, buf: &mut Vec<u8>, seq: u32, family_id: u16) {
        DumpLinks.write(buf, seq, family_id);
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<Self::Reply<'a>, Error> {
        // collect_messages handles netlink framing: walks each message,
        // stops at NLMSG_DONE, returns errors from NLMSG_ERROR.
        collect_messages(arena, reply, |h, p| parse_if_entry(arena, h, p))
    }
}

// ---- Step 4: Use it ----

fn main() {
    let mut nl = Netlink::new().expect("failed to open netlink sockets");

    // One arena for the entire parse
    let arena = Bump::new();
    let entries = nl.get(&arena, &DumpIfEntries).expect("link dump failed");

    for entry in entries.iter() {
        println!("{:>3}: {}", entry.index, entry.name);
    }

    // When `arena` drops here, all IfEntry structs and their borrowed
    // strings are freed in one shot — no per-item destructors.
}
