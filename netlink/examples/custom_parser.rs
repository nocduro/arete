// Example: parse a reply into your own type instead of the crate's.
// Most programs don't need this — `interfaces.rs` reads the same data
// with the built-in `LinkInfo`. Reach for it when you want a field the
// crate doesn't parse, or a smaller struct.
//
// How a reply is laid out: the kernel answers a dump with a series of
// messages, one per interface. Each message is a 16-byte netlink header,
// then a fixed header for its family (`ifinfomsg` for links, which holds
// the interface index), then a list of attributes. Each attribute is a
// type number (`IFLA_IFNAME` = the name, `IFLA_MTU` = the MTU, ...) and
// a payload; attributes can nest. `collect_messages` walks the messages
// and `attrs` walks the attributes, so a parser only matches the types
// it cares about.
//
// Run with: cargo run --example custom_parser
// Needs no privileges.

use bumpalo::Bump;

use netlink_arena::attr::attrs;
use netlink_arena::error::Error;
use netlink_arena::netlink::*;
use netlink_arena::rtnetlink::link::{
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

/// Parse one RTM_NEWLINK message into the above `IfEntry`. `None` skips the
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
    type Reply<'a> = &'a [IfEntry<'a>];

    fn write(&self, buf: &mut Vec<u8>, seq: u32, family_id: u16) {
        DumpLinks.write(buf, seq, family_id);
    }

    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<Self::Reply<'a>, Error> {
        // collect_messages handles netlink framing: walks each message,
        // stops at NLMSG_DONE, returns errors from NLMSG_ERROR.
        Ok(collect_messages(arena, reply, |h, p| {
            parse_if_entry(arena, h, p)
        })?)
    }
}

// ---- Step 4: Use it ----

fn main() {
    let mut netlink = Netlink::new().expect("failed to open netlink sockets");

    // One arena for the entire parse
    let arena = Bump::new();
    let entries = netlink
        .get(&arena, &DumpIfEntries)
        .expect("link dump failed");

    for entry in entries.iter() {
        println!("{:>3}: {}", entry.index, entry.name);
    }

    // When `arena` drops here, all IfEntry structs and their borrowed
    // strings are freed in one shot — no per-item destructors.
}
