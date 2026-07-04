// Example: define a custom visitor that only extracts interface names and indexes.
//
// This shows how to implement the visitor pattern from scratch for your own
// data type, without touching the library's built-in LinkInfo struct.
//
// Run with: cargo run --example custom_visitor
// Requires root or CAP_NET_ADMIN.

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use netlink_arena::error::ParseError;
use netlink_arena::protocol::netlink::*;
use netlink_arena::protocol::rtnetlink::link::{
    IFINFOMSG_SIZE, IFLA_IFNAME, IfInfoMsg, RTM_NEWLINK,
};
use netlink_arena::visitor::{AttributeVisitor, walk_attributes};

// ---- Step 1: Define your output type ----

/// A minimal view of a network interface — just name and index.
struct IfEntry<'a> {
    name: &'a str,
    index: u32,
}

// ---- Step 2: Define a builder with Option fields ----

/// Builder accumulates fields as the visitor walks attributes.
/// Fields are Option because attributes can arrive in any order,
/// and some might be missing entirely.
#[derive(Default)]
struct IfEntryBuilder<'a> {
    name: Option<&'a str>,
    index: Option<u32>,
}

impl<'a> IfEntryBuilder<'a> {
    /// Validate and produce the final struct.
    /// This is where you enforce which fields are required.
    fn finish(self) -> Result<IfEntry<'a>, ParseError> {
        Ok(IfEntry {
            name: self
                .name
                .ok_or(ParseError::MissingAttribute("IFLA_IFNAME"))?,
            index: self.index.ok_or(ParseError::MissingAttribute("ifindex"))?,
        })
    }
}

// ---- Step 3: Implement AttributeVisitor ----

/// The visitor receives each attribute from walk_attributes().
/// Match on the constants you care about, ignore everything else.
struct IfEntryVisitor<'a> {
    arena: &'a Bump,
    builder: IfEntryBuilder<'a>,
}

impl<'a> IfEntryVisitor<'a> {
    fn new(arena: &'a Bump) -> Self {
        Self {
            arena,
            builder: IfEntryBuilder::default(),
        }
    }
}

impl<'a> AttributeVisitor for IfEntryVisitor<'a> {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        match attr_type {
            // We only care about the interface name — skip everything else.
            // The kernel sends ~20 attributes per interface (MTU, MAC, stats,
            // operstate, etc). Our visitor touches exactly 1 of them.
            IFLA_IFNAME => {
                self.builder.name = Some(attr_str_arena(self.arena, data)?);
            }
            _ => {} // skip all other attributes — zero cost
        }
        Ok(())
    }
}

// ---- Step 4: Write a parser that uses for_each_message + your visitor ----

fn parse_if_entries<'a>(arena: &'a Bump, data: &[u8]) -> Result<BVec<'a, IfEntry<'a>>, ParseError> {
    let mut results = BVec::new_in(arena);

    // for_each_message handles netlink framing: walks each message,
    // stops at NLMSG_DONE, returns errors from NLMSG_ERROR.
    for_each_message(data, |header, payload| {
        if header.r#type != RTM_NEWLINK {
            return Ok(()); // skip non-link messages
        }

        // Read the fixed ifinfomsg header (contains the interface index)
        let ifinfo = IfInfoMsg::read_from(payload)?;
        let attr_data = &payload[IFINFOMSG_SIZE..];

        // Set the index from ifinfomsg, then walk the attributes
        let mut visitor = IfEntryVisitor::new(arena);
        visitor.builder.index = Some(ifinfo.index as u32);
        walk_attributes(attr_data, &mut visitor)?;

        // Build the final struct and push it
        let entry = visitor.builder.finish()?;
        results.push(entry);
        Ok(())
    })?;

    Ok(results)
}

// ---- Step 5: Use it ----

fn main() {
    use netlink_arena::protocol::rtnetlink::link::build_link_dump_request;
    use netlink_arena::transport::sync_socket::NetlinkSocket;

    let mut sock = NetlinkSocket::new(netlink_arena::sys::NETLINK_ROUTE)
        .expect("failed to create socket (need root?)");

    let seq = sock.next_seq();
    sock.send_buf.clear();
    build_link_dump_request(&mut sock.send_buf, seq);
    let response = sock.execute().expect("link dump failed");

    // One arena for the entire parse
    let arena = Bump::new();
    let entries = parse_if_entries(&arena, response).expect("parse failed");

    for entry in entries.iter() {
        println!("{:>3}: {}", entry.index, entry.name);
    }

    // When `arena` drops here, all IfEntry structs and their borrowed
    // strings are freed in one shot — no per-item destructors.
}
