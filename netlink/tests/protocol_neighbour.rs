// Tests for RTM_GETNEIGH request building and neighbour dump parsing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_arena::protocol::netlink::*;
use netlink_arena::protocol::rtnetlink::neighbour::*;

// ---- Helpers ----

/// Build a synthetic RTM_NEWNEIGH message for an IPv4 ARP entry.
fn build_newneigh_v4(
    ifindex: i32,
    state: u16,
    flags: u8,
    dst: [u8; 4],
    lladdr: Option<[u8; 6]>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWNEIGH, 0, 1);

    let ndmsg = NdMsg {
        family: 2, // AF_INET
        _pad1: 0,
        _pad2: 0,
        ifindex,
        state,
        flags,
        nd_type: 0,
    };
    ndmsg.write_to(&mut buf);

    write_attr(&mut buf, NDA_DST, &dst);
    if let Some(mac) = lladdr {
        write_attr(&mut buf, NDA_LLADDR, &mac);
    }

    patch_length(&mut buf, msg_offset);
    buf
}

/// Build a synthetic RTM_NEWNEIGH message for an IPv6 NDP entry.
fn build_newneigh_v6(
    ifindex: i32,
    state: u16,
    flags: u8,
    dst: [u8; 16],
    lladdr: Option<[u8; 6]>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWNEIGH, 0, 1);

    let ndmsg = NdMsg {
        family: 10, // AF_INET6
        _pad1: 0,
        _pad2: 0,
        ifindex,
        state,
        flags,
        nd_type: 0,
    };
    ndmsg.write_to(&mut buf);

    write_attr(&mut buf, NDA_DST, &dst);
    if let Some(mac) = lladdr {
        write_attr(&mut buf, NDA_LLADDR, &mac);
    }

    patch_length(&mut buf, msg_offset);
    buf
}

/// Append NLMSG_DONE trailer.
fn with_done(mut buf: Vec<u8>) -> Vec<u8> {
    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);
    buf
}

// ---- Build request tests ----

#[test]
fn build_neigh_dump_request_valid() {
    let mut buf = Vec::new();
    let len = build_neigh_dump_request(&mut buf, 1);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.len as usize, len);
    assert_eq!(hdr.r#type, RTM_GETNEIGH);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(hdr.seq, 1);

    let msg = NdMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(msg.family, 0); // AF_UNSPEC
    assert_eq!(msg.ifindex, 0);
}

#[test]
fn build_neigh_dump_by_index_request_sets_ifindex() {
    let mut buf = Vec::new();
    let len = build_neigh_dump_by_index_request(&mut buf, 5, 42);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_GETNEIGH);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP); // still a dump
    assert_eq!(hdr.seq, 5);

    // Strict checking requires a zeroed header; the filter is the
    // NDA_IFINDEX attribute.
    let msg = NdMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(msg.family, 0);
    assert_eq!(msg.ifindex, 0);

    let attrs = &buf[NLMSG_HEADER_SIZE + size_of::<NdMsg>()..];
    assert_eq!(&attrs[..2], &8u16.to_ne_bytes()); // nla_len
    assert_eq!(&attrs[2..4], &NDA_IFINDEX.to_ne_bytes());
    assert_eq!(&attrs[4..8], &42u32.to_ne_bytes());
}

// ---- Parse tests ----

#[test]
fn parse_single_arp_entry() {
    let msg = build_newneigh_v4(
        2,
        NUD_REACHABLE,
        0,
        [192, 168, 1, 1],
        Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]),
    );
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let neighbours = parse_neigh_dump(&arena, &buf).unwrap();

    assert_eq!(neighbours.len(), 1);
    let n = &neighbours[0];
    assert_eq!(n.family, 2);
    assert_eq!(n.ifindex, 2);
    assert_eq!(n.state, NUD_REACHABLE);
    assert_eq!(n.dst, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    assert_eq!(n.lladdr, Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]));
}

#[test]
fn parse_stale_entry() {
    let msg = build_newneigh_v4(
        2,
        NUD_STALE,
        0,
        [10, 0, 0, 1],
        Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
    );
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let neighbours = parse_neigh_dump(&arena, &buf).unwrap();

    assert_eq!(neighbours.len(), 1);
    assert_eq!(neighbours[0].state, NUD_STALE);
}

#[test]
fn parse_incomplete_entry_no_lladdr() {
    // Incomplete ARP resolution — no MAC address yet
    let msg = build_newneigh_v4(2, NUD_INCOMPLETE, 0, [192, 168, 1, 99], None);
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let neighbours = parse_neigh_dump(&arena, &buf).unwrap();

    assert_eq!(neighbours.len(), 1);
    assert_eq!(neighbours[0].state, NUD_INCOMPLETE);
    assert_eq!(neighbours[0].lladdr, None);
    assert_eq!(
        neighbours[0].dst,
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)))
    );
}

#[test]
fn parse_permanent_entry() {
    let msg = build_newneigh_v4(1, NUD_PERMANENT, 0, [127, 0, 0, 1], Some([0x00; 6]));
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let neighbours = parse_neigh_dump(&arena, &buf).unwrap();

    assert_eq!(neighbours.len(), 1);
    assert_eq!(neighbours[0].state, NUD_PERMANENT);
}

#[test]
fn parse_ipv6_ndp_entry() {
    let mut dst = [0u8; 16];
    dst[0] = 0xfe;
    dst[1] = 0x80;
    dst[15] = 1;

    let msg = build_newneigh_v6(
        2,
        NUD_REACHABLE,
        NTF_ROUTER,
        dst,
        Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02]),
    );
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let neighbours = parse_neigh_dump(&arena, &buf).unwrap();

    assert_eq!(neighbours.len(), 1);
    let n = &neighbours[0];
    assert_eq!(n.family, 10);
    assert_eq!(n.flags, NTF_ROUTER);
    assert_eq!(
        n.dst,
        Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)))
    );
    assert_eq!(n.lladdr, Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02]));
}

#[test]
fn parse_multiple_neighbours_same_interface() {
    let mut buf = Vec::new();

    buf.extend(build_newneigh_v4(
        2,
        NUD_REACHABLE,
        0,
        [192, 168, 1, 1],
        Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]),
    ));
    buf.extend(build_newneigh_v4(
        2,
        NUD_STALE,
        0,
        [192, 168, 1, 2],
        Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02]),
    ));

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let neighbours = parse_neigh_dump(&arena, &buf).unwrap();

    assert_eq!(neighbours.len(), 2);
    assert_eq!(neighbours[0].ifindex, 2);
    assert_eq!(neighbours[1].ifindex, 2);
    assert_eq!(
        neighbours[0].dst,
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
    );
    assert_eq!(
        neighbours[1].dst,
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)))
    );
}

#[test]
fn parse_neighbours_across_interfaces() {
    let mut buf = Vec::new();

    // eth0 (index 2) — ARP entry
    buf.extend(build_newneigh_v4(
        2,
        NUD_REACHABLE,
        0,
        [192, 168, 1, 1],
        Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]),
    ));

    // eth1 (index 3) — ARP entry
    buf.extend(build_newneigh_v4(
        3,
        NUD_REACHABLE,
        0,
        [10, 0, 0, 1],
        Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
    ));

    // eth0 (index 2) — NDP entry
    let mut v6_dst = [0u8; 16];
    v6_dst[0] = 0xfe;
    v6_dst[1] = 0x80;
    v6_dst[15] = 1;
    buf.extend(build_newneigh_v6(
        2,
        NUD_STALE,
        0,
        v6_dst,
        Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x03]),
    ));

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let neighbours = parse_neigh_dump(&arena, &buf).unwrap();

    assert_eq!(neighbours.len(), 3);
    assert_eq!(neighbours[0].ifindex, 2);
    assert_eq!(neighbours[0].family, 2);
    assert_eq!(neighbours[1].ifindex, 3);
    assert_eq!(neighbours[1].family, 2);
    assert_eq!(neighbours[2].ifindex, 2);
    assert_eq!(neighbours[2].family, 10);
}

#[test]
fn parse_empty_neigh_dump() {
    let buf = with_done(Vec::new());

    let arena = bumpalo::Bump::new();
    let neighbours = parse_neigh_dump(&arena, &buf).unwrap();
    assert_eq!(neighbours.len(), 0);
}

#[test]
fn parse_mixed_v4_v6_neighbours() {
    let mut buf = Vec::new();

    buf.extend(build_newneigh_v4(
        2,
        NUD_REACHABLE,
        0,
        [192, 168, 1, 1],
        Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]),
    ));

    let mut v6_dst = [0u8; 16];
    v6_dst[0] = 0x20;
    v6_dst[1] = 0x01;
    v6_dst[2] = 0x0d;
    v6_dst[3] = 0xb8;
    v6_dst[15] = 1;
    buf.extend(build_newneigh_v6(
        2,
        NUD_REACHABLE,
        NTF_ROUTER,
        v6_dst,
        Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02]),
    ));

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let neighbours = parse_neigh_dump(&arena, &buf).unwrap();

    assert_eq!(neighbours.len(), 2);
    assert_eq!(neighbours[0].family, 2);
    assert_eq!(neighbours[1].family, 10);
    assert_eq!(
        neighbours[1].dst,
        Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)))
    );
    assert_eq!(neighbours[1].flags, NTF_ROUTER);
}
