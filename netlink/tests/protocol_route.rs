// Tests for RTM_GETROUTE request building and route dump parsing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_arena::protocol::netlink::*;
use netlink_arena::protocol::rtnetlink::route::*;

// ---- Helpers ----

/// Build a synthetic RTM_NEWROUTE message for an IPv4 route.
fn build_newroute_v4(
    dst: Option<[u8; 4]>,
    dst_len: u8,
    gateway: Option<[u8; 4]>,
    oif: Option<u32>,
    table: u8,
    protocol: u8,
    scope: u8,
    route_type: u8,
    priority: Option<u32>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWROUTE, 0, 1);

    let rtmsg = RtMsg {
        family: 2, // AF_INET
        dst_len,
        src_len: 0,
        tos: 0,
        table,
        protocol,
        scope,
        route_type,
        flags: 0,
    };
    rtmsg.write_to(&mut buf);

    if let Some(d) = dst {
        write_attr(&mut buf, RTA_DST, &d);
    }
    if let Some(gw) = gateway {
        write_attr(&mut buf, RTA_GATEWAY, &gw);
    }
    if let Some(idx) = oif {
        write_attr_u32(&mut buf, RTA_OIF, idx);
    }
    if let Some(prio) = priority {
        write_attr_u32(&mut buf, RTA_PRIORITY, prio);
    }

    patch_length(&mut buf, msg_offset);
    buf
}

/// Build a synthetic RTM_NEWROUTE message for an IPv6 route.
fn build_newroute_v6(
    dst: Option<[u8; 16]>,
    dst_len: u8,
    gateway: Option<[u8; 16]>,
    oif: Option<u32>,
    table: u8,
    protocol: u8,
    route_type: u8,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWROUTE, 0, 1);

    let rtmsg = RtMsg {
        family: 10, // AF_INET6
        dst_len,
        src_len: 0,
        tos: 0,
        table,
        protocol,
        scope: RT_SCOPE_UNIVERSE,
        route_type,
        flags: 0,
    };
    rtmsg.write_to(&mut buf);

    if let Some(d) = dst {
        write_attr(&mut buf, RTA_DST, &d);
    }
    if let Some(gw) = gateway {
        write_attr(&mut buf, RTA_GATEWAY, &gw);
    }
    if let Some(idx) = oif {
        write_attr_u32(&mut buf, RTA_OIF, idx);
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
fn build_route_dump_request_valid() {
    let mut buf = Vec::new();
    let len = build_route_dump_request(&mut buf, 1);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.len as usize, len);
    assert_eq!(hdr.r#type, RTM_GETROUTE);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(hdr.seq, 1);

    let msg = RtMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(msg.family, 0); // AF_UNSPEC
    assert_eq!(msg.dst_len, 0);
    assert_eq!(msg.table, 0);
}

// ---- Parse tests ----

#[test]
fn parse_default_route() {
    // Default route: 0.0.0.0/0 via 192.168.1.1 dev eth0 (index 2)
    let msg = build_newroute_v4(
        None, // no dst for default route
        0,    // /0
        Some([192, 168, 1, 1]),
        Some(2),
        RT_TABLE_MAIN as u8,
        RTPROT_BOOT,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
        Some(100),
    );
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();

    assert_eq!(routes.len(), 1);
    let r = &routes[0];
    assert_eq!(r.family, 2);
    assert_eq!(r.dst_len, 0);
    assert_eq!(r.dst, None);
    assert_eq!(r.gateway, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    assert_eq!(r.oif, Some(2));
    assert_eq!(r.table, RT_TABLE_MAIN);
    assert_eq!(r.protocol, RTPROT_BOOT);
    assert_eq!(r.route_type, RTN_UNICAST);
    assert_eq!(r.priority, Some(100));
}

#[test]
fn parse_connected_route() {
    // Connected route: 192.168.1.0/24 dev eth0 (no gateway)
    let msg = build_newroute_v4(
        Some([192, 168, 1, 0]),
        24,
        None, // directly connected, no gateway
        Some(2),
        RT_TABLE_MAIN as u8,
        RTPROT_KERNEL,
        RT_SCOPE_LINK,
        RTN_UNICAST,
        None,
    );
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();

    assert_eq!(routes.len(), 1);
    let r = &routes[0];
    assert_eq!(r.dst, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0))));
    assert_eq!(r.dst_len, 24);
    assert_eq!(r.gateway, None);
    assert_eq!(r.scope, RT_SCOPE_LINK);
    assert_eq!(r.protocol, RTPROT_KERNEL);
}

#[test]
fn parse_local_route() {
    // Local route: 127.0.0.1 table local
    let msg = build_newroute_v4(
        Some([127, 0, 0, 1]),
        32,
        None,
        Some(1),
        RT_TABLE_LOCAL as u8,
        RTPROT_KERNEL,
        RT_SCOPE_HOST,
        RTN_LOCAL,
        None,
    );
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();

    assert_eq!(routes.len(), 1);
    let r = &routes[0];
    assert_eq!(r.route_type, RTN_LOCAL);
    assert_eq!(r.table, RT_TABLE_LOCAL);
    assert_eq!(r.scope, RT_SCOPE_HOST);
}

#[test]
fn parse_multiple_routes() {
    let mut buf = Vec::new();

    // Default route
    buf.extend(build_newroute_v4(
        None,
        0,
        Some([192, 168, 1, 1]),
        Some(2),
        RT_TABLE_MAIN as u8,
        RTPROT_BOOT,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
        Some(100),
    ));

    // Connected route
    buf.extend(build_newroute_v4(
        Some([192, 168, 1, 0]),
        24,
        None,
        Some(2),
        RT_TABLE_MAIN as u8,
        RTPROT_KERNEL,
        RT_SCOPE_LINK,
        RTN_UNICAST,
        None,
    ));

    // Local route
    buf.extend(build_newroute_v4(
        Some([192, 168, 1, 100]),
        32,
        None,
        Some(2),
        RT_TABLE_LOCAL as u8,
        RTPROT_KERNEL,
        RT_SCOPE_HOST,
        RTN_LOCAL,
        None,
    ));

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();

    assert_eq!(routes.len(), 3);
    assert_eq!(routes[0].dst_len, 0); // default
    assert_eq!(routes[1].dst_len, 24); // connected
    assert_eq!(routes[2].route_type, RTN_LOCAL);
}

#[test]
fn parse_ipv6_route() {
    // IPv6 default route: ::/0 via fe80::1 dev eth0
    let mut gw = [0u8; 16];
    gw[0] = 0xfe;
    gw[1] = 0x80;
    gw[15] = 1;

    let msg = build_newroute_v6(
        None,
        0,
        Some(gw),
        Some(2),
        RT_TABLE_MAIN as u8,
        RTPROT_BOOT,
        RTN_UNICAST,
    );
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();

    assert_eq!(routes.len(), 1);
    let r = &routes[0];
    assert_eq!(r.family, 10);
    assert_eq!(r.dst_len, 0);
    assert_eq!(r.dst, None);
    assert_eq!(
        r.gateway,
        Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)))
    );
}

#[test]
fn parse_mixed_v4_v6_routes() {
    let mut buf = Vec::new();

    // IPv4 default
    buf.extend(build_newroute_v4(
        None,
        0,
        Some([192, 168, 1, 1]),
        Some(2),
        RT_TABLE_MAIN as u8,
        RTPROT_BOOT,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
        None,
    ));

    // IPv6 connected
    let mut dst = [0u8; 16];
    dst[0] = 0xfe;
    dst[1] = 0x80;
    buf.extend(build_newroute_v6(
        Some(dst),
        64,
        None,
        Some(2),
        RT_TABLE_MAIN as u8,
        RTPROT_KERNEL,
        RTN_UNICAST,
    ));

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();

    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].family, 2);
    assert_eq!(routes[1].family, 10);
    assert_eq!(
        routes[1].dst,
        Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)))
    );
}

#[test]
fn parse_empty_route_dump() {
    let buf = with_done(Vec::new());

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();
    assert_eq!(routes.len(), 0);
}

#[test]
fn parse_dump_with_unknown_family_route() {
    // An AF_MPLS (28) route in the dump must not abort parsing; its address
    // attributes come back as None and later routes still parse.
    let mut mpls = Vec::new();
    let msg_offset = write_header(&mut mpls, RTM_NEWROUTE, 0, 1);
    let rtmsg = RtMsg {
        family: 28, // AF_MPLS
        dst_len: 20,
        src_len: 0,
        tos: 0,
        table: RT_TABLE_MAIN as u8,
        protocol: RTPROT_STATIC,
        scope: RT_SCOPE_UNIVERSE,
        route_type: RTN_UNICAST,
        flags: 0,
    };
    rtmsg.write_to(&mut mpls);
    write_attr(&mut mpls, RTA_DST, &[0x00, 0x01, 0x00, 0x00]); // MPLS label stack entry
    write_attr_u32(&mut mpls, RTA_OIF, 3);
    patch_length(&mut mpls, msg_offset);

    let mut buf = mpls;
    buf.extend(build_newroute_v4(
        Some([10, 0, 0, 0]),
        24,
        Some([192, 168, 1, 1]),
        Some(2),
        RT_TABLE_MAIN as u8,
        RTPROT_STATIC,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
        None,
    ));
    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();

    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].family, 28);
    assert_eq!(routes[0].dst, None);
    assert_eq!(routes[0].oif, Some(3));
    assert_eq!(routes[1].dst, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))));
}

#[test]
fn parse_route_with_extended_table() {
    // Route with RTA_TABLE attribute (for table IDs > 255)
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWROUTE, 0, 1);

    let rtmsg = RtMsg {
        family: 2,
        dst_len: 24,
        src_len: 0,
        tos: 0,
        table: 0, // will be overridden by RTA_TABLE
        protocol: RTPROT_STATIC,
        scope: RT_SCOPE_UNIVERSE,
        route_type: RTN_UNICAST,
        flags: 0,
    };
    rtmsg.write_to(&mut buf);

    write_attr(&mut buf, RTA_DST, &[10, 0, 0, 0]);
    write_attr_u32(&mut buf, RTA_OIF, 2);
    write_attr_u32(&mut buf, RTA_TABLE, 1000); // extended table ID

    patch_length(&mut buf, msg_offset);
    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();

    assert_eq!(routes.len(), 1);
    // RTA_TABLE supersedes the u8 table in RtMsg
    assert_eq!(routes[0].table, 1000);
}

#[test]
fn parse_route_without_extended_table_uses_rtmsg() {
    let msg = build_newroute_v4(
        Some([10, 0, 0, 0]),
        24,
        None,
        Some(2),
        42, // table in RtMsg header
        RTPROT_STATIC,
        RT_SCOPE_LINK,
        RTN_UNICAST,
        None,
    );
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();

    assert_eq!(routes.len(), 1);
    // Falls back to u8 table from RtMsg
    assert_eq!(routes[0].table, 42);
}

#[test]
fn parse_route_with_prefsrc() {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWROUTE, 0, 1);

    let rtmsg = RtMsg {
        family: 2,
        dst_len: 24,
        src_len: 0,
        tos: 0,
        table: RT_TABLE_MAIN as u8,
        protocol: RTPROT_KERNEL,
        scope: RT_SCOPE_LINK,
        route_type: RTN_UNICAST,
        flags: 0,
    };
    rtmsg.write_to(&mut buf);

    write_attr(&mut buf, RTA_DST, &[192, 168, 1, 0]);
    write_attr_u32(&mut buf, RTA_OIF, 2);
    write_attr(&mut buf, RTA_PREFSRC, &[192, 168, 1, 100]);

    patch_length(&mut buf, msg_offset);
    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let routes = parse_route_dump(&arena, &buf).unwrap();

    assert_eq!(routes.len(), 1);
    assert_eq!(
        routes[0].prefsrc,
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)))
    );
}
