// Tests for RTM_GETLINK request building and link dump/get parsing.

use netlink_arena::error::ParseError;
use netlink_arena::protocol::netlink::*;
use netlink_arena::protocol::rtnetlink::link::*;
use netlink_arena::types::Mac;
use netlink_arena::visitor::{AttributeVisitor, walk_attributes};

// ---- Helper to build a single RTM_NEWLINK message ----

/// Build a synthetic RTM_NEWLINK message with standard attributes.
/// Returns the buffer containing just this one message (no NLMSG_DONE).
fn build_newlink_msg(
    index: i32,
    name: &str,
    mtu: u32,
    mac: [u8; 6],
    oper_state: u8,
    flags: u32,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWLINK, 0, 1);

    let ifinfo = IfInfoMsg {
        family: 0,
        _pad: 0,
        r#type: 0,
        index,
        flags,
        change: 0,
    };
    ifinfo.write_to(&mut buf);

    write_attr_str(&mut buf, IFLA_IFNAME, name);
    write_attr_u32(&mut buf, IFLA_MTU, mtu);
    write_attr(&mut buf, IFLA_ADDRESS, &mac);
    write_attr_u8(&mut buf, IFLA_OPERSTATE, oper_state);

    patch_length(&mut buf, msg_offset);
    buf
}

/// Wrap message bytes with NLMSG_DONE trailer for dump responses.
fn with_done(mut buf: Vec<u8>) -> Vec<u8> {
    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);
    buf
}

/// Build an NLMSG_ERROR response with the given error code.
fn build_error_response(code: i32) -> Vec<u8> {
    let mut buf = Vec::new();
    let offset = write_header(&mut buf, NLMSG_ERROR, 0, 1);
    buf.extend_from_slice(&code.to_ne_bytes());
    patch_length(&mut buf, offset);
    buf
}

// ---- Build request tests ----

#[test]
fn build_link_dump_request_valid() {
    let mut buf = Vec::new();
    let len = build_link_dump_request(&mut buf, 1);

    assert_eq!(len, NLMSG_HEADER_SIZE + IFINFOMSG_SIZE);
    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.len as usize, len);
    assert_eq!(hdr.r#type, RTM_GETLINK);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(hdr.seq, 1);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.family, 0); // AF_UNSPEC
    assert_eq!(ifinfo.index, 0);
}

#[test]
fn build_link_get_request_sets_index() {
    let mut buf = Vec::new();
    let len = build_link_get_request(&mut buf, 5, 42);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_GETLINK);
    assert_eq!(hdr.flags, NLM_F_REQUEST); // no NLM_F_DUMP
    assert_eq!(hdr.seq, 5);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.index, 42);
}

#[test]
fn build_link_get_by_name_request_has_ifname_attr() {
    let mut buf = Vec::new();
    let len = build_link_get_by_name_request(&mut buf, 7, "swp1");

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_GETLINK);
    assert_eq!(hdr.flags, NLM_F_REQUEST); // no NLM_F_DUMP

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.index, 0); // index left at 0 for name-based lookup

    // Verify IFLA_IFNAME attribute is present
    let attr_data = &buf[NLMSG_HEADER_SIZE + IFINFOMSG_SIZE..];
    let attr_hdr = NlAttrHeader::read_from(attr_data).unwrap();
    assert_eq!(attr_hdr.r#type, IFLA_IFNAME);
    assert_eq!(
        attr_str(&attr_data[NL_ATTR_HEADER_SIZE..NL_ATTR_HEADER_SIZE + 5]).unwrap(),
        "swp1"
    );
}

// ---- Parse dump tests ----

#[test]
fn parse_synthetic_link_dump() {
    let msg = build_newlink_msg(3, "eth0", 1500, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], 6, 0);
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &buf).unwrap();

    assert_eq!(dump.interfaces.len(), 1);
    let iface = &dump.interfaces[0];
    assert_eq!(iface.name, "eth0");
    assert_eq!(iface.index, 3);
    assert_eq!(iface.mtu, 1500);
    assert_eq!(iface.mac, Some(Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])));
    assert_eq!(iface.oper_state, netlink_arena::types::OperState::Up);

    // Index lookup
    assert!(dump.by_index(3).is_some());
    assert_eq!(dump.by_index(3).unwrap().name, "eth0");
    assert!(dump.by_index(99).is_none());
}

#[test]
fn parse_link_without_address_attr() {
    // addr_len == 0 devices (WireGuard, tun) have no IFLA_ADDRESS; the
    // dump must still parse with mac = None rather than failing.
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWLINK, 0, 1);
    let ifinfo = IfInfoMsg {
        family: 0,
        _pad: 0,
        r#type: 0,
        index: 9,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(&mut buf);
    write_attr_str(&mut buf, IFLA_IFNAME, "wg0");
    write_attr_u32(&mut buf, IFLA_MTU, 1420);
    write_attr_u8(&mut buf, IFLA_OPERSTATE, 0);
    patch_length(&mut buf, msg_offset);
    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &buf).unwrap();

    assert_eq!(dump.interfaces.len(), 1);
    let iface = &dump.interfaces[0];
    assert_eq!(iface.name, "wg0");
    assert_eq!(iface.mac, None);
}

#[test]
fn parse_synthetic_multi_interface_dump() {
    let mut buf = Vec::new();

    let interfaces = [
        ("lo", 1u32, 65536u32, [0u8; 6], 0u8),
        ("eth0", 2, 1500, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01], 6),
        ("eth1", 3, 9000, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02], 2),
    ];

    for (name, index, mtu, mac, oper) in &interfaces {
        let msg_offset = write_header(&mut buf, RTM_NEWLINK, NLM_F_MULTI, 1);
        let ifinfo = IfInfoMsg {
            family: 0,
            _pad: 0,
            r#type: 0,
            index: *index as i32,
            flags: 0,
            change: 0,
        };
        ifinfo.write_to(&mut buf);
        write_attr_str(&mut buf, IFLA_IFNAME, name);
        write_attr_u32(&mut buf, IFLA_MTU, *mtu);
        write_attr(&mut buf, IFLA_ADDRESS, mac);
        write_attr_u8(&mut buf, IFLA_OPERSTATE, *oper);
        patch_length(&mut buf, msg_offset);
    }

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &buf).unwrap();

    assert_eq!(dump.interfaces.len(), 3);

    assert_eq!(dump.by_index(1).unwrap().name, "lo");
    assert_eq!(dump.by_index(2).unwrap().name, "eth0");
    assert_eq!(dump.by_index(3).unwrap().name, "eth1");
    assert!(dump.by_index(0).is_none());
    assert!(dump.by_index(4).is_none());

    assert_eq!(dump.by_index(1).unwrap().mtu, 65536);
    assert_eq!(dump.by_index(2).unwrap().mtu, 1500);
    assert_eq!(dump.by_index(3).unwrap().mtu, 9000);
}

#[test]
fn parse_synthetic_bridge_linkinfo() {
    let mut buf = Vec::new();

    let msg_offset = write_header(&mut buf, RTM_NEWLINK, NLM_F_MULTI, 1);
    let ifinfo = IfInfoMsg {
        family: 0,
        _pad: 0,
        r#type: 0,
        index: 10,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(&mut buf);

    write_attr_str(&mut buf, IFLA_IFNAME, "br0");
    write_attr_u32(&mut buf, IFLA_MTU, 1500);
    write_attr(
        &mut buf,
        IFLA_ADDRESS,
        &[0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
    );
    write_attr_u8(&mut buf, IFLA_OPERSTATE, 6);

    // Nested IFLA_LINKINFO
    let linkinfo_start = begin_nested(&mut buf, IFLA_LINKINFO);
    write_attr_str(&mut buf, IFLA_INFO_KIND, "bridge");

    // Nested IFLA_INFO_DATA with bridge attributes
    let infodata_start = begin_nested(&mut buf, IFLA_INFO_DATA);
    write_attr_u8(&mut buf, IFLA_BR_VLAN_FILTERING, 1);
    write_attr(&mut buf, IFLA_BR_VLAN_PROTOCOL, &0x8100u16.to_be_bytes());
    let len = buf.len();
    finish_nested(&mut buf, infodata_start, len);

    let len = buf.len();
    finish_nested(&mut buf, linkinfo_start, len);
    patch_length(&mut buf, msg_offset);

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &buf).unwrap();

    assert_eq!(dump.interfaces.len(), 1);
    let br = &dump.interfaces[0];
    assert_eq!(br.name, "br0");
    assert_eq!(br.link_kind, Some("bridge"));

    match br.link_data {
        Some(netlink_arena::types::LinkData::Bridge(ref data)) => {
            assert!(data.vlan_filtering);
            assert_eq!(data.vlan_protocol, 0x8100);
        }
        other => panic!("expected Bridge link_data, got {other:?}"),
    }
}

/// A vlan link's dump message carries the parent in a top-level
/// IFLA_LINK and the vid inside the linkinfo nest — both must survive
/// the parse, since the reconcile keys on (name, parent, vid).
#[test]
fn parse_synthetic_vlan_linkinfo_and_parent() {
    let mut buf = Vec::new();

    let msg_offset = write_header(&mut buf, RTM_NEWLINK, NLM_F_MULTI, 1);
    let ifinfo = IfInfoMsg {
        family: 0,
        _pad: 0,
        r#type: 0,
        index: 11,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(&mut buf);

    write_attr_str(&mut buf, IFLA_IFNAME, "br0.100");
    write_attr_u32(&mut buf, IFLA_MTU, 1500);
    write_attr(
        &mut buf,
        IFLA_ADDRESS,
        &[0x00, 0x00, 0x00, 0x00, 0x00, 0x02],
    );
    write_attr_u8(&mut buf, IFLA_OPERSTATE, 6);
    write_attr_u32(&mut buf, IFLA_LINK, 10);

    let linkinfo_start = begin_nested(&mut buf, IFLA_LINKINFO);
    write_attr_str(&mut buf, IFLA_INFO_KIND, "vlan");
    let infodata_start = begin_nested(&mut buf, IFLA_INFO_DATA);
    write_attr(&mut buf, IFLA_VLAN_ID, &100u16.to_ne_bytes());
    let len = buf.len();
    finish_nested(&mut buf, infodata_start, len);
    let len = buf.len();
    finish_nested(&mut buf, linkinfo_start, len);
    patch_length(&mut buf, msg_offset);

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &buf).unwrap();

    assert_eq!(dump.interfaces.len(), 1);
    let vlan = &dump.interfaces[0];
    assert_eq!(vlan.name, "br0.100");
    assert_eq!(vlan.link_kind, Some("vlan"));
    assert_eq!(vlan.link_index, Some(10), "IFLA_LINK is the parent index");

    match vlan.link_data {
        Some(netlink_arena::types::LinkData::Vlan(ref data)) => {
            assert_eq!(data.id, 100);
        }
        other => panic!("expected Vlan link_data, got {other:?}"),
    }
}

#[test]
fn parse_missing_ifname_fails() {
    let mut buf = Vec::new();

    let msg_offset = write_header(&mut buf, RTM_NEWLINK, NLM_F_MULTI, 1);
    let ifinfo = IfInfoMsg {
        family: 0,
        _pad: 0,
        r#type: 0,
        index: 1,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(&mut buf);

    // MTU but no IFNAME
    write_attr_u32(&mut buf, IFLA_MTU, 1500);
    write_attr(&mut buf, IFLA_ADDRESS, &[0; 6]);
    write_attr_u8(&mut buf, IFLA_OPERSTATE, 6);
    patch_length(&mut buf, msg_offset);

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let result = parse_link_dump(&arena, &buf);
    assert!(matches!(
        result,
        Err(ParseError::MissingAttribute("IFLA_IFNAME"))
    ));
}

// ---- Parse single-interface get tests ----

#[test]
fn parse_link_get_single_interface() {
    let buf = build_newlink_msg(
        5,
        "swp1",
        9216,
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01],
        6,
        IFF_UP,
    );

    let arena = bumpalo::Bump::new();
    let result = parse_link_get(&arena, &buf).unwrap();

    let iface = result.expect("expected Some(LinkInfo)");
    assert_eq!(iface.name, "swp1");
    assert_eq!(iface.index, 5);
    assert_eq!(iface.mtu, 9216);
    assert_eq!(iface.mac, Some(Mac([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01])));
    assert_eq!(iface.flags & IFF_UP, IFF_UP);
    assert_eq!(iface.oper_state, netlink_arena::types::OperState::Up);
}

#[test]
fn parse_link_get_enodev_returns_none() {
    let buf = build_error_response(-19); // ENODEV

    let arena = bumpalo::Bump::new();
    let result = parse_link_get(&arena, &buf).unwrap();
    assert!(result.is_none());
}

#[test]
fn parse_link_get_other_error_propagates() {
    let buf = build_error_response(-22); // EINVAL

    let arena = bumpalo::Bump::new();
    let result = parse_link_get(&arena, &buf);
    assert!(matches!(result, Err(ParseError::NetlinkError(-22))));
}

#[test]
fn parse_link_get_empty_buffer_returns_none() {
    let arena = bumpalo::Bump::new();
    let result = parse_link_get(&arena, &[]).unwrap();
    assert!(result.is_none());
}

// ---- Write request tests ----

#[test]
fn new_link_bridge_with_vlan_filtering() {
    let mut buf = Vec::new();
    let len = NewLink::new("br0")
        .bridge()
        .vlan_filtering(true)
        .build(&mut buf, 10);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_NEWLINK);
    assert!(hdr.flags & NLM_F_REQUEST != 0);
    assert!(hdr.flags & NLM_F_CREATE != 0);
    assert_eq!(hdr.seq, 10);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.index, 0); // new link, no index yet
}

#[test]
fn new_link_bridge_up() {
    let mut buf = Vec::new();
    NewLink::new("br0").bridge().up().build(&mut buf, 1);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.flags & IFF_UP, IFF_UP);
    assert_eq!(ifinfo.change & IFF_UP, IFF_UP);
}

/// Collect the attributes at one nesting level into (type, payload) pairs.
/// Lets the vlan tests below assert on the actual wire bytes rather than
/// just the message header, which is where a nested-attribute length bug
/// would hide.
fn collect_attrs(data: &[u8]) -> Vec<(u16, Vec<u8>)> {
    struct Collector(Vec<(u16, Vec<u8>)>);
    impl AttributeVisitor for Collector {
        fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
            self.0.push((attr_type, data.to_vec()));
            Ok(())
        }
    }
    let mut c = Collector(Vec::new());
    walk_attributes(data, &mut c).unwrap();
    c.0
}

fn find_attr(attrs: &[(u16, Vec<u8>)], want: u16) -> &[u8] {
    attrs
        .iter()
        .find(|(t, _)| *t == want)
        .map(|(_, d)| d.as_slice())
        .unwrap_or_else(|| {
            panic!(
                "attribute {want} missing, have {:?}",
                attrs.iter().map(|(t, _)| *t).collect::<Vec<_>>()
            )
        })
}

/// The whole vlan request, decoded attribute by attribute. A vlan link is
/// rejected with EINVAL if either IFLA_LINK or the nested IFLA_VLAN_ID is
/// missing, and the failure at the kernel says nothing about which — so the
/// wire format is pinned here instead.
#[test]
fn new_link_vlan_wire_format() {
    let mut buf = Vec::new();
    let len = NewLink::new("br0.100").vlan(7, 100).build(&mut buf, 12);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_NEWLINK);
    assert!(hdr.flags & NLM_F_REQUEST != 0);
    assert!(hdr.flags & NLM_F_CREATE != 0);
    assert!(hdr.flags & NLM_F_EXCL != 0);
    assert_eq!(hdr.seq, 12);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.index, 0, "a new link has no index yet");

    let attrs = collect_attrs(&buf[NLMSG_HEADER_SIZE + IFINFOMSG_SIZE..]);
    assert_eq!(find_attr(&attrs, IFLA_IFNAME), b"br0.100\0");
    assert_eq!(
        u32::from_ne_bytes(find_attr(&attrs, IFLA_LINK).try_into().unwrap()),
        7,
        "IFLA_LINK must carry the parent ifindex"
    );

    let linkinfo = collect_attrs(find_attr(&attrs, IFLA_LINKINFO));
    assert_eq!(find_attr(&linkinfo, IFLA_INFO_KIND), b"vlan\0");

    let info_data = collect_attrs(find_attr(&linkinfo, IFLA_INFO_DATA));
    assert_eq!(
        u16::from_ne_bytes(find_attr(&info_data, IFLA_VLAN_ID).try_into().unwrap()),
        100
    );
    // Left to the kernel default (802.1Q); writing it would mean carrying a
    // field with exactly one possible value.
    assert!(
        !info_data.iter().any(|(t, _)| *t == IFLA_VLAN_PROTOCOL),
        "IFLA_VLAN_PROTOCOL should not be written"
    );
}

/// `create_vlan` brings the link up in the same message. Without this the
/// interface would exist but be unusable until a follow-up SETLINK.
#[test]
fn new_link_vlan_up() {
    let mut buf = Vec::new();
    NewLink::new("eth0.100")
        .vlan(2, 100)
        .up()
        .build(&mut buf, 1);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.flags & IFF_UP, IFF_UP);
    assert_eq!(ifinfo.change & IFF_UP, IFF_UP);
}

/// 4094 is the highest usable vid and the one most likely to expose a
/// truncation to u8 somewhere in the attribute write path.
#[test]
fn new_link_vlan_max_vid() {
    let mut buf = Vec::new();
    NewLink::new("eth0.4094").vlan(2, 4094).build(&mut buf, 1);

    let attrs = collect_attrs(&buf[NLMSG_HEADER_SIZE + IFINFOMSG_SIZE..]);
    let linkinfo = collect_attrs(find_attr(&attrs, IFLA_LINKINFO));
    let info_data = collect_attrs(find_attr(&linkinfo, IFLA_INFO_DATA));
    assert_eq!(
        u16::from_ne_bytes(find_attr(&info_data, IFLA_VLAN_ID).try_into().unwrap()),
        4094
    );
}

#[test]
fn set_bridge_vlan_filtering_modifies_by_index() {
    let mut buf = Vec::new();
    let len = SetBridge::new(4).vlan_filtering(true).build(&mut buf, 11);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_NEWLINK);
    assert!(hdr.flags & NLM_F_REQUEST != 0);
    // modify, not create: kernel must not treat this as a new device
    assert_eq!(hdr.flags & NLM_F_CREATE, 0);
    assert_eq!(hdr.flags & NLM_F_EXCL, 0);
    assert_eq!(hdr.seq, 11);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.index, 4);

    // IFLA_LINKINFO nested attribute follows IfInfoMsg
    let attr_data = &buf[NLMSG_HEADER_SIZE + IFINFOMSG_SIZE..];
    let attr_hdr = NlAttrHeader::read_from(attr_data).unwrap();
    assert_eq!(attr_hdr.r#type & NLA_TYPE_MASK, IFLA_LINKINFO);
}

#[test]
fn set_link_admin_up() {
    let mut buf = Vec::new();
    let len = SetLink::new(5).up().build(&mut buf, 2);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, 19); // RTM_SETLINK
    assert!(hdr.flags & NLM_F_REQUEST != 0);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.index, 5);
    assert_eq!(ifinfo.flags & IFF_UP, IFF_UP);
    assert_eq!(ifinfo.change & IFF_UP, IFF_UP);
}

#[test]
fn set_link_admin_down() {
    let mut buf = Vec::new();
    SetLink::new(5).down().build(&mut buf, 3);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.index, 5);
    assert_eq!(ifinfo.flags & IFF_UP, 0); // up bit clear
    assert_eq!(ifinfo.change & IFF_UP, IFF_UP); // but change bit set
}

#[test]
fn set_link_controller() {
    let mut buf = Vec::new();
    SetLink::new(7).controller(10).build(&mut buf, 4);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, 19); // RTM_SETLINK

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.index, 7);

    // IFLA_MASTER attribute should be present after IfInfoMsg
    let attr_data = &buf[NLMSG_HEADER_SIZE + IFINFOMSG_SIZE..];
    let attr_hdr = NlAttrHeader::read_from(attr_data).unwrap();
    assert_eq!(attr_hdr.r#type, IFLA_MASTER);
}

#[test]
fn set_link_mtu() {
    let mut buf = Vec::new();
    SetLink::new(3).mtu(9216).build(&mut buf, 5);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.index, 3);
}

#[test]
fn build_link_delete_request_valid() {
    let mut buf = Vec::new();
    let len = build_link_delete_request(&mut buf, 6, 10);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_DELLINK);
    assert!(hdr.flags & NLM_F_REQUEST != 0);
    assert_eq!(hdr.seq, 6);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.index, 10);
}

#[test]
fn parse_link_ack_success() {
    let buf = build_error_response(0);
    assert!(parse_link_ack(&buf).is_ok());
}

#[test]
fn parse_link_ack_error_propagates() {
    let buf = build_error_response(-17); // EEXIST
    let result = parse_link_ack(&buf);
    assert!(matches!(result, Err(ParseError::NetlinkError(-17))));
}

#[test]
fn parse_link_ack_empty_is_truncated() {
    assert!(matches!(
        parse_link_ack(&[]),
        Err(ParseError::TruncatedMessage)
    ));
    assert!(matches!(
        parse_link_ack(&[0, 1, 2]),
        Err(ParseError::TruncatedMessage)
    ));
}

// ---- Build request tests for genetlink family resolution ----

#[test]
fn build_resolve_family_request_valid() {
    use netlink_arena::protocol::genetlink::*;

    let mut buf = Vec::new();
    let len = build_resolve_family_request(&mut buf, 5, "ethtool");

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.len as usize, len);
    assert_eq!(hdr.r#type, GENL_ID_CTRL);
    assert_eq!(hdr.flags, NLM_F_REQUEST);
    assert_eq!(hdr.seq, 5);

    // Generic netlink header follows
    let genl_offset = NLMSG_HEADER_SIZE;
    assert_eq!(buf[genl_offset], CTRL_CMD_GETFAMILY);
    assert_eq!(buf[genl_offset + 1], 1); // version
}
