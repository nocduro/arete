// Unit tests for protocol parsing and building.

use netlink::error::ParseError;
use netlink::protocol::genetlink::*;
use netlink::protocol::netlink::*;
use netlink::protocol::rtnetlink::link::*;

// ---- Header roundtrip tests ----

#[test]
fn nlmsg_header_roundtrip() {
    let original = NlMsgHeader {
        len: 48,
        r#type: RTM_NEWLINK,
        flags: NLM_F_REQUEST | NLM_F_DUMP,
        seq: 42,
        pid: 1234,
    };
    let mut buf = Vec::new();
    original.write_to(&mut buf);
    assert_eq!(buf.len(), NLMSG_HEADER_SIZE);

    let parsed = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(parsed.len, 48);
    assert_eq!(parsed.r#type, RTM_NEWLINK);
    assert_eq!(parsed.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(parsed.seq, 42);
    assert_eq!(parsed.pid, 1234);
}

#[test]
fn nlattr_header_roundtrip() {
    let original = NlAttrHeader { len: 8, r#type: 3 };
    let mut buf = Vec::new();
    original.write_to(&mut buf);
    assert_eq!(buf.len(), NL_ATTR_HEADER_SIZE);

    let parsed = NlAttrHeader::read_from(&buf).unwrap();
    assert_eq!(parsed.len, 8);
    assert_eq!(parsed.r#type, 3);
}

#[test]
fn ifinfomsg_roundtrip() {
    let original = IfInfoMsg {
        family: 0,
        _pad: 0,
        r#type: 1,
        index: 7,
        flags: 0x1003,
        change: 0,
    };
    let mut buf = Vec::new();
    original.write_to(&mut buf);
    assert_eq!(buf.len(), IFINFOMSG_SIZE);

    let parsed = IfInfoMsg::read_from(&buf).unwrap();
    assert_eq!(parsed.family, 0);
    assert_eq!(parsed.r#type, 1);
    assert_eq!(parsed.index, 7);
    assert_eq!(parsed.flags, 0x1003);
}

#[test]
fn genlmsg_header_write() {
    let hdr = GeNlMsgHeader {
        cmd: CTRL_CMD_GETFAMILY,
        version: 1,
        reserved: 0,
    };
    let mut buf = Vec::new();
    hdr.write_to(&mut buf);
    assert_eq!(buf.len(), GENLMSG_HEADER_SIZE);
    assert_eq!(buf[0], CTRL_CMD_GETFAMILY);
    assert_eq!(buf[1], 1);
    assert_eq!(buf[2], 0);
    assert_eq!(buf[3], 0);
}

// ---- Read from truncated data ----

#[test]
fn nlmsg_header_truncated() {
    let buf = [0u8; 8]; // need 16
    assert!(matches!(
        NlMsgHeader::read_from(&buf),
        Err(ParseError::TruncatedMessage)
    ));
}

#[test]
fn nlattr_header_truncated() {
    let buf = [0u8; 2]; // need 4
    assert!(matches!(
        NlAttrHeader::read_from(&buf),
        Err(ParseError::TruncatedMessage)
    ));
}

#[test]
fn ifinfomsg_truncated() {
    let buf = [0u8; 10]; // need 16
    assert!(matches!(
        IfInfoMsg::read_from(&buf),
        Err(ParseError::TruncatedMessage)
    ));
}

// ---- Attribute helpers ----

#[test]
fn attr_u8_ok() {
    assert_eq!(attr_u8(&[42]).unwrap(), 42);
}

#[test]
fn attr_u8_empty() {
    assert!(matches!(attr_u8(&[]), Err(ParseError::TruncatedMessage)));
}

#[test]
fn attr_u32_ok() {
    let val: u32 = 0xDEADBEEF;
    let bytes = val.to_ne_bytes();
    assert_eq!(attr_u32(&bytes).unwrap(), 0xDEADBEEF);
}

#[test]
fn attr_u32_truncated() {
    assert!(matches!(
        attr_u32(&[1, 2]),
        Err(ParseError::TruncatedMessage)
    ));
}

#[test]
fn attr_str_null_terminated() {
    assert_eq!(attr_str(b"eth0\0").unwrap(), "eth0");
}

#[test]
fn attr_str_no_null() {
    assert_eq!(attr_str(b"eth0").unwrap(), "eth0");
}

#[test]
fn attr_str_invalid_utf8() {
    assert!(matches!(
        attr_str(&[0xFF, 0xFE]),
        Err(ParseError::InvalidUtf8)
    ));
}

#[test]
fn attr_mac_ok() {
    let mac = attr_mac(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]).unwrap();
    assert_eq!(mac, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
}

#[test]
fn attr_mac_truncated() {
    assert!(matches!(
        attr_mac(&[1, 2, 3]),
        Err(ParseError::TruncatedMessage)
    ));
}

// ---- Alignment ----

#[test]
fn nl_align_values() {
    assert_eq!(nl_align(0), 0);
    assert_eq!(nl_align(1), 4);
    assert_eq!(nl_align(2), 4);
    assert_eq!(nl_align(3), 4);
    assert_eq!(nl_align(4), 4);
    assert_eq!(nl_align(5), 8);
    assert_eq!(nl_align(16), 16);
    assert_eq!(nl_align(17), 20);
}

// ---- Attribute write/read roundtrip ----

#[test]
fn write_attr_u32_roundtrip() {
    let mut buf = Vec::new();
    write_attr_u32(&mut buf, 4, 1500); // IFLA_MTU = 4

    // Should be: 4-byte attr header + 4-byte u32 = 8 bytes, already aligned
    assert_eq!(buf.len(), 8);

    let hdr = NlAttrHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.len, 8);
    assert_eq!(hdr.r#type, 4);
    assert_eq!(attr_u32(&buf[4..8]).unwrap(), 1500);
}

#[test]
fn write_attr_str_roundtrip() {
    let mut buf = Vec::new();
    write_attr_str(&mut buf, 3, "eth0"); // IFLA_IFNAME = 3

    // 4-byte header + 4 chars + null = 9, padded to 12
    assert_eq!(buf.len(), 12);

    let hdr = NlAttrHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.len, 9); // unpadded length
    assert_eq!(hdr.r#type, 3);
    assert_eq!(attr_str(&buf[4..9]).unwrap(), "eth0");
}

#[test]
fn write_attr_u8_roundtrip() {
    let mut buf = Vec::new();
    write_attr_u8(&mut buf, 16, 6); // IFLA_OPERSTATE = 16, Up = 6

    // 4-byte header + 1 byte = 5, padded to 8
    assert_eq!(buf.len(), 8);

    let hdr = NlAttrHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.len, 5);
    assert_eq!(attr_u8(&buf[4..5]).unwrap(), 6);
}

// ---- Nested attribute write ----

#[test]
fn nested_attr_roundtrip() {
    let mut buf = Vec::new();
    let nested_start = begin_nested(&mut buf, 18); // IFLA_LINKINFO
    write_attr_str(&mut buf, 1, "bridge"); // IFLA_INFO_KIND
    let len = buf.len();
    finish_nested(&mut buf, nested_start, len);

    // Outer: 4-byte header, inner: 4-byte header + "bridge\0" = 11, padded to 12
    // Total: 4 + 12 = 16
    assert_eq!(buf.len(), 16);

    let outer_hdr = NlAttrHeader::read_from(&buf).unwrap();
    assert_eq!(outer_hdr.len, 16);
    // NLA_F_NESTED flag should be set
    assert_ne!(outer_hdr.r#type & 0x8000, 0);
}

// ---- Message-level error handling ----
// These test the error paths in the inlined message loops via parse_link_dump.

#[test]
fn parse_empty_buffer() {
    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &[]).unwrap();
    assert_eq!(dump.interfaces.len(), 0);
}

#[test]
fn parse_nlmsg_done_only() {
    let mut buf = Vec::new();
    let offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, offset);

    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &buf).unwrap();
    assert_eq!(dump.interfaces.len(), 0);
}

#[test]
fn parse_nlmsg_error_nonzero() {
    let mut buf = Vec::new();
    let offset = write_header(&mut buf, NLMSG_ERROR, 0, 1);
    buf.extend_from_slice(&(-2i32).to_ne_bytes());
    patch_length(&mut buf, offset);

    let arena = bumpalo::Bump::new();
    assert!(matches!(
        parse_link_dump(&arena, &buf),
        Err(ParseError::NetlinkError(-2))
    ));
}

#[test]
fn parse_nlmsg_error_ack_then_done() {
    // ACK (code 0) followed by NLMSG_DONE — should produce empty result
    let mut buf = Vec::new();
    let offset = write_header(&mut buf, NLMSG_ERROR, 0, 1);
    buf.extend_from_slice(&0i32.to_ne_bytes());
    patch_length(&mut buf, offset);

    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);

    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &buf).unwrap();
    assert_eq!(dump.interfaces.len(), 0);
}

#[test]
fn parse_truncated_message_length() {
    // Header claims 1000 bytes but buffer only has the 16-byte header
    let mut buf = Vec::new();
    let hdr = NlMsgHeader {
        len: 1000,
        r#type: RTM_NEWLINK,
        flags: 0,
        seq: 1,
        pid: 0,
    };
    hdr.write_to(&mut buf);

    let arena = bumpalo::Bump::new();
    assert!(matches!(
        parse_link_dump(&arena, &buf),
        Err(ParseError::TruncatedMessage)
    ));
}

// ---- Visitor / walk_attributes ----

use netlink::visitor::{AttributeVisitor, walk_attributes};

struct CollectingVisitor {
    attrs: Vec<(u16, Vec<u8>)>,
}

impl AttributeVisitor for CollectingVisitor {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError> {
        self.attrs.push((attr_type, data.to_vec()));
        Ok(())
    }
}

#[test]
fn walk_attributes_multiple() {
    let mut buf = Vec::new();
    write_attr_u32(&mut buf, 4, 1500); // MTU
    write_attr_u8(&mut buf, 16, 6); // OperState
    write_attr_str(&mut buf, 3, "eth0"); // IfName

    let mut visitor = CollectingVisitor { attrs: vec![] };
    walk_attributes(&buf, &mut visitor).unwrap();

    assert_eq!(visitor.attrs.len(), 3);
    assert_eq!(visitor.attrs[0].0, 4);
    assert_eq!(attr_u32(&visitor.attrs[0].1).unwrap(), 1500);
    assert_eq!(visitor.attrs[1].0, 16);
    assert_eq!(attr_u8(&visitor.attrs[1].1).unwrap(), 6);
    assert_eq!(visitor.attrs[2].0, 3);
    assert_eq!(attr_str(&visitor.attrs[2].1).unwrap(), "eth0");
}

#[test]
fn walk_attributes_strips_nested_flag() {
    let mut buf = Vec::new();
    let nested_start = begin_nested(&mut buf, 18);
    write_attr_str(&mut buf, 1, "bridge");
    let len = buf.len();
    finish_nested(&mut buf, nested_start, len);

    let mut visitor = CollectingVisitor { attrs: vec![] };
    walk_attributes(&buf, &mut visitor).unwrap();

    // The NLA_F_NESTED flag should be stripped
    assert_eq!(visitor.attrs[0].0, 18);
}

#[test]
fn walk_attributes_empty() {
    let mut visitor = CollectingVisitor { attrs: vec![] };
    walk_attributes(&[], &mut visitor).unwrap();
    assert_eq!(visitor.attrs.len(), 0);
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
fn build_resolve_family_request_valid() {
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

// ---- Synthetic link dump parse test ----

/// Build a fake single-interface link dump response and parse it.
#[test]
fn parse_synthetic_link_dump() {
    let mut buf = Vec::new();

    // Build one RTM_NEWLINK message
    let msg_offset = write_header(&mut buf, RTM_NEWLINK, NLM_F_MULTI, 1);

    // IfInfoMsg
    let ifinfo = IfInfoMsg {
        family: 0,
        _pad: 0,
        r#type: 0,
        index: 3,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(&mut buf);

    // Attributes
    write_attr_str(&mut buf, IFLA_IFNAME, "eth0");
    write_attr_u32(&mut buf, IFLA_MTU, 1500);
    write_attr(
        &mut buf,
        IFLA_ADDRESS,
        &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    );
    write_attr_u8(&mut buf, IFLA_OPERSTATE, 6); // Up
    write_attr_u8(&mut buf, IFLA_CARRIER, 1);
    write_attr_u32(&mut buf, IFLA_MASTER, 1);

    patch_length(&mut buf, msg_offset);

    // NLMSG_DONE
    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);

    // Parse
    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &buf).unwrap();

    assert_eq!(dump.interfaces.len(), 1);
    let iface = &dump.interfaces[0];
    assert_eq!(iface.name, "eth0");
    assert_eq!(iface.index, 3);
    assert_eq!(iface.mtu, 1500);
    assert_eq!(iface.mac, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert_eq!(iface.oper_state, netlink::types::OperState::Up);
    assert_eq!(iface.carrier, Some(1));
    assert_eq!(iface.master_index, Some(1));
    assert_eq!(iface.link_kind, None);

    // Index lookup
    assert!(dump.by_index(3).is_some());
    assert_eq!(dump.by_index(3).unwrap().name, "eth0");
    assert!(dump.by_index(99).is_none());
}

/// Build a multi-interface dump and verify index lookup.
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

    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);

    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &buf).unwrap();

    assert_eq!(dump.interfaces.len(), 3);

    // Verify index lookup
    assert_eq!(dump.by_index(1).unwrap().name, "lo");
    assert_eq!(dump.by_index(2).unwrap().name, "eth0");
    assert_eq!(dump.by_index(3).unwrap().name, "eth1");
    assert!(dump.by_index(0).is_none());
    assert!(dump.by_index(4).is_none());

    // Verify MTUs
    assert_eq!(dump.by_index(1).unwrap().mtu, 65536);
    assert_eq!(dump.by_index(2).unwrap().mtu, 1500);
    assert_eq!(dump.by_index(3).unwrap().mtu, 9000);
}

/// Test with nested IFLA_LINKINFO for a bridge.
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
    // vlan_protocol is big-endian in kernel
    write_attr(&mut buf, IFLA_BR_VLAN_PROTOCOL, &0x8100u16.to_be_bytes());
    let len = buf.len();
    finish_nested(&mut buf, infodata_start, len);

    let len = buf.len();
    finish_nested(&mut buf, linkinfo_start, len);
    patch_length(&mut buf, msg_offset);

    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);

    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &buf).unwrap();

    assert_eq!(dump.interfaces.len(), 1);
    let br = &dump.interfaces[0];
    assert_eq!(br.name, "br0");
    assert_eq!(br.link_kind, Some("bridge"));

    match br.link_data {
        Some(netlink::types::LinkData::Bridge(ref data)) => {
            assert!(data.vlan_filtering);
            assert_eq!(data.vlan_protocol, 0x8100);
        }
        other => panic!("expected Bridge link_data, got {other:?}"),
    }
}

/// Parse should fail gracefully when required fields are missing.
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

    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);

    let arena = bumpalo::Bump::new();
    let result = parse_link_dump(&arena, &buf);
    assert!(matches!(result, Err(ParseError::MissingIfName)));
}
