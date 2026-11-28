// Tests for netlink message framing: headers, attributes, alignment, visitors.

use netlink_arena::error::ParseError;
use netlink_arena::protocol::netlink::*;
use netlink_arena::protocol::rtnetlink::link::*;
use netlink_arena::sys::{EINVAL, ENODEV, ENOENT};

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
    use netlink_arena::protocol::genetlink::*;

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
    finish_nested(&mut buf, nested_start);

    // Outer: 4-byte header, inner: 4-byte header + "bridge\0" = 11, padded to 12
    // Total: 4 + 12 = 16
    assert_eq!(buf.len(), 16);

    let outer_hdr = NlAttrHeader::read_from(&buf).unwrap();
    assert_eq!(outer_hdr.len, 16);
    // NLA_F_NESTED flag should be set
    assert_ne!(outer_hdr.r#type & 0x8000, 0);
}

// ---- Visitor / walk_attributes ----

use netlink_arena::visitor::{AttributeVisitor, walk_attributes};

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
    finish_nested(&mut buf, nested_start);

    let mut visitor = CollectingVisitor { attrs: vec![] };
    walk_attributes(&buf, &mut visitor).unwrap();

    // The NLA_F_NESTED flag should be stripped
    assert_eq!(visitor.attrs[0].0, 18);
}

#[test]
fn walk_attributes_strips_net_byteorder_flag() {
    let mut buf = Vec::new();
    write_attr_u16(&mut buf, 5 | NLA_F_NET_BYTEORDER, 0x8100);

    let mut visitor = CollectingVisitor { attrs: vec![] };
    walk_attributes(&buf, &mut visitor).unwrap();

    assert_eq!(visitor.attrs[0].0, 5);
}

#[test]
fn walk_attributes_empty() {
    let mut visitor = CollectingVisitor { attrs: vec![] };
    walk_attributes(&[], &mut visitor).unwrap();
    assert_eq!(visitor.attrs.len(), 0);
}

// ---- Message-level error handling ----

#[test]
fn parse_empty_buffer() {
    let arena = bumpalo::Bump::new();
    let dump = parse_link_dump(&arena, &[]).unwrap();
    assert_eq!(dump.interfaces.len(), 0);
}

#[test]
fn parse_ack_empty_is_truncated() {
    assert!(matches!(parse_ack(&[]), Err(ParseError::TruncatedMessage)));
    assert!(matches!(
        parse_ack(&[0u8; 8]),
        Err(ParseError::TruncatedMessage)
    ));
}

#[test]
fn parse_ack_success() {
    let mut buf = Vec::new();
    let offset = write_header(&mut buf, NLMSG_ERROR, 0, 1);
    buf.extend_from_slice(&0i32.to_ne_bytes());
    patch_length(&mut buf, offset);
    assert!(parse_ack(&buf).is_ok());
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
        Err(ParseError::NetlinkError { errno: ENOENT, .. })
    ));
}

#[test]
fn parse_nlmsg_error_i32_min_does_not_panic() {
    let mut buf = Vec::new();
    let offset = write_header(&mut buf, NLMSG_ERROR, 0, 1);
    buf.extend_from_slice(&i32::MIN.to_ne_bytes());
    patch_length(&mut buf, offset);

    assert!(matches!(
        parse_ack(&buf),
        Err(ParseError::NetlinkError {
            errno: i32::MIN,
            ..
        })
    ));
}

#[test]
fn parse_nlmsg_error_short_payload_does_not_read_next_message() {
    // An NLMSG_ERROR whose nlmsg_len covers only the header, immediately
    // followed by another message. The error code must not be read from the
    // next message's bytes — it should fail as truncated instead.
    let mut buf = Vec::new();
    let hdr = NlMsgHeader {
        len: NLMSG_HEADER_SIZE as u32, // no room for the i32 error code
        r#type: NLMSG_ERROR,
        flags: 0,
        seq: 1,
        pid: 0,
    };
    hdr.write_to(&mut buf);

    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);

    let arena = bumpalo::Bump::new();
    assert!(matches!(
        parse_link_dump(&arena, &buf),
        Err(ParseError::TruncatedMessage)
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

// ---- Extended ACK ----

/// A request the kernel might have echoed back inside an NLMSG_ERROR:
/// a 16-byte header plus `payload_len` bytes of body.
fn echoed_request(payload_len: usize) -> Vec<u8> {
    let mut req = Vec::new();
    let off = write_header(&mut req, 0x10, NLM_F_REQUEST, 7);
    req.extend(std::iter::repeat_n(0xAAu8, payload_len));
    patch_length(&mut req, off);
    req
}

/// NLMSG_ERROR with `code`, the echoed request (whole, or header only
/// when `capped`), and an NLMSGERR_ATTR_MSG.
fn error_with_extack(code: i32, capped: bool, echoed: &[u8], msg: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    let flags = NLM_F_ACK_TLVS | if capped { NLM_F_CAPPED } else { 0 };
    let off = write_header(&mut buf, NLMSG_ERROR, flags, 7);
    buf.extend_from_slice(&code.to_ne_bytes());
    if capped {
        buf.extend_from_slice(&echoed[..NLMSG_HEADER_SIZE]);
    } else {
        buf.extend_from_slice(echoed);
    }
    pad_to_align(&mut buf);
    write_attr_str(&mut buf, NLMSGERR_ATTR_MSG, msg);
    patch_length(&mut buf, off);
    buf
}

#[test]
fn extack_message_capped_error() {
    let buf = error_with_extack(-22, true, &echoed_request(20), "Port cannot be split");
    match parse_ack(&buf) {
        Err(ParseError::NetlinkError { errno, message }) => {
            assert_eq!(errno, EINVAL);
            assert_eq!(message.as_deref(), Some("Port cannot be split"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn extack_message_uncapped_error_skips_the_echoed_request() {
    // Body length 18 is deliberately unaligned: the attributes start at
    // the 4-byte boundary after the echoed message.
    let buf = error_with_extack(-22, false, &echoed_request(18), "Invalid split count");
    match parse_ack(&buf) {
        Err(ParseError::NetlinkError { errno, message }) => {
            assert_eq!(errno, EINVAL);
            assert_eq!(message.as_deref(), Some("Invalid split count"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn extack_message_on_dump_done() {
    let mut buf = Vec::new();
    let off = write_header(&mut buf, NLMSG_DONE, NLM_F_MULTI | NLM_F_ACK_TLVS, 7);
    buf.extend_from_slice(&(-19i32).to_ne_bytes());
    write_attr_str(&mut buf, NLMSGERR_ATTR_MSG, "no such device");
    patch_length(&mut buf, off);

    let arena = bumpalo::Bump::new();
    match parse_link_dump(&arena, &buf) {
        Err(ParseError::NetlinkError { errno, message }) => {
            assert_eq!(errno, ENODEV);
            assert_eq!(message.as_deref(), Some("no such device"));
        }
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("dump error not surfaced"),
    }
}

#[test]
fn error_without_ack_tlvs_flag_has_no_message() {
    // Same bytes as a capped extack error, but the flag is not set: the
    // tail is not to be read as attributes.
    let mut buf = error_with_extack(-22, true, &echoed_request(0), "ignored");
    buf[6..8].copy_from_slice(&0u16.to_ne_bytes());
    match parse_ack(&buf) {
        Err(ParseError::NetlinkError {
            errno: EINVAL,
            message,
        }) => assert!(message.is_none()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn malformed_extack_tail_keeps_the_error_code() {
    // ACK_TLVS set, but the payload ends inside the echoed header: the
    // code still comes through, the message is simply absent.
    let mut buf = Vec::new();
    let off = write_header(&mut buf, NLMSG_ERROR, NLM_F_ACK_TLVS, 7);
    buf.extend_from_slice(&(-22i32).to_ne_bytes());
    buf.extend_from_slice(&[0u8; 8]);
    patch_length(&mut buf, off);
    match parse_ack(&buf) {
        Err(ParseError::NetlinkError {
            errno: EINVAL,
            message,
        }) => assert!(message.is_none()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn success_ack_with_extack_is_still_success() {
    let buf = error_with_extack(0, true, &echoed_request(0), "cookie only");
    assert!(parse_ack(&buf).is_ok());
}
