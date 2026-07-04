// Tests for ethtool linkmodes request building and parsing.

use netlink_arena::error::ParseError;
use netlink_arena::protocol::ethtool::link_mode::*;
use netlink_arena::protocol::genetlink::*;
use netlink_arena::protocol::netlink::*;
use netlink_arena::types::Duplex;

/// Fake ethtool family ID for tests (real value is resolved at runtime).
const FAKE_FAMILY_ID: u16 = 0x15;

// ---- Helper to build a synthetic ethtool linkmodes response ----

/// Build a single ethtool linkmodes response message.
fn build_linkmodes_response(
    family_id: u16,
    dev_name: &str,
    dev_index: u32,
    speed: u32,
    duplex: u8,
    autoneg: u8,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, family_id, 0, 1);

    let genlhdr = GeNlMsgHeader {
        cmd: ETHTOOL_MSG_LINKMODES_GET,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(&mut buf);

    // Nested header with dev_name and dev_index
    let hdr_start = begin_nested(&mut buf, ETHTOOL_A_LINKMODES_HEADER);
    write_attr_str(&mut buf, ETHTOOL_A_HEADER_DEV_NAME, dev_name);
    write_attr_u32(&mut buf, ETHTOOL_A_HEADER_DEV_INDEX, dev_index);
    let len = buf.len();
    finish_nested(&mut buf, hdr_start, len);

    // Linkmodes attributes
    write_attr_u32(&mut buf, ETHTOOL_A_LINKMODES_SPEED, speed);
    write_attr_u8(&mut buf, ETHTOOL_A_LINKMODES_DUPLEX, duplex);
    write_attr_u8(&mut buf, ETHTOOL_A_LINKMODES_AUTONEG, autoneg);

    patch_length(&mut buf, msg_offset);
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

/// Append NLMSG_DONE trailer.
fn with_done(mut buf: Vec<u8>) -> Vec<u8> {
    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);
    buf
}

// ---- Build request tests ----

#[test]
fn build_linkmodes_dump_request_valid() {
    let mut buf = Vec::new();
    let len = build_linkmodes_dump_request(&mut buf, 1, FAKE_FAMILY_ID);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, FAKE_FAMILY_ID);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP);

    // Genetlink header
    assert_eq!(buf[NLMSG_HEADER_SIZE], ETHTOOL_MSG_LINKMODES_GET);
}

#[test]
fn build_linkmodes_get_request_has_nested_index() {
    let mut buf = Vec::new();
    let len = build_linkmodes_get_request(&mut buf, 3, FAKE_FAMILY_ID, 42);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, FAKE_FAMILY_ID);
    assert_eq!(hdr.flags, NLM_F_REQUEST); // no NLM_F_DUMP
    assert_eq!(hdr.seq, 3);

    // Genetlink header
    assert_eq!(buf[NLMSG_HEADER_SIZE], ETHTOOL_MSG_LINKMODES_GET);

    // After genlhdr, should have nested ETHTOOL_A_LINKMODES_HEADER
    let attr_start = NLMSG_HEADER_SIZE + GENLMSG_HEADER_SIZE;
    let outer_hdr = NlAttrHeader::read_from(&buf[attr_start..]).unwrap();
    // NLA_F_NESTED | ETHTOOL_A_LINKMODES_HEADER
    assert_eq!(outer_hdr.r#type & 0x7FFF, ETHTOOL_A_LINKMODES_HEADER);
    assert_ne!(outer_hdr.r#type & 0x8000, 0); // nested flag set
}

#[test]
fn build_linkmodes_get_by_name_request_has_nested_name() {
    let mut buf = Vec::new();
    let len = build_linkmodes_get_by_name_request(&mut buf, 4, FAKE_FAMILY_ID, "eth0");

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.flags, NLM_F_REQUEST); // no NLM_F_DUMP

    // After genlhdr, should have nested ETHTOOL_A_LINKMODES_HEADER
    let attr_start = NLMSG_HEADER_SIZE + GENLMSG_HEADER_SIZE;
    let outer_hdr = NlAttrHeader::read_from(&buf[attr_start..]).unwrap();
    assert_eq!(outer_hdr.r#type & 0x7FFF, ETHTOOL_A_LINKMODES_HEADER);
    assert_ne!(outer_hdr.r#type & 0x8000, 0);
}

// ---- Parse dump tests ----

#[test]
fn parse_linkmodes_dump_single() {
    let msg = build_linkmodes_response(FAKE_FAMILY_ID, "eth0", 2, 1000, 1, 1);
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let results = parse_linkmodes_dump(&arena, &buf).unwrap();

    assert_eq!(results.modes.len(), 1);
    assert_eq!(results.modes[0].dev_name, "eth0");
    assert_eq!(results.modes[0].dev_index, 2);
    assert_eq!(results.modes[0].speed, Some(1000));
    assert_eq!(results.modes[0].duplex, Duplex::Full);
    assert_eq!(results.modes[0].autoneg, true);
}

#[test]
fn parse_linkmodes_dump_multiple() {
    let mut buf = Vec::new();
    buf.extend(build_linkmodes_response(
        FAKE_FAMILY_ID,
        "eth0",
        2,
        1000,
        1,
        1,
    ));
    buf.extend(build_linkmodes_response(
        FAKE_FAMILY_ID,
        "swp1",
        5,
        25000,
        1,
        0,
    ));
    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let results = parse_linkmodes_dump(&arena, &buf).unwrap();

    assert_eq!(results.modes.len(), 2);
    assert_eq!(results.modes[0].dev_name, "eth0");
    assert_eq!(results.modes[0].speed, Some(1000));
    assert_eq!(results.modes[1].dev_name, "swp1");
    assert_eq!(results.modes[1].speed, Some(25000));
    assert_eq!(results.modes[1].autoneg, false);
}

// ---- Parse single-interface get tests ----

#[test]
fn parse_linkmodes_get_single() {
    let buf = build_linkmodes_response(FAKE_FAMILY_ID, "swp1", 5, 10000, 1, 0);

    let arena = bumpalo::Bump::new();
    let result = parse_linkmodes_get(&arena, &buf).unwrap();

    let mode = result.expect("expected Some(EthtoolLinkMode)");
    assert_eq!(mode.dev_name, "swp1");
    assert_eq!(mode.dev_index, 5);
    assert_eq!(mode.speed, Some(10000));
    assert_eq!(mode.duplex, Duplex::Full);
    assert_eq!(mode.autoneg, false);
}

#[test]
fn parse_linkmodes_speed_unknown_is_none() {
    // Link-down interfaces report SPEED_UNKNOWN ((u32)-1); it must
    // normalize to None rather than leak through as 4294967295.
    let buf = build_linkmodes_response(FAKE_FAMILY_ID, "swp2", 6, SPEED_UNKNOWN, 1, 1);

    let arena = bumpalo::Bump::new();
    let mode = parse_linkmodes_get(&arena, &buf)
        .unwrap()
        .expect("expected Some(EthtoolLinkMode)");
    assert_eq!(mode.speed, None);
}

#[test]
fn parse_linkmodes_get_enodev_returns_none() {
    let buf = build_error_response(-19);

    let arena = bumpalo::Bump::new();
    let result = parse_linkmodes_get(&arena, &buf).unwrap();
    assert!(result.is_none());
}

#[test]
fn parse_linkmodes_get_other_error_propagates() {
    let buf = build_error_response(-22); // EINVAL

    let arena = bumpalo::Bump::new();
    let result = parse_linkmodes_get(&arena, &buf);
    assert!(matches!(result, Err(ParseError::NetlinkError(-22))));
}

#[test]
fn parse_linkmodes_get_empty_returns_none() {
    let arena = bumpalo::Bump::new();
    let result = parse_linkmodes_get(&arena, &[]).unwrap();
    assert!(result.is_none());
}
