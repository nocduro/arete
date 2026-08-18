// Tests for ethtool linkmodes request building and parsing.

use netlink_arena::error::ParseError;
use netlink_arena::protocol::ethtool::link_mode::*;
use netlink_arena::protocol::genetlink::*;
use netlink_arena::protocol::netlink::*;
use netlink_arena::sys::EINVAL;
use netlink_arena::types::{Duplex, Target};

/// Fake ethtool family ID for tests (real value is resolved at runtime).
const FAKE_FAMILY_ID: u16 = 0x15;

/// Write `cmd` addressed to the fake family with sequence number `seq`.
fn write(buf: &mut Vec<u8>, seq: u32, cmd: &impl GenlCommand) {
    GenlMessage {
        family_id: FAKE_FAMILY_ID,
        cmd,
    }
    .write(buf, seq);
}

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
    finish_nested(&mut buf, hdr_start);

    // Linkmodes attributes
    write_attr_u32(&mut buf, ETHTOOL_A_LINKMODES_SPEED, speed);
    write_attr_u8(&mut buf, ETHTOOL_A_LINKMODES_DUPLEX, duplex);
    write_attr_u8(&mut buf, ETHTOOL_A_LINKMODES_AUTONEG, autoneg);

    patch_length(&mut buf, msg_offset);
    buf
}

// Bitset attribute constants from <linux/ethtool_netlink.h> (private to
// the crate's bitset module).
const ETHTOOL_A_LINKMODES_OURS: u16 = 3;
const ETHTOOL_A_BITSET_SIZE: u16 = 2;
const ETHTOOL_A_BITSET_VALUE: u16 = 4;
const ETHTOOL_A_BITSET_MASK: u16 = 5;

/// Pack link-mode bit indices into a compact bitmap of u32 words.
fn bitmap(size: u32, bits: &[u32]) -> Vec<u8> {
    let mut buf = vec![0u8; size.div_ceil(32) as usize * 4];
    for &b in bits {
        buf[(b / 8) as usize] |= 1 << (b % 8);
    }
    buf
}

/// Build a linkmodes response whose OURS bitset is in compact form.
/// `mask: None` sends a NOMASK bitset (VALUE only).
fn build_linkmodes_compact_response(size: u32, value: &[u8], mask: Option<&[u8]>) -> Vec<u8> {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, FAKE_FAMILY_ID, 0, 1);

    let genlhdr = GeNlMsgHeader {
        cmd: ETHTOOL_MSG_LINKMODES_GET,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(&mut buf);

    let hdr_start = begin_nested(&mut buf, ETHTOOL_A_LINKMODES_HEADER);
    write_attr_str(&mut buf, ETHTOOL_A_HEADER_DEV_NAME, "swp1");
    write_attr_u32(&mut buf, ETHTOOL_A_HEADER_DEV_INDEX, 5);
    finish_nested(&mut buf, hdr_start);

    let ours_start = begin_nested(&mut buf, ETHTOOL_A_LINKMODES_OURS);
    write_attr_u32(&mut buf, ETHTOOL_A_BITSET_SIZE, size);
    write_attr(&mut buf, ETHTOOL_A_BITSET_VALUE, value);
    if let Some(mask) = mask {
        write_attr(&mut buf, ETHTOOL_A_BITSET_MASK, mask);
    }
    finish_nested(&mut buf, ours_start);

    write_attr_u32(&mut buf, ETHTOOL_A_LINKMODES_SPEED, 25000);
    write_attr_u8(&mut buf, ETHTOOL_A_LINKMODES_DUPLEX, 1);
    write_attr_u8(&mut buf, ETHTOOL_A_LINKMODES_AUTONEG, 1);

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
    write(&mut buf, 1, &DumpLinkModes);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, FAKE_FAMILY_ID);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP);

    // Genetlink header
    assert_eq!(buf[NLMSG_HEADER_SIZE], ETHTOOL_MSG_LINKMODES_GET);
}

#[test]
fn build_linkmodes_get_request_has_nested_index() {
    let mut buf = Vec::new();
    write(
        &mut buf,
        3,
        &GetLinkModes {
            target: Target::Index(42),
        },
    );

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
    write(
        &mut buf,
        4,
        &GetLinkModes {
            target: Target::Name("eth0"),
        },
    );

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.flags, NLM_F_REQUEST); // no NLM_F_DUMP

    // After genlhdr, should have nested ETHTOOL_A_LINKMODES_HEADER
    let attr_start = NLMSG_HEADER_SIZE + GENLMSG_HEADER_SIZE;
    let outer_hdr = NlAttrHeader::read_from(&buf[attr_start..]).unwrap();
    assert_eq!(outer_hdr.r#type & 0x7FFF, ETHTOOL_A_LINKMODES_HEADER);
    assert_ne!(outer_hdr.r#type & 0x8000, 0);
}

/// Collect (type, payload) pairs from a request's nested LINKMODES header.
fn header_nest_attrs(buf: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let attr_start = NLMSG_HEADER_SIZE + GENLMSG_HEADER_SIZE;
    let outer = NlAttrHeader::read_from(&buf[attr_start..]).unwrap();
    assert_eq!(outer.r#type & 0x7FFF, ETHTOOL_A_LINKMODES_HEADER);
    let mut attrs = Vec::new();
    let mut off = attr_start + NL_ATTR_HEADER_SIZE;
    let end = attr_start + outer.len as usize;
    while off < end {
        let hdr = NlAttrHeader::read_from(&buf[off..]).unwrap();
        let data = &buf[off + NL_ATTR_HEADER_SIZE..off + hdr.len as usize];
        attrs.push((hdr.r#type & 0x7FFF, data.to_vec()));
        off += nl_align(hdr.len as usize);
    }
    attrs
}

#[test]
fn linkmodes_requests_ask_for_compact_bitsets() {
    let mut dump = Vec::new();
    write(&mut dump, 1, &DumpLinkModes);
    let mut get = Vec::new();
    write(
        &mut get,
        2,
        &GetLinkModes {
            target: Target::Index(42),
        },
    );
    let mut get_by_name = Vec::new();
    write(
        &mut get_by_name,
        3,
        &GetLinkModes {
            target: Target::Name("eth0"),
        },
    );

    for buf in [dump, get, get_by_name] {
        let flags = header_nest_attrs(&buf)
            .into_iter()
            .find(|(t, _)| *t == ETHTOOL_A_HEADER_FLAGS)
            .expect("header has no FLAGS attribute");
        assert_eq!(flags.1, ETHTOOL_FLAG_COMPACT_BITSETS.to_ne_bytes());
    }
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
fn parse_linkmodes_compact_ours() {
    // Supported: Autoneg (6, a flag bit — no speed), 40000baseKR4 (23),
    // 25000baseCR (31), 25000baseKR (32); advertised: the two 25G modes.
    let buf = build_linkmodes_compact_response(
        92,
        &bitmap(92, &[31, 32]),
        Some(&bitmap(92, &[6, 23, 31, 32])),
    );

    let arena = bumpalo::Bump::new();
    let mode = parse_linkmodes_get(&arena, &buf)
        .unwrap()
        .expect("expected Some(EthtoolLinkMode)");

    assert_eq!(mode.supported_speed_bits.as_slice(), &[23, 31, 32]);
    assert_eq!(mode.supported_speeds.as_slice(), &[25_000, 40_000]);
    assert_eq!(mode.advertised_speeds.as_slice(), &[25_000]);
}

#[test]
fn parse_linkmodes_compact_nomask() {
    // NOMASK form: the value bitmap is the whole set.
    let buf = build_linkmodes_compact_response(92, &bitmap(92, &[12]), None);

    let arena = bumpalo::Bump::new();
    let mode = parse_linkmodes_get(&arena, &buf)
        .unwrap()
        .expect("expected Some(EthtoolLinkMode)");

    assert_eq!(mode.supported_speed_bits.as_slice(), &[12]);
    assert_eq!(mode.supported_speeds.as_slice(), &[10_000]);
    assert_eq!(mode.advertised_speeds.as_slice(), &[10_000]);
}

#[test]
fn parse_linkmodes_compact_bit_beyond_bitmap_ignored() {
    // A SIZE larger than the sent bitmaps must not panic or invent bits.
    let buf = build_linkmodes_compact_response(92, &bitmap(32, &[12]), Some(&bitmap(32, &[12])));

    let arena = bumpalo::Bump::new();
    let mode = parse_linkmodes_get(&arena, &buf)
        .unwrap()
        .expect("expected Some(EthtoolLinkMode)");
    assert_eq!(mode.supported_speed_bits.as_slice(), &[12]);
}

#[test]
fn parse_linkmodes_compact_huge_size_is_capped() {
    // SIZE is a raw u32. Walking 0..u32::MAX is a CPU bomb even though
    // speed_for_mode_bit returns None past bit 124. Cap at value.len()*8.
    let buf = build_linkmodes_compact_response(u32::MAX, &bitmap(8, &[0]), Some(&bitmap(8, &[0])));

    let arena = bumpalo::Bump::new();
    let mode = parse_linkmodes_get(&arena, &buf)
        .unwrap()
        .expect("expected Some(EthtoolLinkMode)");
    assert_eq!(mode.supported_speed_bits.as_slice(), &[0]);
    assert_eq!(mode.supported_speeds.as_slice(), &[10]);
}

#[test]
fn parse_linkmodes_set_empty_is_truncated() {
    assert!(matches!(
        parse_linkmodes_set_response(&[]),
        Err(ParseError::TruncatedMessage)
    ));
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
    assert!(matches!(
        result,
        Err(ParseError::NetlinkError { errno: EINVAL, .. })
    ));
}

#[test]
fn parse_linkmodes_get_empty_returns_none() {
    let arena = bumpalo::Bump::new();
    let result = parse_linkmodes_get(&arena, &[]).unwrap();
    assert!(result.is_none());
}
