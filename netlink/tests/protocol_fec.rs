// Tests for ethtool FEC request building and parsing.

use netlink_arena::error::ParseError;
use netlink_arena::protocol::ethtool::fec::*;
use netlink_arena::protocol::genetlink::*;
use netlink_arena::protocol::netlink::*;

/// Fake ethtool family ID for tests.
const FAKE_FAMILY_ID: u16 = 0x15;

// ---- Helpers ----

/// Build a verbose-form bitset with the given (index, name, value) triples.
///
/// Wire format:
///   ETHTOOL_A_BITSET_BITS (nested):
///     ETHTOOL_A_BITSET_BITS_BIT (nested):
///       ETHTOOL_A_BITSET_BIT_INDEX = u32
///       ETHTOOL_A_BITSET_BIT_NAME = "name"
///       ETHTOOL_A_BITSET_BIT_VALUE (flag, present only if value=true)
fn write_verbose_bitset(buf: &mut Vec<u8>, nla_type: u16, bits: &[(u32, &str, bool)]) {
    // Bitset constants (not exported, replicated here for test building)
    const A_BITSET_BITS: u16 = 3;
    const A_BITS_BIT: u16 = 1;
    const A_BIT_INDEX: u16 = 1;
    const A_BIT_NAME: u16 = 2;
    const A_BIT_VALUE: u16 = 3;

    let bitset_start = begin_nested(buf, nla_type);

    let bits_start = begin_nested(buf, A_BITSET_BITS);
    for &(index, name, value) in bits {
        let bit_start = begin_nested(buf, A_BITS_BIT);
        write_attr_u32(buf, A_BIT_INDEX, index);
        write_attr_str(buf, A_BIT_NAME, name);
        if value {
            // Flag type: 4-byte header with len=4, no payload
            write_attr(buf, A_BIT_VALUE, &[]);
        }
        let len = buf.len();
        finish_nested(buf, bit_start, len);
    }
    let len = buf.len();
    finish_nested(buf, bits_start, len);

    let len = buf.len();
    finish_nested(buf, bitset_start, len);
}

/// Build a synthetic ETHTOOL_MSG_FEC_GET response.
fn build_fec_response(
    family_id: u16,
    dev_name: &str,
    dev_index: u32,
    modes: &[(u32, &str, bool)],
    auto_mode: Option<u8>,
    active: Option<u32>,
) -> Vec<u8> {
    // Ethtool header attr constants
    const A_HEADER_DEV_NAME: u16 = 2;
    const A_HEADER_DEV_INDEX: u16 = 1;

    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, family_id, 0, 1);

    let genlhdr = GeNlMsgHeader {
        cmd: ETHTOOL_MSG_FEC_GET,
        version: 1,
        reserved: 0,
    };
    genlhdr.write_to(&mut buf);

    // Nested header
    let hdr_start = begin_nested(&mut buf, ETHTOOL_A_FEC_HEADER);
    write_attr_str(&mut buf, A_HEADER_DEV_NAME, dev_name);
    write_attr_u32(&mut buf, A_HEADER_DEV_INDEX, dev_index);
    let len = buf.len();
    finish_nested(&mut buf, hdr_start, len);

    // Modes bitset (verbose form)
    if !modes.is_empty() {
        write_verbose_bitset(&mut buf, ETHTOOL_A_FEC_MODES, modes);
    }

    // Auto mode
    if let Some(auto_val) = auto_mode {
        write_attr_u8(&mut buf, ETHTOOL_A_FEC_AUTO, auto_val);
    }

    // Active FEC mode bit index
    if let Some(active_idx) = active {
        write_attr_u32(&mut buf, ETHTOOL_A_FEC_ACTIVE, active_idx);
    }

    patch_length(&mut buf, msg_offset);
    buf
}

fn build_error_response(code: i32) -> Vec<u8> {
    let mut buf = Vec::new();
    let offset = write_header(&mut buf, NLMSG_ERROR, 0, 1);
    buf.extend_from_slice(&code.to_ne_bytes());
    patch_length(&mut buf, offset);
    buf
}

fn with_done(mut buf: Vec<u8>) -> Vec<u8> {
    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);
    buf
}

// ---- Build request tests ----

#[test]
fn build_fec_dump_request_valid() {
    let mut buf = Vec::new();
    let len = build_fec_dump_request(&mut buf, 1, FAKE_FAMILY_ID);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, FAKE_FAMILY_ID);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP);

    assert_eq!(buf[NLMSG_HEADER_SIZE], ETHTOOL_MSG_FEC_GET);
}

#[test]
fn build_fec_get_request_has_nested_index() {
    let mut buf = Vec::new();
    let len = build_fec_get_request(&mut buf, 3, FAKE_FAMILY_ID, 42);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, FAKE_FAMILY_ID);
    assert_eq!(hdr.flags, NLM_F_REQUEST);
    assert_eq!(hdr.seq, 3);

    assert_eq!(buf[NLMSG_HEADER_SIZE], ETHTOOL_MSG_FEC_GET);

    // After genlhdr, should have nested ETHTOOL_A_FEC_HEADER
    let attr_start = NLMSG_HEADER_SIZE + GENLMSG_HEADER_SIZE;
    let outer_hdr = NlAttrHeader::read_from(&buf[attr_start..]).unwrap();
    assert_eq!(outer_hdr.r#type & 0x7FFF, ETHTOOL_A_FEC_HEADER);
    assert_ne!(outer_hdr.r#type & 0x8000, 0); // nested flag set
}

#[test]
fn build_fec_get_by_name_request_has_nested_name() {
    let mut buf = Vec::new();
    let len = build_fec_get_by_name_request(&mut buf, 4, FAKE_FAMILY_ID, "swp1");

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.flags, NLM_F_REQUEST);

    let attr_start = NLMSG_HEADER_SIZE + GENLMSG_HEADER_SIZE;
    let outer_hdr = NlAttrHeader::read_from(&buf[attr_start..]).unwrap();
    assert_eq!(outer_hdr.r#type & 0x7FFF, ETHTOOL_A_FEC_HEADER);
    assert_ne!(outer_hdr.r#type & 0x8000, 0);
}

// ---- Parse single-interface tests ----

#[test]
fn parse_fec_rs_active() {
    let buf = build_fec_response(
        FAKE_FAMILY_ID,
        "swp1",
        5,
        &[
            (48, "None", false),
            (49, "BaseR/Reed-Solomon", false),
            (50, "RS/Reed-Solomon", true),
        ],
        Some(0),  // auto=off
        Some(50), // active bit index matches RS
    );

    let arena = bumpalo::Bump::new();
    let result = parse_fec_get(&arena, &buf).unwrap();

    let fec = result.expect("expected Some(EthtoolFec)");
    assert_eq!(fec.dev_name, Some("swp1"));
    assert_eq!(fec.dev_index, Some(5));
    assert!(fec.modes.contains(&FecMode::Rs));
    assert!(!fec.modes.contains(&FecMode::BaseR));
    assert!(!fec.modes.contains(&FecMode::None));
    assert_eq!(fec.auto_mode, Some(false));
    assert_eq!(fec.active, Some(FecMode::Rs));
}

#[test]
fn parse_fec_base_r_active() {
    let buf = build_fec_response(
        FAKE_FAMILY_ID,
        "swp2",
        6,
        &[(49, "BaseR/Reed-Solomon", true)],
        Some(0),
        Some(49),
    );

    let arena = bumpalo::Bump::new();
    let fec = parse_fec_get(&arena, &buf).unwrap().unwrap();

    assert_eq!(fec.dev_name, Some("swp2"));
    assert!(fec.modes.contains(&FecMode::BaseR));
    assert!(!fec.modes.contains(&FecMode::Rs));
    assert_eq!(fec.active, Some(FecMode::BaseR));
}

#[test]
fn parse_fec_none_mode() {
    let buf = build_fec_response(
        FAKE_FAMILY_ID,
        "swp3",
        7,
        &[(48, "None", true)],
        Some(0),
        Some(48),
    );

    let arena = bumpalo::Bump::new();
    let fec = parse_fec_get(&arena, &buf).unwrap().unwrap();

    assert!(fec.modes.contains(&FecMode::None));
    assert_eq!(fec.active, Some(FecMode::None));
}

#[test]
fn parse_fec_auto_mode() {
    let buf = build_fec_response(
        FAKE_FAMILY_ID,
        "swp4",
        8,
        &[(50, "RS/Reed-Solomon", true)],
        Some(1), // auto=on
        Some(50),
    );

    let arena = bumpalo::Bump::new();
    let fec = parse_fec_get(&arena, &buf).unwrap().unwrap();

    assert_eq!(fec.auto_mode, Some(true));
}

#[test]
fn parse_fec_multiple_modes_active_resolved() {
    // Multiple modes configured — active resolves via bit index
    let buf = build_fec_response(
        FAKE_FAMILY_ID,
        "swp5",
        9,
        &[
            (49, "BaseR/Reed-Solomon", true),
            (50, "RS/Reed-Solomon", true),
        ],
        Some(0),
        Some(50), // active is RS (bit 50)
    );

    let arena = bumpalo::Bump::new();
    let fec = parse_fec_get(&arena, &buf).unwrap().unwrap();

    assert!(fec.modes.contains(&FecMode::BaseR));
    assert!(fec.modes.contains(&FecMode::Rs));
    // Active resolves correctly even with multiple modes configured
    assert_eq!(fec.active, Some(FecMode::Rs));
}

#[test]
fn parse_fec_no_active() {
    // No active FEC (link down or FEC not supported)
    let buf = build_fec_response(
        FAKE_FAMILY_ID,
        "swp6",
        10,
        &[(50, "RS/Reed-Solomon", true)],
        Some(0),
        None, // no active
    );

    let arena = bumpalo::Bump::new();
    let fec = parse_fec_get(&arena, &buf).unwrap().unwrap();

    assert!(fec.modes.contains(&FecMode::Rs));
    assert_eq!(fec.active, None);
}

#[test]
fn parse_fec_enodev_returns_none() {
    let buf = build_error_response(-19);

    let arena = bumpalo::Bump::new();
    let result = parse_fec_get(&arena, &buf).unwrap();
    assert!(result.is_none());
}

#[test]
fn parse_fec_eopnotsupp_returns_none() {
    let buf = build_error_response(-95);

    let arena = bumpalo::Bump::new();
    let result = parse_fec_get(&arena, &buf).unwrap();
    assert!(result.is_none());
}

#[test]
fn parse_fec_other_error_propagates() {
    let buf = build_error_response(-22); // EINVAL

    let arena = bumpalo::Bump::new();
    let result = parse_fec_get(&arena, &buf);
    assert!(matches!(result, Err(ParseError::NetlinkError(-22))));
}

#[test]
fn parse_fec_empty_returns_none() {
    let arena = bumpalo::Bump::new();
    let result = parse_fec_get(&arena, &[]).unwrap();
    assert!(result.is_none());
}

// ---- Parse dump tests ----

#[test]
fn parse_fec_dump_multiple() {
    let mut buf = Vec::new();
    buf.extend(build_fec_response(
        FAKE_FAMILY_ID,
        "swp1",
        5,
        &[(50, "RS/Reed-Solomon", true)],
        Some(0),
        Some(50),
    ));
    buf.extend(build_fec_response(
        FAKE_FAMILY_ID,
        "swp2",
        6,
        &[(49, "BaseR/Reed-Solomon", true)],
        Some(0),
        Some(49),
    ));
    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let results = parse_fec_dump(&arena, &buf).unwrap();

    assert_eq!(results.len(), 2);
    assert_eq!(results[0].dev_name, Some("swp1"));
    assert!(results[0].modes.contains(&FecMode::Rs));
    assert_eq!(results[1].dev_name, Some("swp2"));
    assert!(results[1].modes.contains(&FecMode::BaseR));
}

// ---- BVec<FecMode> tests ----

#[test]
fn fec_modes_empty() {
    // Response with no modes in bitset
    let buf = build_fec_response(FAKE_FAMILY_ID, "swp1", 5, &[], Some(0), None);

    let arena = bumpalo::Bump::new();
    let fec = parse_fec_get(&arena, &buf).unwrap().unwrap();

    assert!(fec.modes.is_empty());
    assert!(!fec.modes.contains(&FecMode::Rs));
    assert!(!fec.modes.contains(&FecMode::BaseR));
    assert!(!fec.modes.contains(&FecMode::None));
    assert!(!fec.modes.contains(&FecMode::Llrs));
    assert_eq!(fec.modes.len(), 0);
}

#[test]
fn fec_modes_multiple() {
    // RS + BaseR configured
    let buf = build_fec_response(
        FAKE_FAMILY_ID,
        "swp1",
        5,
        &[
            (49, "BaseR/Reed-Solomon", true),
            (50, "RS/Reed-Solomon", true),
            (51, "LLRS/Reed-Solomon", false),
        ],
        None,
        None,
    );

    let arena = bumpalo::Bump::new();
    let fec = parse_fec_get(&arena, &buf).unwrap().unwrap();

    assert_eq!(fec.modes.len(), 2);
    assert!(fec.modes.contains(&FecMode::BaseR));
    assert!(fec.modes.contains(&FecMode::Rs));
}

#[test]
fn fec_modes_unknown_name_ignored() {
    // Unknown FEC mode names should be silently ignored
    let buf = build_fec_response(
        FAKE_FAMILY_ID,
        "swp1",
        5,
        &[
            (50, "RS/Reed-Solomon", true),
            (99, "FutureFEC/SomethingNew", true), // unknown
        ],
        None,
        None,
    );

    let arena = bumpalo::Bump::new();
    let fec = parse_fec_get(&arena, &buf).unwrap().unwrap();

    assert!(fec.modes.contains(&FecMode::Rs));
    assert!(fec.modes.contains(&FecMode::Unknown(99)));
    assert_eq!(fec.modes.len(), 2);
}

// ---- SET request tests ----

#[test]
fn build_fec_set_manual_rs() {
    let mut buf = Vec::new();
    let len = build_fec_set_request(
        &mut buf,
        1,
        FAKE_FAMILY_ID,
        "swp1",
        FecConfig::Manual(FecMode::Rs),
    )
    .unwrap();

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, FAKE_FAMILY_ID);
    // NLM_F_ACK must be set or the kernel sends no reply on success and
    // receive() blocks forever.
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_ACK);
    assert_eq!(buf[NLMSG_HEADER_SIZE], ETHTOOL_MSG_FEC_SET);
}

#[test]
fn build_fec_set_auto() {
    let mut buf = Vec::new();
    let len = build_fec_set_request(&mut buf, 2, FAKE_FAMILY_ID, "swp1", FecConfig::Auto).unwrap();

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, FAKE_FAMILY_ID);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_ACK);
    assert_eq!(buf[NLMSG_HEADER_SIZE], ETHTOOL_MSG_FEC_SET);
}

#[test]
fn build_fec_set_manual_unknown_is_an_error() {
    let mut buf = Vec::new();
    let result = build_fec_set_request(
        &mut buf,
        1,
        FAKE_FAMILY_ID,
        "swp1",
        FecConfig::Manual(FecMode::Unknown(99)),
    );
    assert!(matches!(
        result,
        Err(ParseError::UnsupportedValue("unknown FEC mode"))
    ));
    assert!(
        buf.is_empty(),
        "failed SET must not write a partial request"
    );
}

#[test]
fn parse_fec_set_ack_success() {
    let buf = build_error_response(0);
    assert!(parse_fec_set_response(&buf).is_ok());
}

#[test]
fn parse_fec_set_einval() {
    let buf = build_error_response(-22);
    let result = parse_fec_set_response(&buf);
    assert!(matches!(result, Err(ParseError::NetlinkError(-22))));
}

#[test]
fn parse_fec_set_eopnotsupp() {
    let buf = build_error_response(-95);
    let result = parse_fec_set_response(&buf);
    assert!(matches!(result, Err(ParseError::NetlinkError(-95))));
}

#[test]
fn parse_fec_set_empty_is_truncated() {
    assert!(matches!(
        parse_fec_set_response(&[]),
        Err(ParseError::TruncatedMessage)
    ));
}
