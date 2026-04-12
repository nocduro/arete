// Tests for bridge VLAN request building and parsing.

use netlink::error::ParseError;
use netlink::protocol::netlink::*;
use netlink::protocol::rtnetlink::bridge_vlan::*;
use netlink::protocol::rtnetlink::link::*;
use netlink::types::BridgeVlanEntry;

// ---- Helper to build a synthetic bridge VLAN response message ----

/// Build a single RTM_NEWLINK message with bridge VLAN entries in IFLA_AF_SPEC.
fn build_bridge_vlan_msg(index: i32, vlans: &[(u16, u16)]) -> Vec<u8> {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWLINK, 0, 1);

    let ifinfo = IfInfoMsg {
        family: 7, // AF_BRIDGE
        _pad: 0,
        r#type: 0,
        index,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(&mut buf);

    // IFLA_AF_SPEC containing IFLA_BRIDGE_VLAN_INFO entries
    let af_spec_start = begin_nested(&mut buf, IFLA_AF_SPEC);
    for &(vid, flags) in vlans {
        // Each VLAN entry is 4 bytes: flags(u16) + vid(u16)
        let mut vlan_data = Vec::new();
        vlan_data.extend_from_slice(&flags.to_ne_bytes());
        vlan_data.extend_from_slice(&vid.to_ne_bytes());
        write_attr(&mut buf, IFLA_BRIDGE_VLAN_INFO, &vlan_data);
    }
    let len = buf.len();
    finish_nested(&mut buf, af_spec_start, len);

    patch_length(&mut buf, msg_offset);
    buf
}

/// Append NLMSG_DONE trailer.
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
fn build_bridge_vlan_dump_request_valid() {
    let mut buf = Vec::new();
    let len = build_bridge_vlan_dump_request(&mut buf, 1);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_GETLINK);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.family, 7); // AF_BRIDGE
    assert_eq!(ifinfo.index, 0);

    // Should have IFLA_EXT_MASK attribute with RTEXT_FILTER_BRVLAN
    let attr_data = &buf[NLMSG_HEADER_SIZE + IFINFOMSG_SIZE..];
    let attr_hdr = NlAttrHeader::read_from(attr_data).unwrap();
    assert_eq!(attr_hdr.r#type, IFLA_EXT_MASK);
    assert_eq!(
        attr_u32(&attr_data[NL_ATTR_HEADER_SIZE..]).unwrap(),
        RTEXT_FILTER_BRVLAN
    );
}

#[test]
fn build_bridge_vlan_get_request_sets_index() {
    let mut buf = Vec::new();
    let len = build_bridge_vlan_get_request(&mut buf, 3, 42);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_GETLINK);
    assert_eq!(hdr.flags, NLM_F_REQUEST); // no NLM_F_DUMP

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.family, 7); // AF_BRIDGE
    assert_eq!(ifinfo.index, 42);
}

#[test]
fn build_bridge_vlan_get_by_name_request_has_ifname() {
    let mut buf = Vec::new();
    let len = build_bridge_vlan_get_by_name_request(&mut buf, 5, "swp1");

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_GETLINK);
    assert_eq!(hdr.flags, NLM_F_REQUEST); // no NLM_F_DUMP

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.family, 7); // AF_BRIDGE
    assert_eq!(ifinfo.index, 0); // name-based lookup

    // Should have both IFLA_IFNAME and IFLA_EXT_MASK attributes
    let attr_data = &buf[NLMSG_HEADER_SIZE + IFINFOMSG_SIZE..];

    // First attr: IFLA_IFNAME
    let attr1 = NlAttrHeader::read_from(attr_data).unwrap();
    assert_eq!(attr1.r#type, IFLA_IFNAME);
    let name_end = NL_ATTR_HEADER_SIZE + 5; // "swp1\0"
    assert_eq!(
        attr_str(&attr_data[NL_ATTR_HEADER_SIZE..name_end]).unwrap(),
        "swp1"
    );

    // Second attr: IFLA_EXT_MASK (after aligned first attr)
    let attr2_offset = nl_align(attr1.len as usize);
    let attr2 = NlAttrHeader::read_from(&attr_data[attr2_offset..]).unwrap();
    assert_eq!(attr2.r#type, IFLA_EXT_MASK);
    assert_eq!(
        attr_u32(&attr_data[attr2_offset + NL_ATTR_HEADER_SIZE..]).unwrap(),
        RTEXT_FILTER_BRVLAN
    );
}

// ---- Parse dump tests ----

#[test]
fn parse_bridge_vlan_dump_single_access_port() {
    // Access port: VLAN 100, PVID + UNTAGGED
    let pvid_untagged = BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED;
    let msg = build_bridge_vlan_msg(5, &[(100, pvid_untagged)]);
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let dump = parse_bridge_vlan_dump(&arena, &buf).unwrap();

    assert_eq!(dump.entries.len(), 1);
    let entry = dump.by_index(5).expect("should find index 5");
    assert_eq!(entry.index, 5);
    assert_eq!(entry.vlans.len(), 1);
    assert_eq!(entry.vlans[0].vid, 100);
    assert!(entry.vlans[0].is_pvid());
    assert!(entry.vlans[0].is_untagged());
}

#[test]
fn parse_bridge_vlan_dump_trunk_port() {
    // Trunk port: native VLAN 1 (PVID+UNTAGGED), tagged VLANs 100, 200
    let pvid_untagged = BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED;
    let msg = build_bridge_vlan_msg(
        10,
        &[
            (1, pvid_untagged),
            (100, 0), // tagged
            (200, 0), // tagged
        ],
    );
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let dump = parse_bridge_vlan_dump(&arena, &buf).unwrap();

    let entry = dump.by_index(10).unwrap();
    assert_eq!(entry.vlans.len(), 3);

    // Native VLAN
    assert_eq!(entry.vlans[0].vid, 1);
    assert!(entry.vlans[0].is_pvid());
    assert!(entry.vlans[0].is_untagged());

    // Tagged VLANs
    assert_eq!(entry.vlans[1].vid, 100);
    assert!(!entry.vlans[1].is_pvid());
    assert!(!entry.vlans[1].is_untagged());

    assert_eq!(entry.vlans[2].vid, 200);
    assert!(!entry.vlans[2].is_pvid());
}

#[test]
fn parse_bridge_vlan_dump_multiple_interfaces() {
    let pvid_untagged = BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED;
    let mut buf = Vec::new();
    buf.extend(build_bridge_vlan_msg(3, &[(10, pvid_untagged)]));
    buf.extend(build_bridge_vlan_msg(7, &[(20, pvid_untagged)]));
    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let dump = parse_bridge_vlan_dump(&arena, &buf).unwrap();

    assert_eq!(dump.entries.len(), 2);
    assert_eq!(dump.by_index(3).unwrap().vlans[0].vid, 10);
    assert_eq!(dump.by_index(7).unwrap().vlans[0].vid, 20);
    assert!(dump.by_index(5).is_none());
}

#[test]
fn parse_bridge_vlan_dump_empty() {
    let buf = with_done(Vec::new());

    let arena = bumpalo::Bump::new();
    let dump = parse_bridge_vlan_dump(&arena, &buf).unwrap();
    assert_eq!(dump.entries.len(), 0);
}

// ---- Parse single-interface get tests ----

#[test]
fn parse_bridge_vlan_get_access_port() {
    let pvid_untagged = BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED;
    let buf = build_bridge_vlan_msg(5, &[(100, pvid_untagged)]);

    let arena = bumpalo::Bump::new();
    let result = parse_bridge_vlan_get(&arena, &buf).unwrap();

    let entry = result.expect("expected Some(BridgeVlanDumpEntry)");
    assert_eq!(entry.index, 5);
    assert_eq!(entry.vlans.len(), 1);
    assert_eq!(entry.vlans[0].vid, 100);
    assert!(entry.vlans[0].is_pvid());
    assert!(entry.vlans[0].is_untagged());
}

#[test]
fn parse_bridge_vlan_get_trunk_port() {
    let pvid_untagged = BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED;
    let buf = build_bridge_vlan_msg(8, &[(1, pvid_untagged), (100, 0), (200, 0), (300, 0)]);

    let arena = bumpalo::Bump::new();
    let result = parse_bridge_vlan_get(&arena, &buf).unwrap();

    let entry = result.unwrap();
    assert_eq!(entry.index, 8);
    assert_eq!(entry.vlans.len(), 4);
    assert_eq!(entry.vlans[0].vid, 1);
    assert!(entry.vlans[0].is_pvid());
    assert_eq!(entry.vlans[1].vid, 100);
    assert_eq!(entry.vlans[2].vid, 200);
    assert_eq!(entry.vlans[3].vid, 300);
}

#[test]
fn parse_bridge_vlan_get_enodev_returns_none() {
    let buf = build_error_response(-19);

    let arena = bumpalo::Bump::new();
    let result = parse_bridge_vlan_get(&arena, &buf).unwrap();
    assert!(result.is_none());
}

#[test]
fn parse_bridge_vlan_get_other_error_propagates() {
    let buf = build_error_response(-22); // EINVAL

    let arena = bumpalo::Bump::new();
    let result = parse_bridge_vlan_get(&arena, &buf);
    assert!(matches!(result, Err(ParseError::NetlinkError(-22))));
}

#[test]
fn parse_bridge_vlan_get_empty_returns_none() {
    let arena = bumpalo::Bump::new();
    let result = parse_bridge_vlan_get(&arena, &[]).unwrap();
    assert!(result.is_none());
}

#[test]
fn parse_bridge_vlan_get_no_vlans_returns_none() {
    // Interface exists but has no VLAN entries (no IFLA_AF_SPEC)
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWLINK, 0, 1);
    let ifinfo = IfInfoMsg {
        family: 7,
        _pad: 0,
        r#type: 0,
        index: 5,
        flags: 0,
        change: 0,
    };
    ifinfo.write_to(&mut buf);
    // No IFLA_AF_SPEC attribute
    patch_length(&mut buf, msg_offset);

    let arena = bumpalo::Bump::new();
    let result = parse_bridge_vlan_get(&arena, &buf).unwrap();
    assert!(result.is_none());
}

// ---- Write request tests ----

#[test]
fn build_vlan_add_tagged() {
    let mut buf = Vec::new();
    let len = build_vlan_add_request(&mut buf, 1, 5, &[BridgeVlanEntry { vid: 100, flags: 0 }]);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_SETLINK);
    assert!(hdr.flags & NLM_F_REQUEST != 0);
    assert!(hdr.flags & NLM_F_ACK != 0);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.family, 7); // AF_BRIDGE
    assert_eq!(ifinfo.index, 5);
}

#[test]
fn build_vlan_add_pvid_untagged() {
    let mut buf = Vec::new();
    let flags = BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED;
    let len = build_vlan_add_request(&mut buf, 2, 10, &[BridgeVlanEntry { vid: 50, flags }]);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_SETLINK);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.family, 7);
    assert_eq!(ifinfo.index, 10);
}

#[test]
fn build_vlan_del_request_valid() {
    let mut buf = Vec::new();
    let len = build_vlan_del_request(&mut buf, 3, 7, &[200]);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_DELLINK);
    assert!(hdr.flags & NLM_F_REQUEST != 0);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.family, 7); // AF_BRIDGE
    assert_eq!(ifinfo.index, 7);
}
