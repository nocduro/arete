// Tests for bridge VLAN request building and parsing.

use netlink_arena::protocol::netlink::*;
use netlink_arena::protocol::rtnetlink::bridge_vlan::*;
use netlink_arena::protocol::rtnetlink::link::*;
use netlink_arena::types::BridgeVlanEntry;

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

// ---- Write request tests ----

#[test]
fn build_vlan_add_tagged() {
    let mut buf = Vec::new();
    let len = build_vlan_add_request(
        &mut buf,
        1,
        5,
        &[BridgeVlanEntry { vid: 100, flags: 0 }],
        false,
    );

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_SETLINK);
    assert!(hdr.flags & NLM_F_REQUEST != 0);
    assert!(hdr.flags & NLM_F_ACK != 0);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.family, 7); // AF_BRIDGE
    assert_eq!(ifinfo.index, 5);

    // vlan_info entry: af_spec nest (4) + attr header (4), then flags, vid.
    // Flags must pass through as given — no forced BRIDGE_VLAN_INFO_MASTER.
    let entry = NLMSG_HEADER_SIZE + IFINFOMSG_SIZE + 8;
    let flags = u16::from_ne_bytes([buf[entry], buf[entry + 1]]);
    let vid = u16::from_ne_bytes([buf[entry + 2], buf[entry + 3]]);
    assert_eq!(flags, 0);
    assert_eq!(vid, 100);
}

#[test]
fn build_vlan_add_pvid_untagged() {
    let mut buf = Vec::new();
    let flags = BridgeVlanEntry::PVID | BridgeVlanEntry::UNTAGGED;
    let len = build_vlan_add_request(
        &mut buf,
        2,
        10,
        &[BridgeVlanEntry { vid: 50, flags }],
        false,
    );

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
    let len = build_vlan_del_request(&mut buf, 3, 7, &[200], false);

    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_DELLINK);
    assert!(hdr.flags & NLM_F_REQUEST != 0);

    let ifinfo = IfInfoMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(ifinfo.family, 7); // AF_BRIDGE
    assert_eq!(ifinfo.index, 7);

    // Deletes must target the port only: no BRIDGE_VLAN_INFO_MASTER.
    let entry = NLMSG_HEADER_SIZE + IFINFOMSG_SIZE + 8;
    let flags = u16::from_ne_bytes([buf[entry], buf[entry + 1]]);
    let vid = u16::from_ne_bytes([buf[entry + 2], buf[entry + 3]]);
    assert_eq!(flags, 0);
    assert_eq!(vid, 200);
}

/// `on_self` prepends IFLA_BRIDGE_FLAGS = BRIDGE_FLAGS_SELF inside the
/// af_spec nest, before the vlan entries — the form that edits the
/// bridge device's own membership instead of failing for lack of a
/// master.
#[test]
fn build_vlan_add_on_self_carries_the_flags_attr() {
    let mut buf = Vec::new();
    let len = build_vlan_add_request(
        &mut buf,
        1,
        5,
        &[BridgeVlanEntry { vid: 100, flags: 0 }],
        true,
    );
    assert_eq!(buf.len(), len);

    // af_spec nest header (4), then the flags attr: header (4) + u16
    // payload, padded to 4.
    let attr = NLMSG_HEADER_SIZE + IFINFOMSG_SIZE + 4;
    let attr_type = u16::from_ne_bytes([buf[attr + 2], buf[attr + 3]]);
    let value = u16::from_ne_bytes([buf[attr + 4], buf[attr + 5]]);
    assert_eq!(attr_type, 0, "IFLA_BRIDGE_FLAGS");
    assert_eq!(value, 2, "BRIDGE_FLAGS_SELF");

    // The vlan entry follows, unchanged.
    let entry = attr + 8 + 4;
    let flags = u16::from_ne_bytes([buf[entry], buf[entry + 1]]);
    let vid = u16::from_ne_bytes([buf[entry + 2], buf[entry + 3]]);
    assert_eq!(flags, 0);
    assert_eq!(vid, 100);
}

/// The del mirror of the add case above: `on_self` prepends the same
/// IFLA_BRIDGE_FLAGS = BRIDGE_FLAGS_SELF attr, so removing a bridge
/// device's own entry addresses the device and not a missing master.
#[test]
fn build_vlan_del_on_self_carries_the_flags_attr() {
    let mut buf = Vec::new();
    let len = build_vlan_del_request(&mut buf, 1, 5, &[200], true);
    assert_eq!(buf.len(), len);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_DELLINK);

    // af_spec nest header (4), then the flags attr: header (4) + u16
    // payload, padded to 4.
    let attr = NLMSG_HEADER_SIZE + IFINFOMSG_SIZE + 4;
    let attr_type = u16::from_ne_bytes([buf[attr + 2], buf[attr + 3]]);
    let value = u16::from_ne_bytes([buf[attr + 4], buf[attr + 5]]);
    assert_eq!(attr_type, 0, "IFLA_BRIDGE_FLAGS");
    assert_eq!(value, 2, "BRIDGE_FLAGS_SELF");

    // The vlan entry follows, flagless.
    let entry = attr + 8 + 4;
    let flags = u16::from_ne_bytes([buf[entry], buf[entry + 1]]);
    let vid = u16::from_ne_bytes([buf[entry + 2], buf[entry + 3]]);
    assert_eq!(flags, 0);
    assert_eq!(vid, 200);
}
