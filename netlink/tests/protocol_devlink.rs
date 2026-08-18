// Tests for devlink request building and parsing.

use bumpalo::Bump;

use netlink_arena::error::ParseError;
use netlink_arena::protocol::devlink::dev::*;
use netlink_arena::protocol::devlink::port::*;
use netlink_arena::protocol::devlink::*;
use netlink_arena::protocol::genetlink::*;
use netlink_arena::protocol::netlink::*;
use netlink_arena::sys::{EINVAL, EPERM};

/// Fake devlink family ID for tests.
const FAKE_FAMILY_ID: u16 = 0x14;

/// Write `cmd` addressed to the fake family with sequence number `seq`.
fn write(buf: &mut Vec<u8>, seq: u32, cmd: &impl GenlCommand) {
    GenlMessage {
        family_id: FAKE_FAMILY_ID,
        cmd,
    }
    .write(buf, seq);
}

const SN2410: DevlinkHandle<'static> = DevlinkHandle {
    bus_name: "pci",
    dev_name: "0000:03:00.0",
};

// ---- Helpers ----

/// One port as the kernel would report it. `split` = (group, subport).
struct FakePort {
    port_index: u32,
    netdev: Option<(u32, &'static str)>,
    port_number: u32,
    lanes: u32,
    splittable: bool,
    split: Option<(u32, u32)>,
}

/// Write one DEVLINK_CMD_PORT_NEW reply message (what the kernel sends
/// for both PORT_GET dumps and single gets).
fn write_port_message(buf: &mut Vec<u8>, seq: u32, flags: u16, port: &FakePort) {
    let msg_offset = write_header(buf, FAKE_FAMILY_ID, flags, seq);
    GeNlMsgHeader {
        cmd: DEVLINK_CMD_PORT_NEW,
        version: DEVLINK_GENL_VERSION,
        reserved: 0,
    }
    .write_to(buf);

    write_attr_str(buf, DEVLINK_ATTR_BUS_NAME, SN2410.bus_name);
    write_attr_str(buf, DEVLINK_ATTR_DEV_NAME, SN2410.dev_name);
    write_attr_u32(buf, DEVLINK_ATTR_PORT_INDEX, port.port_index);
    write_attr_u16(buf, DEVLINK_ATTR_PORT_TYPE, 2); // ETH
    write_attr_u16(buf, DEVLINK_ATTR_PORT_DESIRED_TYPE, 2);
    if let Some((ifindex, name)) = port.netdev {
        write_attr_u32(buf, DEVLINK_ATTR_PORT_NETDEV_IFINDEX, ifindex);
        write_attr_str(buf, DEVLINK_ATTR_PORT_NETDEV_NAME, name);
    }
    write_attr_u32(buf, DEVLINK_ATTR_PORT_LANES, port.lanes);
    write_attr_u8(buf, DEVLINK_ATTR_PORT_SPLITTABLE, port.splittable as u8);
    write_attr_u16(buf, DEVLINK_ATTR_PORT_FLAVOUR, 0); // PHYSICAL
    write_attr_u32(buf, DEVLINK_ATTR_PORT_NUMBER, port.port_number);
    if let Some((group, subport)) = port.split {
        write_attr_u32(buf, DEVLINK_ATTR_PORT_SPLIT_GROUP, group);
        write_attr_u32(buf, DEVLINK_ATTR_PORT_SPLIT_SUBPORT_NUMBER, subport);
    }

    patch_length(buf, msg_offset);
}

fn write_done(buf: &mut Vec<u8>, seq: u32) {
    let off = write_header(buf, NLMSG_DONE, NLM_F_MULTI, seq);
    buf.extend_from_slice(&0i32.to_ne_bytes());
    patch_length(buf, off);
}

fn write_error(buf: &mut Vec<u8>, seq: u32, code: i32) {
    let off = write_header(buf, NLMSG_ERROR, 0, seq);
    buf.extend_from_slice(&code.to_ne_bytes());
    // Echoed request header (contents irrelevant to the parser).
    buf.extend_from_slice(&[0u8; NLMSG_HEADER_SIZE]);
    patch_length(buf, off);
}

/// A 100G port, unsplit, and the four subports of a split neighbour.
fn sample_ports() -> Vec<FakePort> {
    let mut v = vec![FakePort {
        port_index: 1,
        netdev: Some((10, "swp1")),
        port_number: 1,
        lanes: 4,
        splittable: true,
        split: None,
    }];
    for sub in 0..4u32 {
        v.push(FakePort {
            port_index: 61 + sub,
            netdev: Some((
                20 + sub,
                ["swp2s0", "swp2s1", "swp2s2", "swp2s3"][sub as usize],
            )),
            port_number: 2,
            lanes: 1,
            splittable: false,
            split: Some((2, sub)),
        });
    }
    v
}

fn build_port_dump_response(ports: &[FakePort]) -> Vec<u8> {
    let mut buf = Vec::new();
    for p in ports {
        write_port_message(&mut buf, 1, NLM_F_MULTI, p);
    }
    write_done(&mut buf, 1);
    buf
}

/// Read back the genl cmd and the attribute payload of a request.
fn split_request(buf: &[u8]) -> (NlMsgHeader, u8, &[u8]) {
    let hdr = NlMsgHeader::read_from(buf).unwrap();
    let cmd = buf[NLMSG_HEADER_SIZE];
    let attrs = &buf[NLMSG_HEADER_SIZE + GENLMSG_HEADER_SIZE..hdr.len as usize];
    (hdr, cmd, attrs)
}

/// Collect (type, data) pairs from an attribute run.
fn collect_attrs(data: &[u8]) -> Vec<(u16, Vec<u8>)> {
    struct Collector(Vec<(u16, Vec<u8>)>);
    impl netlink_arena::visitor::AttributeVisitor for Collector {
        fn visit_attr(&mut self, t: u16, d: &[u8]) -> Result<(), ParseError> {
            self.0.push((t, d.to_vec()));
            Ok(())
        }
    }
    let mut c = Collector(Vec::new());
    netlink_arena::visitor::walk_attributes(data, &mut c).unwrap();
    c.0
}

// ---- Request building ----

#[test]
fn port_dump_request_is_bare_dump() {
    let mut buf = Vec::new();
    write(&mut buf, 7, &DumpDevlinkPorts);
    let (hdr, cmd, attrs) = split_request(&buf);
    assert_eq!(hdr.r#type, FAKE_FAMILY_ID);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(hdr.seq, 7);
    assert_eq!(cmd, DEVLINK_CMD_PORT_GET);
    assert_eq!(buf[NLMSG_HEADER_SIZE + 1], DEVLINK_GENL_VERSION);
    assert!(attrs.is_empty());
}

#[test]
fn dev_dump_request_is_bare_dump() {
    let mut buf = Vec::new();
    write(&mut buf, 3, &DumpDevlinkDevices);
    let (hdr, cmd, attrs) = split_request(&buf);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(cmd, DEVLINK_CMD_GET);
    assert!(attrs.is_empty());
}

#[test]
fn port_get_request_addresses_handle_and_index() {
    let mut buf = Vec::new();
    write(
        &mut buf,
        1,
        &GetDevlinkPort {
            handle: SN2410,
            port_index: 61,
        },
    );
    let (hdr, cmd, attrs) = split_request(&buf);
    assert_eq!(hdr.flags, NLM_F_REQUEST);
    assert_eq!(cmd, DEVLINK_CMD_PORT_GET);
    assert_eq!(
        collect_attrs(attrs),
        vec![
            (DEVLINK_ATTR_BUS_NAME, b"pci\0".to_vec()),
            (DEVLINK_ATTR_DEV_NAME, b"0000:03:00.0\0".to_vec()),
            (DEVLINK_ATTR_PORT_INDEX, 61u32.to_ne_bytes().to_vec()),
        ]
    );
}

#[test]
fn port_split_request_carries_count_and_asks_for_ack() {
    let mut buf = Vec::new();
    write(
        &mut buf,
        9,
        &SplitPort {
            handle: SN2410,
            port_index: 1,
            count: 4,
        },
    );
    let (hdr, cmd, attrs) = split_request(&buf);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_ACK);
    assert_eq!(cmd, DEVLINK_CMD_PORT_SPLIT);
    assert_eq!(
        collect_attrs(attrs),
        vec![
            (DEVLINK_ATTR_BUS_NAME, b"pci\0".to_vec()),
            (DEVLINK_ATTR_DEV_NAME, b"0000:03:00.0\0".to_vec()),
            (DEVLINK_ATTR_PORT_INDEX, 1u32.to_ne_bytes().to_vec()),
            (DEVLINK_ATTR_PORT_SPLIT_COUNT, 4u32.to_ne_bytes().to_vec()),
        ]
    );
}

#[test]
fn port_unsplit_request_asks_for_ack() {
    let mut buf = Vec::new();
    write(
        &mut buf,
        9,
        &UnsplitPort {
            handle: SN2410,
            port_index: 62,
        },
    );
    let (hdr, cmd, attrs) = split_request(&buf);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_ACK);
    assert_eq!(cmd, DEVLINK_CMD_PORT_UNSPLIT);
    assert_eq!(
        collect_attrs(attrs),
        vec![
            (DEVLINK_ATTR_BUS_NAME, b"pci\0".to_vec()),
            (DEVLINK_ATTR_DEV_NAME, b"0000:03:00.0\0".to_vec()),
            (DEVLINK_ATTR_PORT_INDEX, 62u32.to_ne_bytes().to_vec()),
        ]
    );
}

// ---- Parsing ----

#[test]
fn port_dump_parses_unsplit_and_split_ports() {
    let data = build_port_dump_response(&sample_ports());
    let arena = Bump::new();
    let ports = parse_port_dump(&arena, &data).unwrap();
    assert_eq!(ports.len(), 5);

    let p1 = &ports[0];
    assert_eq!(p1.handle, SN2410);
    assert_eq!(p1.port_index, 1);
    assert_eq!(p1.port_type, DevlinkPortType::Eth);
    assert_eq!(p1.netdev_ifindex, Some(10));
    assert_eq!(p1.netdev_name, Some("swp1"));
    assert_eq!(p1.flavour, Some(DevlinkPortFlavour::Physical));
    assert_eq!(p1.port_number, Some(1));
    assert_eq!(p1.lanes, Some(4));
    assert_eq!(p1.splittable, Some(true));
    assert_eq!(p1.split_group, None);
    assert_eq!(p1.split_subport, None);
    assert!(!p1.is_split());

    let s3 = &ports[4];
    assert_eq!(s3.port_index, 64);
    assert_eq!(s3.netdev_name, Some("swp2s3"));
    assert_eq!(s3.port_number, Some(2));
    assert_eq!(s3.lanes, Some(1));
    assert_eq!(s3.splittable, Some(false));
    assert_eq!(s3.split_group, Some(2));
    assert_eq!(s3.split_subport, Some(3));
    assert!(s3.is_split());
}

#[test]
fn port_without_netdev_or_attrs_parses() {
    let mut buf = Vec::new();
    let off = write_header(&mut buf, FAKE_FAMILY_ID, 0, 1);
    GeNlMsgHeader {
        cmd: DEVLINK_CMD_PORT_NEW,
        version: DEVLINK_GENL_VERSION,
        reserved: 0,
    }
    .write_to(&mut buf);
    write_attr_str(&mut buf, DEVLINK_ATTR_BUS_NAME, "netdevsim");
    write_attr_str(&mut buf, DEVLINK_ATTR_DEV_NAME, "netdevsim0");
    write_attr_u32(&mut buf, DEVLINK_ATTR_PORT_INDEX, 0);
    write_attr_u16(&mut buf, DEVLINK_ATTR_PORT_TYPE, 0);
    patch_length(&mut buf, off);

    let arena = Bump::new();
    let port = parse_port_get(&arena, &buf).unwrap().unwrap();
    assert_eq!(port.port_type, DevlinkPortType::NotSet);
    assert_eq!(port.netdev_ifindex, None);
    assert_eq!(port.flavour, None);
    assert_eq!(port.lanes, None);
    assert_eq!(port.splittable, None);
}

#[test]
fn unknown_type_and_flavour_are_preserved() {
    let mut buf = Vec::new();
    let off = write_header(&mut buf, FAKE_FAMILY_ID, 0, 1);
    GeNlMsgHeader {
        cmd: DEVLINK_CMD_PORT_NEW,
        version: DEVLINK_GENL_VERSION,
        reserved: 0,
    }
    .write_to(&mut buf);
    write_attr_str(&mut buf, DEVLINK_ATTR_BUS_NAME, "pci");
    write_attr_str(&mut buf, DEVLINK_ATTR_DEV_NAME, "x");
    write_attr_u32(&mut buf, DEVLINK_ATTR_PORT_INDEX, 5);
    write_attr_u16(&mut buf, DEVLINK_ATTR_PORT_TYPE, 9);
    write_attr_u16(&mut buf, DEVLINK_ATTR_PORT_FLAVOUR, 42);
    patch_length(&mut buf, off);

    let arena = Bump::new();
    let port = parse_port_get(&arena, &buf).unwrap().unwrap();
    assert_eq!(port.port_type, DevlinkPortType::Unknown(9));
    assert_eq!(port.flavour, Some(DevlinkPortFlavour::Unknown(42)));
}

#[test]
fn port_missing_index_is_error() {
    let mut buf = Vec::new();
    let off = write_header(&mut buf, FAKE_FAMILY_ID, 0, 1);
    GeNlMsgHeader {
        cmd: DEVLINK_CMD_PORT_NEW,
        version: DEVLINK_GENL_VERSION,
        reserved: 0,
    }
    .write_to(&mut buf);
    write_attr_str(&mut buf, DEVLINK_ATTR_BUS_NAME, "pci");
    write_attr_str(&mut buf, DEVLINK_ATTR_DEV_NAME, "x");
    write_attr_u16(&mut buf, DEVLINK_ATTR_PORT_TYPE, 2);
    patch_length(&mut buf, off);

    let arena = Bump::new();
    assert!(matches!(
        parse_port_get(&arena, &buf),
        Err(ParseError::MissingAttribute("DEVLINK_ATTR_PORT_INDEX"))
    ));
}

#[test]
fn port_get_enodev_is_none() {
    let mut buf = Vec::new();
    write_error(&mut buf, 1, -19);
    let arena = Bump::new();
    assert!(parse_port_get(&arena, &buf).unwrap().is_none());
}

#[test]
fn port_get_other_error_propagates() {
    let mut buf = Vec::new();
    write_error(&mut buf, 1, -1); // EPERM
    let arena = Bump::new();
    assert!(matches!(
        parse_port_get(&arena, &buf),
        Err(ParseError::NetlinkError { errno: EPERM, .. })
    ));
}

#[test]
fn empty_port_dump_is_empty() {
    let mut buf = Vec::new();
    write_done(&mut buf, 1);
    let arena = Bump::new();
    assert!(parse_port_dump(&arena, &buf).unwrap().is_empty());
}

#[test]
fn port_dump_truncated_genl_header_is_error() {
    let mut buf = Vec::new();
    let off = write_header(&mut buf, FAKE_FAMILY_ID, NLM_F_MULTI, 1);
    buf.extend_from_slice(&[0u8; 2]); // half a genl header
    patch_length(&mut buf, off);
    let arena = Bump::new();
    assert!(matches!(
        parse_port_dump(&arena, &buf),
        Err(ParseError::TruncatedMessage)
    ));
}

#[test]
fn split_ack_ok_and_einval() {
    let mut ok = Vec::new();
    write_error(&mut ok, 1, 0);
    assert!(parse_port_ack(&ok).is_ok());

    let mut einval = Vec::new();
    write_error(&mut einval, 1, -22);
    assert!(matches!(
        parse_port_ack(&einval),
        Err(ParseError::NetlinkError { errno: EINVAL, .. })
    ));

    assert!(matches!(
        parse_port_ack(&[]),
        Err(ParseError::TruncatedMessage)
    ));
}

#[test]
fn dev_dump_parses_handles() {
    let mut buf = Vec::new();
    for dev in ["0000:03:00.0", "0000:04:00.0"] {
        let off = write_header(&mut buf, FAKE_FAMILY_ID, NLM_F_MULTI, 1);
        GeNlMsgHeader {
            cmd: DEVLINK_CMD_GET,
            version: DEVLINK_GENL_VERSION,
            reserved: 0,
        }
        .write_to(&mut buf);
        write_attr_str(&mut buf, DEVLINK_ATTR_BUS_NAME, "pci");
        write_attr_str(&mut buf, DEVLINK_ATTR_DEV_NAME, dev);
        patch_length(&mut buf, off);
    }
    write_done(&mut buf, 1);

    let arena = Bump::new();
    let devs = parse_dev_dump(&arena, &buf).unwrap();
    assert_eq!(devs.len(), 2);
    assert_eq!(devs[0], SN2410);
    assert_eq!(devs[1].dev_name, "0000:04:00.0");
}

#[test]
fn dev_missing_bus_name_is_error() {
    let mut buf = Vec::new();
    let off = write_header(&mut buf, FAKE_FAMILY_ID, 0, 1);
    GeNlMsgHeader {
        cmd: DEVLINK_CMD_GET,
        version: DEVLINK_GENL_VERSION,
        reserved: 0,
    }
    .write_to(&mut buf);
    write_attr_str(&mut buf, DEVLINK_ATTR_DEV_NAME, "x");
    patch_length(&mut buf, off);

    let arena = Bump::new();
    assert!(matches!(
        parse_dev_dump(&arena, &buf),
        Err(ParseError::MissingAttribute("DEVLINK_ATTR_BUS_NAME"))
    ));
}
