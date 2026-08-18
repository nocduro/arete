// Live-kernel tests: read-only dumps against the running kernel's
// netlink interface (no root needed). These exist to prove that
// NETLINK_GET_STRICT_CHK is active and correct: without it the kernel
// silently ignores by-index dump filters and returns everything, and
// with it a malformed dump request errors instead of succeeding.
//
// Uses the loopback interface (ifindex 1), the one interface every
// kernel is guaranteed to have.

use bumpalo::Bump;
use netlink_arena::NetlinkRouteSocket;

const LOOPBACK: u32 = 1;
/// An ifindex no real system will have assigned.
const BOGUS_IFINDEX: u32 = 0x7fff_fff0;

#[test]
fn get_addrs_filters_by_index() {
    let mut sock = NetlinkRouteSocket::new().unwrap();
    let arena = Bump::new();
    let addrs = sock.get_addrs(&arena, LOOPBACK).unwrap();
    // Without strict checking this dump would include every interface's
    // addresses (this is how loopback ended up in mDNS answers).
    assert!(addrs.iter().all(|a| a.index == LOOPBACK));
}

#[test]
fn get_addrs_unknown_ifindex_is_enodev() {
    let mut sock = NetlinkRouteSocket::new().unwrap();
    let arena = Bump::new();
    // Only a strict-checking kernel validates the ifindex; without it
    // this would "succeed" with an unfiltered dump.
    assert!(sock.get_addrs(&arena, BOGUS_IFINDEX).is_err());
}

#[test]
fn get_neighbours_filters_by_index() {
    let mut sock = NetlinkRouteSocket::new().unwrap();
    let arena = Bump::new();
    let neighs = sock.get_neighbours(&arena, LOOPBACK).unwrap();
    assert!(neighs.iter().all(|n| n.ifindex == LOOPBACK));
}

// Strict checking also tightens validation of every other dump request
// header — exercise them all so a regression fails loudly here rather
// than in the daemon.
#[test]
fn full_dumps_survive_strict_checking() {
    let mut sock = NetlinkRouteSocket::new().unwrap();
    let arena = Bump::new();
    let links = sock.dump_links(&arena).unwrap();
    assert!(!links.interfaces.is_empty()); // at least lo
    sock.dump_addrs(&arena).unwrap();
    sock.dump_routes(&arena).unwrap();
    sock.dump_neighbours(&arena).unwrap();
    sock.dump_bridge_vlans(&arena).unwrap();
}

// Extended ACKs are enabled alongside strict checking. A dump carrying
// an attribute type no kernel knows is rejected under strict checking,
// and with extended ACKs on, the rejection says why. The exact wording
// is the kernel's; only its presence is asserted.
#[test]
fn rejected_request_carries_the_kernels_reason() {
    use netlink_arena::error::ParseError;
    use netlink_arena::protocol::netlink::*;
    use netlink_arena::protocol::rtnetlink::link::{IfInfoMsg, RTM_GETLINK, parse_link_dump};
    use netlink_arena::sys::EINVAL;

    struct BogusLinkDump;
    impl Request for BogusLinkDump {
        fn write(&self, buf: &mut Vec<u8>, seq: u32) {
            message(buf, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq, |buf| {
                IfInfoMsg {
                    family: 0,
                    _pad: 0,
                    r#type: 0,
                    index: 0,
                    flags: 0,
                    change: 0,
                }
                .write_to(buf);
                write_attr(buf, 0x3f00, &[]);
            });
        }
    }

    let mut sock = NetlinkRouteSocket::new().unwrap();
    let arena = Bump::new();
    let reply = sock.request(&BogusLinkDump).unwrap();
    match parse_link_dump(&arena, reply) {
        Err(ParseError::NetlinkError { errno, message }) => {
            assert_eq!(errno, EINVAL);
            let message = message.expect("kernel gave no extended-ACK message");
            eprintln!("kernel said: {message}");
        }
        Err(other) => panic!("unexpected error: {other}"),
        Ok(_) => panic!("kernel accepted an unknown attribute type"),
    }
}

// The generic-netlink side of the same: ask ethtool about a name no
// interface has. The kernel answers ENODEV and, with extended ACKs on,
// says which lookup failed. (rtnetlink's RTM_GETLINK does not attach a
// message to its ENODEV, so it can't serve as this test.)
#[test]
fn ethtool_lookup_of_a_missing_name_carries_the_kernels_reason() {
    use netlink_arena::NetlinkGenericSocket;
    use netlink_arena::error::ParseError;
    use netlink_arena::protocol::ethtool::ETHTOOL_GENL_NAME;
    use netlink_arena::protocol::ethtool::link_mode::{GetLinkModes, parse_linkmodes_get};
    use netlink_arena::protocol::netlink::parse_ack;
    use netlink_arena::sys::ENODEV;
    use netlink_arena::types::Target;

    let mut sock = NetlinkGenericSocket::new().unwrap();
    let family_id = sock.resolve_family(ETHTOOL_GENL_NAME).unwrap();
    let reply = sock
        .genl_request(
            family_id,
            &GetLinkModes {
                target: Target::Name("definitely-not-a-nic"),
            },
        )
        .unwrap();

    match parse_ack(reply) {
        Err(ParseError::NetlinkError { errno, message }) => {
            assert_eq!(errno, ENODEV);
            let message = message.expect("kernel gave no extended-ACK message");
            eprintln!("kernel said: {message}");
        }
        Err(other) => panic!("unexpected error: {other}"),
        Ok(()) => panic!("kernel found an interface named definitely-not-a-nic"),
    }

    // The typed parser maps that same reply to "no such interface".
    let arena = Bump::new();
    assert!(parse_linkmodes_get(&arena, reply).unwrap().is_none());
}
