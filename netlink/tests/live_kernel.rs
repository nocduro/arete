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
