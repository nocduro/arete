// Request::validate: caller input the writers cannot encode is rejected
// before write, and input at each limit writes without panicking.

use netlink_arena::error::ParseError;
use netlink_arena::protocol::devlink::DevlinkHandle;
use netlink_arena::protocol::devlink::port::GetDevlinkPort;
use netlink_arena::protocol::ethtool::fec::{FecConfig, GetFec, SetFec};
use netlink_arena::protocol::ethtool::link_mode::{
    ETHTOOL_DEV_NAME_MAX, GetLinkModes, LinkModesConfig, MAX_ADVERTISE_BITS, SetLinkModes,
};
use netlink_arena::protocol::genetlink::{GenlMessage, ResolveFamily};
use netlink_arena::protocol::netlink::*;
use netlink_arena::protocol::rtnetlink::bridge_vlan::{
    AddBridgeVlans, DelBridgeVlans, MAX_VLANS_PER_REQUEST,
};
use netlink_arena::protocol::rtnetlink::link::{GetLink, NewLink};
use netlink_arena::types::{BridgeVlanEntry, Target};

fn rejected(req: &impl Request) -> bool {
    matches!(req.validate(), Err(ParseError::UnsupportedValue(_)))
}

/// Validate `req`, then write it; panics if either step fails.
fn writes(req: &impl Request) -> Vec<u8> {
    req.validate().unwrap();
    let mut buf = Vec::new();
    req.write(&mut buf, 1);
    buf
}

fn genl<C: netlink_arena::protocol::genetlink::GenlCommand>(cmd: &C) -> GenlMessage<'_, C> {
    GenlMessage {
        family_id: 0x14,
        cmd,
    }
}

#[test]
fn ifname_limits() {
    assert!(check_ifname("swp1").is_ok());
    assert!(check_ifname(&"a".repeat(IFNAME_MAX)).is_ok());
    assert!(check_ifname(&"a".repeat(IFNAME_MAX + 1)).is_err());
    assert!(check_ifname("").is_err());
    assert!(check_ifname("lo\0junk").is_err());
}

#[test]
fn link_requests_check_names() {
    let long = "a".repeat(IFNAME_MAX + 1);
    writes(&GetLink {
        target: Target::Name("swp1"),
    });
    writes(&GetLink {
        target: Target::Index(u32::MAX),
    });
    assert!(rejected(&GetLink {
        target: Target::Name(&long)
    }));
    assert!(rejected(&GetLink {
        target: Target::Name("lo\0junk")
    }));
    writes(&NewLink::new("br0").bridge());
    assert!(rejected(&NewLink::new(&long).bridge()));
    assert!(rejected(&NewLink::new(&long).dummy()));
    assert!(rejected(&NewLink::new("lo\0x").vlan(1, 10)));
}

#[test]
fn bridge_vlan_count_limit() {
    let vlans: Vec<BridgeVlanEntry> = (1..=MAX_VLANS_PER_REQUEST as u16)
        .map(BridgeVlanEntry::trunk_tagged)
        .collect();
    writes(&AddBridgeVlans {
        index: 3,
        vlans: &vlans,
        on_self: true,
    });
    let vids: Vec<u16> = vlans.iter().map(|v| v.vid).collect();
    writes(&DelBridgeVlans {
        index: 3,
        vids: &vids,
        on_self: true,
    });

    let mut over = vlans.clone();
    over.push(BridgeVlanEntry::trunk_tagged(1));
    assert!(rejected(&AddBridgeVlans {
        index: 3,
        vlans: &over,
        on_self: false,
    }));
    let mut over: Vec<u16> = vids.clone();
    over.push(1);
    assert!(rejected(&DelBridgeVlans {
        index: 3,
        vids: &over,
        on_self: false,
    }));
}

#[test]
fn advertise_bit_limit() {
    let bits: Vec<u32> = (0..MAX_ADVERTISE_BITS as u32).collect();
    let at = SetLinkModes {
        index: 1,
        config: LinkModesConfig::Auto { advertise: &bits },
    };
    writes(&genl(&at));

    let bits: Vec<u32> = (0..=MAX_ADVERTISE_BITS as u32).collect();
    let over = SetLinkModes {
        index: 1,
        config: LinkModesConfig::Auto { advertise: &bits },
    };
    assert!(rejected(&genl(&over)));
}

#[test]
fn ethtool_requests_check_names() {
    // Alternative names up to 127 bytes are valid ethtool lookups.
    let longest = "a".repeat(ETHTOOL_DEV_NAME_MAX);
    let over = "a".repeat(ETHTOOL_DEV_NAME_MAX + 1);
    writes(&genl(&GetLinkModes {
        target: Target::Name(&longest),
    }));
    assert!(rejected(&genl(&GetLinkModes {
        target: Target::Name(&over)
    })));
    assert!(rejected(&genl(&GetFec {
        target: Target::Name("lo\0junk")
    })));
    assert!(SetFec::new(&longest, FecConfig::Auto).is_ok());
    assert!(matches!(
        SetFec::new(&over, FecConfig::Auto),
        Err(ParseError::UnsupportedValue(_))
    ));
}

#[test]
fn genl_family_name_limit() {
    writes(&ResolveFamily { name: "ethtool" });
    assert!(rejected(&ResolveFamily {
        name: &"a".repeat(16)
    }));
}

#[test]
fn devlink_handle_limits() {
    let longest = "a".repeat(ATTR_STR_MAX);
    writes(&genl(&GetDevlinkPort {
        handle: DevlinkHandle {
            bus_name: "pci",
            dev_name: &longest,
        },
        port_index: 0,
    }));

    let over = "a".repeat(ATTR_STR_MAX + 1);
    for (bus, dev) in [
        ("pci", over.as_str()),
        ("pci\0x", "0000:03:00.0"),
        ("", "d"),
    ] {
        assert!(rejected(&genl(&GetDevlinkPort {
            handle: DevlinkHandle {
                bus_name: bus,
                dev_name: dev,
            },
            port_index: 0,
        })));
    }
}
