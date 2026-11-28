// Build a small VLAN-aware bridge, read it back, and remove it again:
// the write side of the crate, where `apply` sends a change and waits
// for the kernel to accept or refuse it.
//
// Creating links needs CAP_NET_ADMIN. Run it in a throwaway network
// namespace so nothing touches your real network:
//
//   cargo build --example bridge_setup
//   unshare -rn target/debug/examples/bridge_setup

use netlink_arena::error::Error;
use netlink_arena::rtnetlink::bridge_vlan::{AddBridgeVlans, BridgeVlanDump, DumpBridgeVlans};
use netlink_arena::rtnetlink::link::{DeleteLink, GetLink, LinkInfo, NewLink, SetLink};
use netlink_arena::sys::EPERM;
use netlink_arena::types::BridgeVlanEntry;
use netlink_arena::{Bump, Netlink};

/// The index of an interface this program just created.
fn index_of(netlink: &mut Netlink, name: &str) -> Result<u32, Error> {
    let arena = Bump::new();
    let link: Option<LinkInfo> = netlink.get(&arena, &GetLink::by_name(name))?;
    Ok(link.expect("created above").index)
}

fn run(netlink: &mut Netlink) -> Result<(), Error> {
    // A bridge with VLAN filtering, and a dummy link to act as its port.
    netlink.apply(&NewLink::new("br0").bridge().vlan_filtering(true).up())?;
    netlink.apply(&NewLink::new("port0").dummy())?;
    let br0 = index_of(netlink, "br0")?;
    let port0 = index_of(netlink, "port0")?;

    // Make port0 a port of br0, and bring it up.
    netlink.apply(&SetLink::new(port0).controller(br0).up())?;

    // Untagged (access) member of VLAN 10, tagged member of VLAN 20.
    netlink.apply(&AddBridgeVlans {
        index: port0,
        vlans: &[
            BridgeVlanEntry::access(10),
            BridgeVlanEntry::trunk_tagged(20),
        ],
        // The VLANs go on the port, not on the bridge itself.
        on_self: false,
    })?;

    // Read the port's VLANs back. VLAN 1 is the bridge's default, added
    // when the port joined; access(10) took over its PVID.
    let arena = Bump::new();
    let vlans: BridgeVlanDump = netlink.get(&arena, &DumpBridgeVlans)?;
    if let Some(entry) = vlans.by_index(port0) {
        for v in entry.vlans {
            println!(
                "port0 vlan {:>4} pvid={} untagged={}",
                v.vid,
                v.is_pvid(),
                v.is_untagged()
            );
        }
    }

    // Deleting the bridge releases its port; delete the port too.
    netlink.apply(&DeleteLink { index: br0 })?;
    netlink.apply(&DeleteLink { index: port0 })?;
    println!("removed br0 and port0");
    Ok(())
}

fn main() {
    let mut netlink = Netlink::new().expect("failed to open netlink sockets");
    match run(&mut netlink) {
        Ok(()) => {}
        // The kernel refused: no CAP_NET_ADMIN in this namespace.
        Err(Error::Kernel { errno: EPERM, .. }) => {
            eprintln!("permission denied: run it inside `unshare -rn` (see the header)");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
