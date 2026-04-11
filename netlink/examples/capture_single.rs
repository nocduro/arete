// Query a single interface by index or name, saving raw netlink responses as
// fixture files and printing parsed results.
//
// Run with: cargo run --example capture_single -- <index|name>
// Examples:
//   cargo run --example capture_single -- 2        # by index
//   cargo run --example capture_single -- swp1     # by name
// Requires root or CAP_NET_ADMIN.
//
// Writes to testdata/:
//   link_single_<arg>.fixture
//   ethtool_linkmodes_single_<arg>.fixture
//   bridge_vlan_single_<arg>.fixture

use netlink::Bump;
use netlink::protocol::ethtool::link_mode::*;
use netlink::protocol::genetlink::{build_resolve_family_request, parse_family_id};
use netlink::protocol::rtnetlink::bridge_vlan::*;
use netlink::protocol::rtnetlink::link::*;
use netlink::transport::sync_socket::NetlinkSocket;

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: capture_single <index|name>");
        eprintln!("  e.g. `capture_single 2` or `capture_single swp1`");
        std::process::exit(1);
    });

    std::fs::create_dir_all("testdata").unwrap();

    let by_index = arg.parse::<u32>().ok();

    // --- Route socket (link + bridge VLAN) ---
    let mut route_sock = NetlinkSocket::new(netlink::sys::NETLINK_ROUTE)
        .expect("failed to create route socket (need root?)");

    // --- Link get ---
    let seq = route_sock.next_seq();
    route_sock.send_buf.clear();
    if let Some(index) = by_index {
        build_link_get_request(&mut route_sock.send_buf, seq, index);
    } else {
        build_link_get_by_name_request(&mut route_sock.send_buf, seq, &arg);
    }
    let response = route_sock.execute().expect("link get failed");
    let link_bytes = response.to_vec();
    let path = format!("testdata/link_single_{arg}.fixture");
    std::fs::write(&path, &link_bytes).unwrap();
    eprintln!("{path}: {} bytes", link_bytes.len());

    let arena = Bump::new();
    let link = parse_link_get(&arena, &link_bytes).expect("link parse failed");

    match &link {
        Some(info) => {
            let admin = if info.flags & IFF_UP != 0 {
                "up"
            } else {
                "down"
            };
            eprintln!(
                "  {} (index={}) admin={} mtu={} mac={} oper={:?} kind={:?}",
                info.name,
                info.index,
                admin,
                info.mtu,
                format_mac(&info.mac),
                info.oper_state,
                info.link_kind,
            );
        }
        None => {
            eprintln!("  not found");
        }
    }

    // --- Generic netlink socket (ethtool) ---
    let mut genl_sock = NetlinkSocket::new(netlink::sys::NETLINK_GENERIC)
        .expect("failed to create generic netlink socket");

    // Resolve ethtool family ID
    let seq = genl_sock.next_seq();
    genl_sock.send_buf.clear();
    build_resolve_family_request(&mut genl_sock.send_buf, seq, "ethtool");
    let response = genl_sock.execute().expect("family resolution failed");
    let family_id = parse_family_id(response).expect("failed to parse family id");
    eprintln!("ethtool family_id: {family_id}");

    // --- Ethtool linkmodes get ---
    let seq = genl_sock.next_seq();
    genl_sock.send_buf.clear();
    if let Some(index) = by_index {
        build_linkmodes_get_request(&mut genl_sock.send_buf, seq, family_id, index);
    } else {
        build_linkmodes_get_by_name_request(&mut genl_sock.send_buf, seq, family_id, &arg);
    }
    let response = genl_sock.execute().expect("ethtool linkmodes get failed");
    let eth_bytes = response.to_vec();
    let path = format!("testdata/ethtool_linkmodes_single_{arg}.fixture");
    std::fs::write(&path, &eth_bytes).unwrap();
    eprintln!("{path}: {} bytes", eth_bytes.len());

    let arena2 = Bump::new();
    let ethtool = parse_linkmodes_get(&arena2, &eth_bytes).expect("ethtool parse failed");

    match &ethtool {
        Some(mode) => {
            eprintln!(
                "  speed={:?} duplex={:?} autoneg={:?} lanes={:?}",
                mode.speed, mode.duplex, mode.autoneg, mode.lanes,
            );
        }
        None => {
            eprintln!("  not found (or no ethtool support)");
        }
    }

    // --- Bridge VLAN get ---
    // For bridge VLAN, prefer index if we resolved it from the link query
    let seq = route_sock.next_seq();
    route_sock.send_buf.clear();
    if let Some(index) = by_index.or(link.as_ref().map(|l| l.index)) {
        build_bridge_vlan_get_request(&mut route_sock.send_buf, seq, index);
    } else {
        build_bridge_vlan_get_by_name_request(&mut route_sock.send_buf, seq, &arg);
    }
    let response = route_sock.execute().expect("bridge vlan get failed");
    let brvlan_bytes = response.to_vec();
    let path = format!("testdata/bridge_vlan_single_{arg}.fixture");
    std::fs::write(&path, &brvlan_bytes).unwrap();
    eprintln!("{path}: {} bytes", brvlan_bytes.len());

    let arena3 = Bump::new();
    let bridge_vlans =
        parse_bridge_vlan_get(&arena3, &brvlan_bytes).expect("bridge vlan parse failed");

    match &bridge_vlans {
        Some(entry) => {
            eprintln!("  {} vlans:", entry.vlans.len());
            for vlan in entry.vlans.iter() {
                let mut flags = Vec::new();
                if vlan.is_pvid() {
                    flags.push("PVID");
                }
                if vlan.is_untagged() {
                    flags.push("Untagged");
                }
                let flag_str = if flags.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", flags.join(", "))
                };
                eprintln!("    vid={}{}", vlan.vid, flag_str);
            }
        }
        None => {
            eprintln!("  not found (or no bridge VLAN entries)");
        }
    }

    eprintln!("\nall fixtures written to testdata/");
}

fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}
