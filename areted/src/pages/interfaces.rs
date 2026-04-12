use std::cmp::Ordering;

use itertools::Itertools;
use maud::html;
use netlink::Bump;
use salvo::prelude::*;

use crate::{
    api,
    config::{
        daemon::SharedSwitch,
        dataplane::{BridgeConfig, PortSpeed},
    },
    page::Page,
};

fn nat_cmp(a: &str, b: &str) -> Ordering {
    fn nat_key(s: &str) -> (&str, u32) {
        let i = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
        (&s[..i], s[i..].parse().unwrap_or(0))
    }
    nat_key(a).cmp(&nat_key(b))
}

#[handler]
pub async fn interfaces(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut manager = switch.lock().await;
    let start = std::time::Instant::now();

    let arena = Bump::new();
    let ifaces = match manager.dump_interfaces(&arena) {
        Ok(i) => i,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(format!("netlink read: {e}"));
            return;
        }
    };
    let timing = start.elapsed();

    let mut ports: Vec<_> = ifaces
        .iter()
        .filter(|p| p.name.starts_with("swp") || p.name.starts_with("eth"))
        .collect();
    ports.sort_unstable_by(|a, b| nat_cmp(a.name, b.name));

    let content = html! {
        h2 { "Interfaces" }
        p { "Loaded " (ports.len()) " ports in " (format!("{:?}", timing)) }

        table {
            thead {
                tr {
                    th { "Name" }
                    th { "Admin" }
                    th { "State" }
                    th { "MTU" }
                    th { "Speed" }
                    th { "Allowed VLANs" }
                    th { "Native VLAN" }
                    th { "Controller" }
                }
            }
            tbody {
                @for port in ports.iter() {
                    @let native = port.vlans.iter().find(|v| v.is_pvid()).map(|v| v.vid);
                    tr {
                        td { (port.name) }
                        td { @if port.is_admin_up() { "enabled" } @else { "disabled" } }
                        td { (port.oper_state) }
                        td { (port.mtu) }
                        td { (port.speed.and_then(|val| PortSpeed::from_kernel(val).map(|sp| sp.to_string())).unwrap_or_default()) }
                        td { (port.vlans.iter().map(|v| v.vid).join(",")) }
                        td { (native.map(|v| v.to_string()).unwrap_or_default()) }
                        td { (port.master_name.unwrap_or("")) }
                    }
                }
            }
        }

        section {
            h2 { "Debug" }
            form action="/interfaces/reconcile" method="POST" {
                button type="submit" { "Reconcile" }
            }
        }
    };
    res.render(Page::new("Interfaces", content));
}

#[handler]
pub async fn reconcile(depot: &mut Depot, res: &mut Response) {
    let switch = depot.obtain::<SharedSwitch>().unwrap().clone();
    let mut manager = switch.lock().await;

    let arena = Bump::new();
    let bridge_id = manager
        .get_link_by_name(&arena, &BridgeConfig::default().name)
        .unwrap()
        .unwrap()
        .index;

    let mut actual_ports = api::ports::read_kernel(&mut manager).unwrap();
    if let Err(e) = api::ports::reconcile(&mut manager, bridge_id, &mut [], &mut actual_ports) {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(format!("{e:?}"));
        return;
    }
    res.render(Redirect::other("/interfaces"));
}
