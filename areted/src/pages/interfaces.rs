use std::cmp::Ordering;

use ethtool::EthtoolHandle;
use maud::html;
use salvo::prelude::*;
use tokio::time::Instant;

fn nat_cmp(a: &Option<&str>, b: &Option<&str>) -> Ordering {
    /// Natural comparison: split into (alpha prefix, numeric suffix) so swp2 < swp10.
    fn nat_key(s: &str) -> (&str, u32) {
        let i = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
        (&s[..i], s[i..].parse().unwrap_or(0))
    }
    match (a, b) {
        (Some(a), Some(b)) => nat_key(a).cmp(&nat_key(b)),
        _ => a.cmp(b),
    }
}

use crate::{
    api::{
        self, LinkMessageExt,
        interfaces::{all_interfaces, format_mac},
    },
    page::Page,
};

#[handler]
pub async fn interfaces(depot: &mut Depot, res: &mut Response) {
    let handle = depot.obtain::<rtnetlink::Handle>().unwrap();
    let ethtool = depot.obtain::<EthtoolHandle>().unwrap();
    let start = Instant::now();
    let mut ints: Vec<_> = all_interfaces(handle).await.unwrap_or_default();
    ints.sort_unstable_by(|a, b| nat_cmp(&a.if_name(), &b.if_name()));

    let kernel_port_state = match api::ports::read_kernel(handle, ethtool.clone()).await {
        Ok(state) => state,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(format!("{e}"));
            return;
        }
    };

    let end = Instant::now();

    let content = html! {
        h2 { "Physical Interfaces" }
        p { (format!("Kernel load time {:?}", end - start)) }
        p { (format!("Found {} kernel port states. First: {:#?}", kernel_port_state.len(), kernel_port_state.iter().next()))}
        @for int in ints.iter().filter(|i| i.is_physical()) {
            h3 { (int.if_name().unwrap_or_else(|| "unknown")) " " (if int.is_up() {"UP"} else {"DOWN"}) }
            p { (int.mac().map(format_mac).as_deref().unwrap_or_else(|| "unknown mac")) }
            p { (format!("Controller id {:?}", int.controller_id())) }
            // pre { (format!("{int:#?}")) }
        }
    };
    res.render(Page::new("Interfaces", content));
}
