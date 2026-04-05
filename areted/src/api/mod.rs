use salvo::prelude::*;

pub mod bridge;
mod ethtool_ext;
pub mod htmx_ports;
pub mod interfaces;
mod link_ext;
pub mod ports;
pub mod routes;

pub use ethtool_ext::EthToolMessageExt;
pub use link_ext::LinkMessageExt;

/// What response format the client want
pub enum Format {
    Json,
    Html,
}

impl Format {
    pub fn from_request(req: &Request) -> Self {
        if req
            .headers()
            .get("Accept")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("application/json"))
        {
            Format::Json
        } else {
            Format::Html
        }
    }
}

/// Send a success toast via HX-Trigger header
pub fn hx_toast(res: &mut Response, message: &str, level: &str) {
    let val = format!(r#"{{"showToast":{{"message":"{message}","level":"{level}"}}}}"#);
    res.headers_mut().insert("HX-Trigger", val.parse().unwrap());
}
