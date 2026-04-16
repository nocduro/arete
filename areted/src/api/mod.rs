use salvo::prelude::*;

pub mod bridge;
pub mod ports;

/// Send a success toast via HX-Trigger header
#[allow(unused)]
pub fn hx_toast(res: &mut Response, message: &str, level: &str) {
    let val = format!(r#"{{"showToast":{{"message":"{message}","level":"{level}"}}}}"#);
    res.headers_mut().insert("HX-Trigger", val.parse().unwrap());
}
