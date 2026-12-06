use maud::{DOCTYPE, Markup, html};
use salvo::{
    Response, Scribe,
    http::header::{self, HeaderValue},
};

pub struct Page {
    pub title: String,
    pub head_extra: Option<Markup>,
    pub header: Markup,
    pub main: Markup,
    /// Site-wide banner slot between header and main — the pending
    /// commit-confirmation notice. The wrapper div always renders so
    /// htmx can repopulate it on `pendingChanged` without a reload.
    pub banner: Markup,
    // footer: Markup
}

impl Page {
    pub fn render_string(&self) -> String {
        html! {
            (DOCTYPE)
            html lang="en" {
                head {
                    meta charset="utf-8";
                    title { (self.title) }
                    link rel="icon" type="image/png" href="/static/favicon.png";
                    link rel="stylesheet" href="/static/pico.jade.min.css";
                    script src="/static/htmx.min.js" {}
                    script src="/static/sse.min.js" {}
                    script src="/static/toast.js" {}
                    style {"
                        :root {
                            --pico-font-size: 18px;
                            --pico-line-height: 1.3;
                        }
                        #toast {
                              position: fixed;
                              bottom: 1rem;
                              right: 1rem;
                              z-index: 999;
                              display: flex;
                              flex-direction: column-reverse;
                        }
                        .htmx-indicator { display: none; }
                        .htmx-request { position: relative; }
                        .htmx-request .htmx-indicator {
                          display: inline-block;
                          position: absolute;
                          top: 50%;
                          left: 50%;
                          transform: translate(-50%, -50%);
                        }
                        .htmx-request .htmx-label { visibility: hidden; }

                        /* Pico tooltips are nowrap+ellipsis; ours are sentences. */
                        [data-tooltip]::before {
                            white-space: normal;
                            width: max-content;
                            max-width: min(22rem, 80vw);
                        }

                        @keyframes fan-spin { to { transform: rotate(360deg); } }
                        .fan-spin { animation: fan-spin 1.2s linear infinite; }
                        @media (prefers-reduced-motion: reduce) {
                            .fan-spin { animation: none; }
                        }
                        "
                    }
                    @if let Some(extra) = &self.head_extra {
                        (extra)
                    }
                }
                body {
                    (self.header)
                    div id="commit-banner" .container hx-get="/commit/banner"
                        hx-trigger="pendingChanged from:body" hx-swap="innerHTML" {
                        (self.banner)
                    }
                    main.container {(self.main)}
                    div id="toast" {}
                }
            }
        }
        .into_string()
    }

    pub fn new(title: &str, body: Markup) -> Self {
        let header = html! {
            header.container {
                nav {
                    a href="/" style="text-decoration: none" {
                        h1 { "ARETE" }
                    }
                    ul {
                        li {a href="/logout" { "Logout" }}
                    }
                }
            }
        };

        Page {
            title: title.to_string(),
            head_extra: None,
            header,
            main: body,
            banner: html! {},
        }
    }

    pub fn empty_header(title: &str, body: Markup) -> Self {
        Page {
            title: title.to_string(),
            head_extra: None,
            header: html! {},
            main: body,
            banner: html! {},
        }
    }

    /// Fill the banner slot — every authenticated page passes the
    /// pending-confirmation banner through here.
    pub fn with_banner(mut self, banner: Markup) -> Self {
        self.banner = banner;
        self
    }
}

impl Scribe for Page {
    fn render(self, res: &mut Response) {
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        let _ = res.write_body(self.render_string());
    }
}

/// Set the HX-Trigger response header from a JSON value, escaping
/// everything but printable ASCII as \uXXXX. Browsers decode header
/// bytes as Latin-1, so raw UTF-8 in the value (an em dash in a toast)
/// arrives as mojibake, and a header value cannot hold DEL at all.
pub fn hx_trigger(res: &mut Response, json: &serde_json::Value) {
    let mut out = String::new();
    for c in json.to_string().chars() {
        if c.is_ascii_graphic() || c == ' ' {
            out.push(c);
        } else {
            // Escapes are only valid inside JSON string literals, and
            // that is the only place serialization puts non-ASCII.
            let mut buf = [0u16; 2];
            for unit in c.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    if let Ok(value) = out.parse() {
        res.headers_mut().insert("HX-Trigger", value);
    }
}

/// A bare HTML fragment (no `<html>`/`<head>`/`<body>` wrapper) for htmx partial responses.
pub struct Fragment(pub Markup);

impl Scribe for Fragment {
    fn render(self, res: &mut Response) {
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        let _ = res.write_body(self.0.into_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins the header escaping: printable ASCII on the wire, and the
    /// text — em dash, astral plane, DEL and all — round-trips through
    /// JSON.
    #[test]
    fn hx_trigger_header_is_ascii_and_round_trips() {
        let mut res = Response::new();
        let message = "applied — ok 🚀 \u{7f}";
        let json = serde_json::json!({ "showToast": { "message": message } });
        hx_trigger(&mut res, &json);

        let value = res.headers().get("HX-Trigger").unwrap();
        assert!(
            value
                .as_bytes()
                .iter()
                .all(|b| b.is_ascii_graphic() || *b == b' ')
        );
        let parsed: serde_json::Value = serde_json::from_str(value.to_str().unwrap()).unwrap();
        assert_eq!(parsed["showToast"]["message"], message);
    }
}
