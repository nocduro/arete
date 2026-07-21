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
        }
    }

    pub fn empty_header(title: &str, body: Markup) -> Self {
        Page {
            title: title.to_string(),
            head_extra: None,
            header: html! {},
            main: body,
        }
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
