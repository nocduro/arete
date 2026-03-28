use maud::html;
use salvo::{Response, handler};

use crate::page::Page;

#[handler]
pub async fn index(res: &mut Response) {
    let body = html! {
        h1 { "Ports:" }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        p { "Hello, this is my text in a <p> element." }
        a href="/htmx" { "htmx tests" }
    };

    let page = Page::new("maud title", body);
    res.render(page);
}
