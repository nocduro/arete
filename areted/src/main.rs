use std::sync::Arc;

use arc_swap::ArcSwap;
use auth::AuthGuard;
use config::{AppState, Config, InjectState};
use rust_embed::RustEmbed;
use salvo::compression::{Compression, CompressionLevel};
use salvo::prelude::*;
use salvo::serve_static::{EmbeddedFileExt, StaticEmbed};

mod auth;
mod config;
mod fragments;
mod page;
mod pages;
mod tls;

#[derive(RustEmbed)]
#[folder = "static"]
struct Static;

/// HTTP -> HTTPS redirect handler
struct HttpsRedirect {
    domain: String,
    https_port: u16,
}

#[handler]
impl HttpsRedirect {
    async fn handle(&self, req: &mut Request, res: &mut Response, ctrl: &mut FlowCtrl) {
        let path = req.uri().path();
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let url = if self.https_port == 443 {
            format!("https://{}{path}{query}", self.domain)
        } else {
            format!("https://{}:{}{path}{query}", self.domain, self.https_port)
        };
        res.render(Redirect::permanent(url));
        ctrl.skip_rest();
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().init();

    let cfg = Config::load("config.json").expect("Failed to load config.json");
    let domain = cfg.domain.clone();
    let listen = cfg.listen.clone();
    let https_port = cfg.https_port;
    let http_port = cfg.http_port;
    let mut sans = vec![domain.clone(), "localhost".to_string()];
    sans.extend(cfg.sans.iter().cloned());

    let state = Arc::new(ArcSwap::from_pointee(AppState::new(cfg)));
    let inject = InjectState { state };
    let (tls_stream, _tls_tx) = tls::init_tls(domain.clone(), sans).await;

    let compression = Compression::new()
        .disable_all()
        .enable_brotli(CompressionLevel::Default)
        .enable_gzip(CompressionLevel::Default)
        .force_priority(true)
        .min_length(256);

    let public = Router::new()
        .push(
            Router::with_path("login")
                .get(pages::login::login_page)
                .post(pages::login::login_submit)
                .push(Router::with_path("debug").post(pages::login::login_debug)),
        )
        .push(Router::with_path("static/{*path}").get(StaticEmbed::<Static>::new()))
        .push(
            Router::with_path("favicon.ico")
                .get(Static::get("favicon.png").unwrap().into_handler()),
        );

    let protected = Router::new()
        .hoop(AuthGuard)
        .get(pages::index::index)
        .push(Router::with_path("htmx").get(pages::htmx::htmx))
        .push(Router::with_path("logout").get(pages::login::logout));

    let router = Router::new()
        .hoop(compression)
        .hoop(inject)
        .push(public)
        .push(protected);

    // HTTPS server
    let https_addr = format!("{listen}:{https_port}");
    let https_acceptor = TcpListener::new(https_addr).rustls(tls_stream).bind().await;

    // HTTP redirect server
    let http_addr = format!("{listen}:{http_port}");
    let redirect = HttpsRedirect { domain, https_port };
    let http_router = Router::with_path("{**rest}").goal(redirect);
    let http_acceptor = TcpListener::new(http_addr).bind().await;

    tokio::join!(
        Server::new(https_acceptor).serve(router),
        Server::new(http_acceptor).serve(http_router),
    );
}
