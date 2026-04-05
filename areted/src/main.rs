use std::sync::Arc;

use arc_swap::ArcSwap;
use auth::AuthGuard;
use config::daemon::{AppState, DaemonConfig, InjectState};
use rust_embed::RustEmbed;
use salvo::http::{HeaderValue, header};
use salvo::prelude::*;
use salvo::serve_static::{EmbeddedFileExt, StaticEmbed};
use salvo_compression::{Compression, CompressionLevel};

mod api;
mod auth;
mod config;
mod fragments;
mod page;
mod pages;
mod tcp;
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

#[handler]
async fn no_cache(res: &mut Response) {
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, max-age=0"),
    );
}

#[tokio::main]
async fn main() {
    let timer = tracing_subscriber::fmt::time::LocalTime::new(time::macros::format_description!(
        "[hour]:[minute]"
    ));
    tracing_subscriber::fmt().with_timer(timer).init();

    let cfg = DaemonConfig::load("config.json").expect("Failed to load config.json");
    let domain = cfg.domain.clone();
    let listen = cfg.listen.clone();
    let https_port = cfg.https_port;
    let http_port = cfg.http_port;

    let (netlink_conn, netlink_handle, _) =
        rtnetlink::new_connection().expect("Failed to open netlink socket");
    tokio::spawn(netlink_conn);

    let (ethtool_conn, ethtool_handle, _) =
        ethtool::new_connection().expect("Failed to open ethtool scoket");
    tokio::spawn(ethtool_conn);

    // Generate or load self signed certs and return a channel that lets us
    // send new certs to salvo when running
    let (tls_stream, tls_tx) = tls::init_tls(&cfg, netlink_handle.clone())
        .await
        .expect("Failed to initialize TLS");

    let state = Arc::new(ArcSwap::from_pointee(AppState::new(cfg)));
    let inject = InjectState {
        state,
        netlink: netlink_handle,
        ethtool: ethtool_handle,
    };

    // When listening on a wildcard address, watch for IP changes and
    // regenerate the self-signed cert so it covers the current addresses.
    let is_wildcard = listen == "[::]" || listen == "0.0.0.0";
    if is_wildcard {
        tokio::spawn(tls::watch_addresses(inject.state.clone(), tls_tx));
    }

    let compression = Compression::new()
        .disable_all()
        .enable_brotli(CompressionLevel::Precise(7))
        .force_priority(true)
        .min_length(256);

    let public = Router::new()
        .push(
            Router::with_path("login")
                .hoop(no_cache)
                .get(pages::login::login_page)
                .post(pages::login::login_submit)
                .push(Router::with_path("debug").post(pages::login::login_debug)),
        )
        .push(Router::with_path("static/{*path}").get(StaticEmbed::<Static>::new()))
        .push(
            Router::with_path("favicon.ico")
                .get(Static::get("favicon.png").unwrap().into_handler()),
        );

    let port_api = Router::with_path("api/ports")
        .get(api::htmx_ports::list_ports)
        .push(
            Router::with_path("{name}")
                .get(api::htmx_ports::get_port)
                .push(Router::with_path("enable").post(api::htmx_ports::enable_port))
                .push(Router::with_path("disable").post(api::htmx_ports::disable_port))
                .push(Router::with_path("description").put(api::htmx_ports::update_description))
                .push(
                    Router::with_path("edit-description")
                        .get(api::htmx_ports::edit_description_form),
                ),
        );

    let protected = Router::new()
        .hoop(no_cache)
        .hoop(AuthGuard)
        .get(pages::index::index)
        .push(Router::with_path("htmx").get(pages::htmx::htmx_page))
        .push(Router::with_path("interfaces").get(pages::interfaces::interfaces))
        .push(Router::with_path("routes").get(pages::routes::html))
        .push(Router::with_path("bridge").get(pages::bridge::html))
        .push(Router::with_path("bridge/reconcile").post(pages::bridge::reconcile))
        .push(Router::with_path("bridge/delete").post(pages::bridge::delete))
        .push(Router::with_path("bridge/add_port").post(pages::bridge::add_port))
        .push(Router::with_path("logout").get(pages::login::logout))
        .push(port_api);

    let router = Router::new()
        .hoop(compression)
        .hoop(inject)
        .push(public)
        .push(protected);

    // HTTPS server
    let https_addr = format!("{listen}:{https_port}");
    let https_acceptor = salvo::conn::rustls::RustlsListener::new(
        tls_stream,
        tcp::NoDelayTcpListener::new(https_addr),
    )
    .bind()
    .await;

    // HTTP redirect server
    let http_addr = format!("{listen}:{http_port}");
    let redirect = HttpsRedirect { domain, https_port };
    let http_router = Router::with_path("{**rest}").goal(redirect);
    let http_acceptor = tcp::NoDelayTcpListener::new(http_addr).bind().await;

    tokio::join!(
        Server::new(https_acceptor).serve(router),
        Server::new(http_acceptor).serve(http_router),
    );
}
