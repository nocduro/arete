use std::sync::Arc;

use arc_swap::ArcSwap;
use auth::AuthGuard;
use config::daemon::{AppState, DaemonConfig, InjectState, SharedSwitch, Switch};
use config::dataplane::Dataplane;
use rust_embed::RustEmbed;
use salvo::http::{HeaderValue, header};
use salvo::prelude::*;
use salvo::serve_static::{EmbeddedFileExt, StaticEmbed};
use salvo_compression::{Compression, CompressionLevel};

mod api;
mod auth;
mod config;
mod hwmon;
mod mdns;
mod page;
mod pages;
mod stats;
mod tcp;
mod tls;
mod util;
mod vlan;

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
    let mdns_enabled = cfg.mdns;
    let mdns_iface = cfg.mdns_iface.clone();

    let tls_config = tls::init_tls(&cfg).expect("Failed to initialize TLS");

    let mut dataplane = Dataplane::load(&cfg.dataplane_path, cfg.manage_dataplane)
        .expect("Failed to load dataplane config");
    let mut manager = netlink_arena::SwitchManager::new().expect("netlink init");
    if cfg.manage_dataplane {
        if let Err(e) = dataplane.apply(&mut manager) {
            tracing::error!("startup dataplane apply failed: {e}");
        }
    } else {
        tracing::info!("manage_dataplane disabled; kernel network state will not be touched");
    }

    let model = config::device_map::SwitchModel::detect();
    if cfg.manage_sensors {
        hwmon::ensure_platform_sensors(model);
    } else {
        tracing::info!("manage_sensors disabled; not instantiating platform i2c sensors");
    }
    let state = Arc::new(ArcSwap::from_pointee(AppState::new(cfg)));
    let switch: SharedSwitch = Arc::new(tokio::sync::Mutex::new(Switch {
        manager,
        dataplane,
        model,
    }));

    // Throughput sampler: a dedicated blocking thread with its own netlink
    // socket, broadcasting per-port rates to SSE subscribers. It parks while no
    // one is watching the stats page.
    let (broadcaster, sample) = stats::sample_channel(16);
    {
        let socket = netlink_arena::NetlinkRouteSocket::new().expect("stats netlink socket");
        std::thread::Builder::new()
            .name("stats-sampler".into())
            .spawn(move || {
                broadcaster.worker(
                    socket,
                    std::time::Duration::from_millis(500), // broadcast cadence
                    std::time::Duration::from_millis(250), // sample window
                )
            })
            .expect("spawn stats sampler");
    }

    // mDNS responder: makes https://<hostname>.local work with zero
    // infrastructure. Failure to start (no such interface on a dev
    // machine, port taken) is a warning, not fatal.
    if mdns_enabled {
        tokio::spawn(async move {
            if let Err(e) = mdns::run(mdns_iface, https_port).await {
                tracing::warn!("mdns responder disabled: {e}");
            }
        });
    }

    let inject = InjectState {
        state,
        switch,
        sample,
    };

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

    let protected = Router::new()
        .hoop(no_cache)
        .hoop(AuthGuard)
        .get(pages::index::index)
        .push(Router::with_path("interfaces").get(pages::interfaces::interfaces))
        .push(Router::with_path("interfaces/reconcile").post(pages::interfaces::reconcile))
        .push(Router::with_path("interfaces/edit/{name}").put(pages::interfaces::edit_interface))
        .push(Router::with_path("system/panel").get(pages::system_visualization::panel))
        .push(Router::with_path("routes").get(pages::routes::html))
        .push(Router::with_path("stats").get(pages::stats::stats))
        .push(Router::with_path("stats/stream").get(pages::stats::stream))
        .push(Router::with_path("bridge").get(pages::bridge::html))
        .push(Router::with_path("bridge/reconcile").post(pages::bridge::reconcile))
        .push(Router::with_path("bridge/delete").post(pages::bridge::delete))
        .push(Router::with_path("bridge/add_port").post(pages::bridge::add_port))
        .push(Router::with_path("debug").get(pages::debug::html))
        .push(Router::with_path("debug/reconcile_all").post(pages::debug::reconcile_all))
        .push(Router::with_path("logout").get(pages::login::logout));
    // Pure dev tool (renders all 16 platforms with synthetic data per
    // request); keep it out of production builds entirely.
    #[cfg(debug_assertions)]
    let protected =
        protected.push(Router::with_path("debug/panels").get(pages::debug_panels::panels));

    let router = Router::new()
        .hoop(compression)
        .hoop(inject)
        .push(public)
        .push(protected);

    // HTTPS server
    let https_addr = format!("{listen}:{https_port}");
    let https_acceptor = salvo::conn::rustls::RustlsListener::new(
        tls_config,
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
