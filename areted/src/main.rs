use std::sync::Arc;

use rust_embed::RustEmbed;
use salvo::http::{HeaderValue, header};
use salvo::prelude::*;
use salvo::serve_static::{EmbeddedFileExt, StaticEmbed};
use salvo_compression::{Compression, CompressionLevel};

use areted::auth::{self, AuthGuard};
use areted::config::{self, Config, ConfigStore};
use areted::state::{self, ConfigReader, InjectState, SharedSwitch, Switch};
use areted::{hwmon, mdns, pages, stats, tcp, tls};

/// The daemon runs with /etc/areted as its working directory; the
/// whole config lives in this one file.
const CONFIG_PATH: &str = "config.json";

#[derive(RustEmbed)]
#[folder = "static"]
struct Static;

/// HTTP -> HTTPS redirect handler.
///
/// Prefers the request's own Host header (port stripped), so the
/// redirect works however the box was reached — by IP, by
/// `<hostname>.local`, or by any DNS name — instead of bouncing every
/// client to one configured name it may not be able to resolve. The
/// configured web identity is only the fallback for clients that sent
/// no Host header at all.
struct HttpsRedirect {
    state: ConfigReader,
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
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(strip_port)
            .filter(|h| !h.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.state.load().system.fqdn());
        let url = if self.https_port == 443 {
            format!("https://{host}{path}{query}")
        } else {
            format!("https://{host}:{}{path}{query}", self.https_port)
        };
        res.render(Redirect::permanent(url));
        ctrl.skip_rest();
    }
}

/// The host of a Host header value, port stripped: "sw1.local:8080" →
/// "sw1.local", "[::1]:443" → "[::1]". A colon that isn't a trailing
/// port (an unbracketed IPv6 literal) is left alone rather than
/// truncated at the wrong place.
fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        return match host.find(']') {
            Some(i) => &host[..=i],
            None => host,
        };
    }
    match host.rsplit_once(':') {
        Some((h, port))
            if !h.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => host,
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

    // Resolved against the cwd once, at startup. The operator reading a
    // failure here is on a serial console, and "config.json not found"
    // doesn't say where to look; it also keeps every later path
    // operation — notably the post-rename directory fsync in save() —
    // independent of the process working directory.
    let config_path = std::env::current_dir()
        .map(|d| d.join(CONFIG_PATH))
        .unwrap_or_else(|_| CONFIG_PATH.into());
    let config = Config::load(&config_path)
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("no config file at {}", config_path.display()));
    // Bootstrap fields are consumed here, once, and nowhere else — the
    // section is immutable while the daemon runs (commit refuses edits
    // to it), so copying them out cannot go stale.
    let boot = &config.bootstrap;
    let listen = boot.listen.clone();
    let https_port = boot.https_port;
    let http_port = boot.http_port;
    let mdns_enabled = boot.mdns;
    let mdns_iface = boot.mdns_iface.clone();
    let manage_dataplane = boot.manage_dataplane;
    let manage_sensors = boot.manage_sensors;

    let tls_config = tls::init_tls(&config).expect("Failed to initialize TLS");

    // The store owns the write half of the snapshot and publishes on
    // every commit, so what handlers read can never drift from what the
    // box is driven to. The session key lives outside the snapshot: it
    // never changes after startup, so republishing config can't
    // accidentally rotate it.
    let (publisher, state) = state::config_channel(config.clone());
    let (pending_publisher, pending) = state::pending_channel();
    let session_key = Arc::new(auth::HmacKey::generate());
    let mut store = ConfigStore::new(config, &config_path, publisher, pending_publisher);

    let mut kernel =
        state::KernelApply::new(netlink_arena::SwitchManager::new().expect("netlink init"));
    // Converge the box to the running config. A config that manages
    // nothing converges trivially, so this is safe to run unconditionally.
    if let Err(e) = store.reapply(&mut kernel) {
        tracing::error!("startup apply failed: {e}");
    }
    if !manage_dataplane {
        tracing::info!("manage_dataplane disabled; kernel network state will not be touched");
    }

    let model = config::device_map::SwitchModel::detect();
    if manage_sensors {
        hwmon::ensure_platform_sensors(model);
    } else {
        tracing::info!("manage_sensors disabled; not instantiating platform i2c sensors");
    }
    let switch: SharedSwitch = Arc::new(tokio::sync::Mutex::new(Switch {
        kernel,
        store,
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

    // mDNS responder: makes https://<hostname>.local work
    if mdns_enabled {
        tokio::spawn(mdns::run(mdns_iface, https_port, state.clone()));
    }

    let redirect_state = state.clone();
    let inject = InjectState {
        state,
        session_key,
        switch,
        sample,
        pending,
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
        .push(Router::with_path("interfaces/edit/{name}").put(pages::interfaces::edit_interface))
        .push(Router::with_path("system/panel").get(pages::system_visualization::panel))
        .push(Router::with_path("routes").get(pages::routes::html))
        .push(
            Router::with_path("settings")
                .get(pages::settings::settings)
                .put(pages::settings::edit)
                .push(Router::with_path("management").put(pages::settings::edit_management)),
        )
        .push(Router::with_path("stats").get(pages::stats::stats))
        .push(Router::with_path("stats/stream").get(pages::stats::stream))
        .push(Router::with_path("debug").get(pages::debug::html))
        .push(Router::with_path("debug/reconcile_all").post(pages::debug::reconcile_all))
        .push(Router::with_path("commit/banner").get(pages::confirm::banner))
        .push(Router::with_path("commit/confirm").post(pages::confirm::confirm))
        .push(Router::with_path("commit/cancel").post(pages::confirm::cancel))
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
    let redirect = HttpsRedirect {
        state: redirect_state,
        https_port,
    };
    let http_router = Router::with_path("{**rest}").goal(redirect);
    let http_acceptor = tcp::NoDelayTcpListener::new(http_addr).bind().await;

    tokio::join!(
        Server::new(https_acceptor).serve(router),
        Server::new(http_acceptor).serve(http_router),
    );
}

#[cfg(test)]
mod tests {
    use super::strip_port;

    /// The redirect echoes the client's own Host back at it, so a
    /// mangled strip would bounce the operator to a name that doesn't
    /// resolve — the bracketed-IPv6 case is the one a naive rsplit(':')
    /// gets wrong.
    #[test]
    fn strip_port_handles_every_host_shape() {
        assert_eq!(strip_port("sw1.local"), "sw1.local");
        assert_eq!(strip_port("sw1.local:8080"), "sw1.local");
        assert_eq!(strip_port("192.0.2.1:80"), "192.0.2.1");
        assert_eq!(strip_port("[fe80::1]:8443"), "[fe80::1]");
        assert_eq!(strip_port("[fe80::1]"), "[fe80::1]");
        // Not trailing ports: leave the value alone rather than truncate.
        assert_eq!(strip_port("fe80::1"), "fe80::1");
        assert_eq!(strip_port("sw1.local:"), "sw1.local:");
    }
}
