use std::sync::Arc;

use rust_embed::RustEmbed;
use salvo::http::{HeaderValue, header};
use salvo::prelude::*;
use salvo::serve_static::{EmbeddedFileExt, StaticEmbed};
use salvo_compression::{Compression, CompressionLevel};

use areted::auth::{self, AuthGuard};
use areted::config::{self, Config, ConfigStore};
use areted::state::{self, ConfigReader, InjectState, SharedSwitch, Switch};
use areted::{boot_time, hwmon, mdns, pages, tcp, telemetry, tls};

/// The daemon runs with /mnt/config/areted, on the config partition, as
/// its working directory; the whole config lives in this one file.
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
        // Refuse a Host that makes no valid URL.
        match https_redirect(&host, self.https_port, path, &query) {
            Some(redirect) => res.render(redirect),
            None => {
                res.status_code(StatusCode::BAD_REQUEST);
            }
        }
        ctrl.skip_rest();
    }
}

/// Build the redirect to the same path and query on the HTTPS port.
/// Returns `None` if `host` does not make a valid URL.
fn https_redirect(host: &str, https_port: u16, path: &str, query: &str) -> Option<Redirect> {
    let url = if https_port == 443 {
        format!("https://{host}{path}{query}")
    } else {
        format!("https://{host}:{https_port}{path}{query}")
    };
    Redirect::with_status_code(StatusCode::PERMANENT_REDIRECT, url).ok()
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

/// The Content-Security-Policy of every HTTPS response: everything
/// comes from the daemon itself. Inline scripts and styles stay allowed
/// because the pages use them; `data:` images are Pico's icons.
const CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; \
    style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; \
    base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// Set the browser hardening headers.
#[handler]
async fn security_headers(res: &mut Response) {
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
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

    // The session key lives outside the config snapshot on purpose —
    // see the state module doc.
    let (publisher, state) = state::config_channel(config.clone());
    let (pending_publisher, pending) = state::pending_channel();
    let session_key = Arc::new(auth::HmacKey::generate());
    let mut store = ConfigStore::new(config, &config_path, publisher, pending_publisher);

    let mut kernel = state::KernelApply::new(netlink_arena::Netlink::new().expect("netlink init"));
    // Converge the box to the running config. A config that manages
    // nothing converges trivially, so this is safe to run unconditionally.
    match store.reapply(&mut kernel) {
        Ok(_) if manage_dataplane => boot_time::mark("dataplane-applied"),
        Ok(_) => {}
        Err(e) => tracing::error!("startup apply failed: {e}"),
    }
    if manage_dataplane {
        boot_time::mark_first_port_up();
    } else {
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

    // Telemetry samplers: one thread per source with its own netlink
    // sockets. They park while nothing subscribes.
    let telemetry = telemetry::start(model).expect("telemetry netlink sockets");

    // mDNS responder: makes https://<hostname>.local work
    if mdns_enabled {
        tokio::spawn(mdns::run(mdns_iface, https_port, state.clone()));
    }

    let redirect_state = state.clone();
    let inject = InjectState {
        state,
        session_key,
        login_limiter: Arc::new(auth::LoginLimiter::new()),
        switch,
        telemetry,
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
        .push(Router::with_path("system/panel/stream").get(pages::system_visualization::stream))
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
        .hoop(security_headers)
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
    use super::{https_redirect, strip_port};

    #[test]
    fn https_redirect_refuses_a_host_that_makes_no_url() {
        assert!(https_redirect("sw1.local", 443, "/x", "?a=1").is_some());
        assert!(https_redirect("[fe80::1]", 8443, "/", "").is_some());
        for host in ["a b", "a<b", "a\"b", "[::1"] {
            assert!(https_redirect(host, 443, "/", "").is_none(), "{host:?}");
        }
    }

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
