use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::unfold;
use rcgen::{CertificateParams, DnType, KeyPair};
use rtnetlink::MulticastGroup;
use rtnetlink::packet_core::NetlinkPayload;
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::address::AddressAttribute;
use salvo::conn::rustls::{Keycert, RustlsConfig};
use snafu::prelude::*;
use tokio::sync::mpsc;

use crate::config::daemon::{DaemonConfig, SharedState};

struct CertPaths {
    dir: PathBuf,
    self_signed_cert: PathBuf,
    self_signed_key: PathBuf,
    self_signed_sans: PathBuf,
    acme_cert: PathBuf,
    acme_key: PathBuf,
}

impl CertPaths {
    fn new(dir: &str) -> Self {
        let dir = PathBuf::from(dir);
        Self {
            self_signed_cert: dir.join("self-signed-cert.pem"),
            self_signed_key: dir.join("self-signed-key.pem"),
            self_signed_sans: dir.join("self-signed-sans.txt"),
            acme_cert: dir.join("acme-cert.pem"),
            acme_key: dir.join("acme-key.pem"),
            dir,
        }
    }
}

#[derive(Debug, Snafu)]
pub enum TlsError {
    #[snafu(display("Failed to create certs directory"))]
    CreateDir { source: std::io::Error },
    #[snafu(display("Failed to write {path}"))]
    WriteFile {
        source: std::io::Error,
        path: String,
    },
    #[snafu(display("Failed to generate self-signed cert"))]
    Generate { source: rcgen::Error },
}

fn load_pem_pair(cert_path: &Path, key_path: &Path) -> Option<(String, String)> {
    let cert = fs::read_to_string(cert_path).ok()?;
    let key = fs::read_to_string(key_path).ok()?;
    Some((cert, key))
}

fn save_pem_pair(
    dir: &Path,
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), TlsError> {
    fs::create_dir_all(dir).context(CreateDirSnafu)?;
    fs::write(cert_path, cert_pem).context(WriteFileSnafu {
        path: cert_path.display().to_string(),
    })?;
    fs::write(key_path, key_pem).context(WriteFileSnafu {
        path: key_path.display().to_string(),
    })?;
    Ok(())
}

/// Build a RustlsConfig with self-signed as fallback and optional ACME cert for SNI.
fn build_config(
    self_signed: (String, String),
    acme: Option<(String, String, String)>,
) -> RustlsConfig {
    let fallback = Keycert::new().cert(self_signed.0).key(self_signed.1);
    let config = RustlsConfig::new(fallback);
    match acme {
        Some((domain, cert, key)) => {
            let keycert = Keycert::new().cert(cert).key(key);
            config.keycert(domain, keycert)
        }
        None => config,
    }
}

/// Query all current IP addresses on the system via netlink.
async fn get_current_ips(handle: &rtnetlink::Handle) -> BTreeSet<IpAddr> {
    use futures_util::TryStreamExt;
    let mut addrs = handle.address().get().execute();
    let mut ips = BTreeSet::new();
    while let Ok(Some(msg)) = addrs.try_next().await {
        for attr in &msg.attributes {
            if let AddressAttribute::Address(ip) = attr {
                if !ip.is_loopback() {
                    tracing::debug!(?ip, "management IP");
                    ips.insert(*ip);
                }
            }
        }
    }
    ips
}

/// Build the SANs list from config + current IPs.
fn build_sans(cfg: &DaemonConfig, ips: &BTreeSet<IpAddr>) -> BTreeSet<String> {
    let mut sans = BTreeSet::new();
    sans.insert(cfg.domain.clone());
    sans.insert("localhost".to_string());
    for s in &cfg.sans {
        sans.insert(s.clone());
    }
    for ip in ips {
        sans.insert(ip.to_string());
    }
    sans
}

/// Load the SANs that were used to generate the current self-signed cert.
fn load_saved_sans(paths: &CertPaths) -> BTreeSet<String> {
    fs::read_to_string(&paths.self_signed_sans)
        .map(|s| s.lines().map(String::from).collect())
        .unwrap_or_default()
}

/// Save the SANs alongside the cert so we can skip regeneration next time.
fn save_sans(paths: &CertPaths, sans: &BTreeSet<String>) -> Result<(), TlsError> {
    let text: Vec<&str> = sans.iter().map(|s| s.as_str()).collect();
    fs::write(&paths.self_signed_sans, text.join("\n")).context(WriteFileSnafu {
        path: paths.self_signed_sans.display().to_string(),
    })
}

/// Generate a new self-signed cert covering the config's domain/SANs plus
/// the given IPs, save it to disk, and return a full RustlsConfig
/// (with ACME cert layered on if present).
///
/// If the existing cert already covers the same SANs, it is reused.
fn refresh_self_signed(
    cfg: &DaemonConfig,
    ips: &BTreeSet<IpAddr>,
) -> Result<RustlsConfig, TlsError> {
    let paths = CertPaths::new(&cfg.certs_dir);
    let sans = build_sans(cfg, ips);

    // Check if existing cert already covers these SANs
    if sans == load_saved_sans(&paths) {
        if let Some(pair) = load_pem_pair(&paths.self_signed_cert, &paths.self_signed_key) {
            tracing::info!("Self-signed cert still valid, reusing");
            let acme = load_pem_pair(&paths.acme_cert, &paths.acme_key)
                .map(|(cert, key)| (cfg.domain.clone(), cert, key));
            return Ok(build_config(pair, acme));
        }
    }

    let sans_vec: Vec<String> = sans.iter().cloned().collect();
    tracing::info!("Generating self-signed cert for {:?}", sans_vec);
    let mut params = CertificateParams::new(sans_vec).context(GenerateSnafu)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "Arete NOS");
    let key = KeyPair::generate().context(GenerateSnafu)?;
    let cert = params.self_signed(&key).context(GenerateSnafu)?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    save_pem_pair(
        &paths.dir,
        &paths.self_signed_cert,
        &paths.self_signed_key,
        &cert_pem,
        &key_pem,
    )?;
    save_sans(&paths, &sans)?;

    let acme = load_pem_pair(&paths.acme_cert, &paths.acme_key)
        .map(|(cert, key)| (cfg.domain.clone(), cert, key));

    Ok(build_config((cert_pem, key_pem), acme))
}

pub async fn init_tls(
    cfg: &DaemonConfig,
    netlink: rtnetlink::Handle,
) -> Result<
    (
        impl futures_util::Stream<Item = RustlsConfig> + use<>,
        mpsc::Sender<RustlsConfig>,
    ),
    TlsError,
> {
    let (tx, rx) = mpsc::channel::<RustlsConfig>(2);

    let current_ips = get_current_ips(&netlink).await;
    let tls_config = refresh_self_signed(cfg, &current_ips)?;

    tx.send(tls_config)
        .await
        .expect("Failed to send initial TLS config");

    let stream = unfold(rx, |mut rx| async move {
        let tls_config = rx.recv().await?;
        Some((tls_config, rx))
    });

    Ok((stream, tx))
}

/// Watch for IP address changes and regenerate the self-signed cert.
/// Only needed when listening on [::] or 0.0.0.0 (wildcard).
pub async fn watch_addresses(state: SharedState, tls_tx: mpsc::Sender<RustlsConfig>) {
    let (conn, handle, mut messages) = match rtnetlink::new_multicast_connection(&[
        MulticastGroup::Ipv4Ifaddr,
        MulticastGroup::Ipv6Ifaddr,
    ]) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Failed to open netlink multicast connection: {e}");
            return;
        }
    };
    tokio::spawn(conn);

    let mut known_ips = get_current_ips(&handle).await;

    loop {
        // Wait for an address event
        let Some((message, _addr)) = messages.next().await else {
            break;
        };
        match &message.payload {
            NetlinkPayload::InnerMessage(
                RouteNetlinkMessage::NewAddress(_) | RouteNetlinkMessage::DelAddress(_),
            ) => {}
            _ => continue,
        }

        // Debounce: drain any further events arriving within 2 seconds.
        // An interface coming up often produces several events in quick
        // succession (IPv4, link-local IPv6, SLAAC, DHCPv6).
        loop {
            match tokio::time::timeout(Duration::from_secs(2), messages.next()).await {
                Ok(Some((msg, _))) => match &msg.payload {
                    NetlinkPayload::InnerMessage(
                        RouteNetlinkMessage::NewAddress(_) | RouteNetlinkMessage::DelAddress(_),
                    ) => continue,
                    _ => continue,
                },
                Ok(None) => return, // channel closed
                Err(_) => break,    // timeout — no more events, proceed
            }
        }

        let new_ips = get_current_ips(&handle).await;
        if new_ips == known_ips {
            continue;
        }

        tracing::info!("IP addresses changed, regenerating self-signed cert");
        known_ips = new_ips;

        let tls_config = match refresh_self_signed(&state.load().config, &known_ips) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("Failed to regenerate self-signed cert: {e}");
                continue;
            }
        };

        if tls_tx.send(tls_config).await.is_err() {
            tracing::error!("TLS config channel closed, stopping address watcher");
            break;
        }
    }
}
