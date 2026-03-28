use std::fs;

use futures_util::stream::unfold;
use rcgen::generate_simple_self_signed;
use salvo::conn::rustls::{Keycert, RustlsConfig};
use snafu::prelude::*;
use tokio::sync::mpsc;

const CERTS_DIR: &str = "certs";
const SELF_SIGNED_CERT: &str = "certs/self-signed-cert.pem";
const SELF_SIGNED_KEY: &str = "certs/self-signed-key.pem";
const ACME_CERT: &str = "certs/acme-cert.pem";
const ACME_KEY: &str = "certs/acme-key.pem";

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

fn load_pem_pair(cert_path: &str, key_path: &str) -> Option<(String, String)> {
    let cert = fs::read_to_string(cert_path).ok()?;
    let key = fs::read_to_string(key_path).ok()?;
    Some((cert, key))
}

fn save_pem_pair(
    cert_path: &str,
    key_path: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), TlsError> {
    fs::create_dir_all(CERTS_DIR).context(CreateDirSnafu)?;
    fs::write(cert_path, cert_pem).context(WriteFileSnafu { path: cert_path })?;
    fs::write(key_path, key_pem).context(WriteFileSnafu { path: key_path })?;
    Ok(())
}

fn generate_self_signed(sans: Vec<String>) -> Result<(String, String), TlsError> {
    let certified = generate_simple_self_signed(sans).context(GenerateSnafu)?;
    Ok((certified.cert.pem(), certified.signing_key.serialize_pem()))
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

pub async fn init_tls(
    domain: String,
    sans: Vec<String>,
) -> Result<
    (
        impl futures_util::Stream<Item = RustlsConfig>,
        mpsc::Sender<RustlsConfig>,
    ),
    TlsError,
> {
    let (tx, rx) = mpsc::channel::<RustlsConfig>(2);

    // Always ensure we have a self-signed cert
    let self_signed = match load_pem_pair(SELF_SIGNED_CERT, SELF_SIGNED_KEY) {
        Some(pair) => {
            tracing::info!("Loaded self-signed cert from {CERTS_DIR}/");
            pair
        }
        None => {
            tracing::info!("Generating self-signed cert for {:?}", sans);
            let pair = generate_self_signed(sans)?;
            save_pem_pair(SELF_SIGNED_CERT, SELF_SIGNED_KEY, &pair.0, &pair.1)?;
            pair
        }
    };

    // Check for existing ACME cert
    let acme = load_pem_pair(ACME_CERT, ACME_KEY).map(|pair| {
        tracing::info!("Loaded ACME cert from {CERTS_DIR}/");
        pair
    });

    let config = build_config(self_signed, acme.map(|(cert, key)| (domain, cert, key)));
    tx.send(config)
        .await
        .expect("Failed to send initial TLS config");

    let stream = unfold(rx, |mut rx| async move {
        let config = rx.recv().await?;
        Some((config, rx))
    });

    Ok((stream, tx))
}
