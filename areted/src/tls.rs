use std::fs;
use std::path::{Path, PathBuf};

use rcgen::{CertificateParams, DnType, KeyPair};
use salvo::conn::rustls::{Keycert, RustlsConfig};
use snafu::prelude::*;

use crate::config::daemon::DaemonConfig;

struct CertPaths {
    dir: PathBuf,
    self_signed_cert: PathBuf,
    self_signed_key: PathBuf,
    acme_cert: PathBuf,
    acme_key: PathBuf,
}

impl CertPaths {
    fn new(dir: &str) -> Self {
        let dir = PathBuf::from(dir);
        Self {
            self_signed_cert: dir.join("self-signed-cert.pem"),
            self_signed_key: dir.join("self-signed-key.pem"),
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

/// Build the SANs list from config: domain + localhost + any extra SANs.
fn build_sans(cfg: &DaemonConfig) -> Vec<String> {
    let mut sans = Vec::new();
    sans.push(cfg.domain.clone());
    sans.push("localhost".to_string());
    for s in &cfg.sans {
        if !sans.contains(s) {
            sans.push(s.clone());
        }
    }
    sans
}

/// Load or generate the self-signed cert, returning a ready RustlsConfig.
///
/// Reuses the existing cert on disk if present. Generates a new one covering
/// the configured domain, localhost, and any extra SANs from config.
pub fn init_tls(cfg: &DaemonConfig) -> Result<RustlsConfig, TlsError> {
    let paths = CertPaths::new(&cfg.certs_dir);

    // Try to reuse existing cert
    if let Some(pair) = load_pem_pair(&paths.self_signed_cert, &paths.self_signed_key) {
        tracing::info!("Reusing self-signed cert from {}", cfg.certs_dir);
        let acme = load_pem_pair(&paths.acme_cert, &paths.acme_key)
            .map(|(cert, key)| (cfg.domain.clone(), cert, key));
        return Ok(build_config(pair, acme));
    }

    // Generate new self-signed cert
    let sans = build_sans(cfg);
    tracing::info!("Generating self-signed cert for {:?}", sans);
    let mut params = CertificateParams::new(sans).context(GenerateSnafu)?;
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

    let acme = load_pem_pair(&paths.acme_cert, &paths.acme_key)
        .map(|(cert, key)| (cfg.domain.clone(), cert, key));

    Ok(build_config((cert_pem, key_pem), acme))
}
