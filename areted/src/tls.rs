use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rcgen::{CertificateParams, DnType, KeyPair};
use salvo::conn::rustls::{Keycert, RustlsConfig};
use snafu::prelude::*;

use crate::config::Config;
use crate::persist::atomic_write_private;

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

/// Tighten a private key to 0600. Keys written by older areted versions
/// landed at the umask default (0644), so reuse is the remediation
/// point for boxes that already have one. Only applied to the
/// self-signed key we own — the ACME pair is the operator's (or a
/// renewal client's) file, and silently rewriting its mode every boot
/// would be a surprise.
fn restrict_to_owner(path: &Path) {
    let Ok(meta) = fs::metadata(path) else { return };
    let mut perms = meta.permissions();
    if perms.mode() & 0o077 != 0 {
        perms.set_mode(0o600);
        if let Err(e) = fs::set_permissions(path, perms) {
            tracing::warn!("could not restrict {} to owner: {e}", path.display());
        }
    }
}

fn save_pem_pair(
    dir: &Path,
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), TlsError> {
    // 0700 on create; an existing directory keeps its mode (the key
    // itself is 0600 either way).
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .context(CreateDirSnafu)?;
    // Both writes are atomic so a power cut can't leave a torn PEM that
    // parses at load and fails at serve time. The cert has nothing to
    // hide, but the 0600 that rides along is harmless: only the daemon
    // reads these.
    atomic_write_private(cert_path, cert_pem.as_bytes()).context(WriteFileSnafu {
        path: cert_path.display().to_string(),
    })?;
    atomic_write_private(key_path, key_pem.as_bytes()).context(WriteFileSnafu {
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

/// Build the SANs list: the derived web identity plus any extras.
///
/// fqdn covers the DNS name, bare hostname covers short-name access,
/// hostname.local covers mDNS, localhost covers the console. Deduped
/// (with no domain, fqdn IS the hostname) rather than special-cased.
fn build_sans(cfg: &Config) -> Vec<String> {
    let sys = &cfg.system;
    let mut sans = Vec::new();
    let identity = [
        sys.fqdn(),
        sys.hostname.clone(),
        format!("{}.local", sys.hostname),
        "localhost".to_string(),
    ];
    for s in identity
        .into_iter()
        .chain(cfg.bootstrap.sans.iter().cloned())
    {
        if !sans.contains(&s) {
            sans.push(s);
        }
    }
    sans
}

/// Load or generate the self-signed cert, returning a ready RustlsConfig.
///
/// Reuses the existing cert on disk if present. Generates a new one
/// covering the derived web identity and any extra SANs from config.
pub fn init_tls(cfg: &Config) -> Result<RustlsConfig, TlsError> {
    let paths = CertPaths::new(&cfg.bootstrap.certs_dir);

    // Try to reuse existing cert
    if let Some(pair) = load_pem_pair(&paths.self_signed_cert, &paths.self_signed_key) {
        tracing::info!("Reusing self-signed cert from {}", cfg.bootstrap.certs_dir);
        restrict_to_owner(&paths.self_signed_key);
        let acme = load_pem_pair(&paths.acme_cert, &paths.acme_key)
            .map(|(cert, key)| (cfg.system.fqdn(), cert, key));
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
        .map(|(cert, key)| (cfg.system.fqdn(), cert, key));

    Ok(build_config((cert_pem, key_pem), acme))
}
