//! Ed25519 public keys that may sign images.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use snafu::prelude::*;

include!(concat!(env!("OUT_DIR"), "/release_keys.rs"));

/// The DER prefix of an Ed25519 SubjectPublicKeyInfo; the 32-byte key
/// follows it.
pub(crate) const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// A public key that may sign images, with its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    /// The first 16 hex digits of the sha256 of the key's DER form, as
    /// `just release-key` names it.
    pub id: String,
    key: [u8; 32],
}

impl TrustedKey {
    /// Parse an Ed25519 public key in PEM, as `openssl pkey -pubout`
    /// writes it.
    pub fn from_pem(pem: &str) -> Result<Self, KeyError> {
        ensure!(pem.contains("-----BEGIN PUBLIC KEY-----"), NotPemSnafu);
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let der = STANDARD.decode(body.trim()).context(Base64Snafu)?;
        ensure!(
            der.len() == ED25519_SPKI_PREFIX.len() + 32 && der.starts_with(&ED25519_SPKI_PREFIX),
            NotEd25519Snafu
        );
        let digest = Sha256::digest(&der);
        let id = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        let mut key = [0; 32];
        key.copy_from_slice(&der[ED25519_SPKI_PREFIX.len()..]);
        Ok(Self { id, key })
    }

    /// Check `signature` over `message`.
    pub fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, &self.key)
            .verify(message, signature)
            .is_ok()
    }
}

/// Return the keys built into this image: `keys/release-*.pub` in the
/// repo at build time.
pub fn built_in() -> Vec<TrustedKey> {
    RELEASE_KEYS
        .iter()
        .map(|(name, pem)| {
            TrustedKey::from_pem(pem).unwrap_or_else(|e| panic!("built-in key {name}: {e}"))
        })
        .collect()
}

#[derive(Debug, Snafu)]
pub enum KeyError {
    #[snafu(display("not a PEM public key"))]
    NotPem,
    #[snafu(display("PEM body is not base64: {source}"))]
    Base64 { source: base64::DecodeError },
    #[snafu(display("not an Ed25519 public key"))]
    NotEd25519,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A built-in key's file name carries its id, so `manifest.sig`
    /// lines can be matched to it.
    #[test]
    fn built_in_keys_parse_and_match_their_file_names() {
        assert!(!RELEASE_KEYS.is_empty());
        for (name, pem) in RELEASE_KEYS {
            let key = TrustedKey::from_pem(pem).unwrap();
            assert_eq!(*name, format!("release-{}.pub", key.id));
        }
    }

    #[test]
    fn rejects_a_key_that_is_not_ed25519() {
        // An X25519 key: same length, different algorithm.
        let pem = "-----BEGIN PUBLIC KEY-----\n\
                   MCowBQYDK2VuAyEAOf8gbEkSalPnGV33EJhafmAkBswzx7EZAADmgyC7c7o=\n\
                   -----END PUBLIC KEY-----\n";
        assert!(matches!(
            TrustedKey::from_pem(pem),
            Err(KeyError::NotEd25519)
        ));
    }
}
