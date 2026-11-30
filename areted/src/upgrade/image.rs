//! Read and check an installer `.bin` as data.
//!
//! The `.bin` is ONIE's sharch format, a shell script (the stub) up to a
//! line holding only `exit_marker`, then a ustar archive, followed by a
//! text trailer:
//!
//! ```text
//! arete-image format=1 product=arete arch=x86_64 build=<id> rootfs=<offset>:<size> sha256=<hex>
//! <key-id> <base64 Ed25519 signature of the arete-image line>
//! ```
//!
//! The sha256 covers every byte before the `arete-image` line, so the
//! stub and everything ONIE extracts are under the signature. There is
//! one signature line per signing key. [`verify`] reads only the trailer
//! and the hash; it never parses the archive.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use snafu::prelude::*;

use super::keys::TrustedKey;

/// The image format this build reads.
pub const FORMAT: u32 = 1;

/// How far from the end of the file the `arete-image` line may start.
const TRAILER_SEARCH: u64 = 4096;
const LINE_START: &[u8] = b"\narete-image ";

/// Whose signatures to accept.
pub enum Trust<'a> {
    /// A signature by one of these keys is required.
    Keys(&'a [TrustedKey]),
    /// Accept an unsigned image. The sha256 is still checked.
    SkipSignature,
}

/// Where the rootfs tarball lies in the file.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Location {
    pub offset: u64,
    pub size: u64,
}

/// An image that passed [`verify`].
#[derive(Debug)]
pub struct VerifiedImage {
    pub path: PathBuf,
    /// The file as it was verified, still open: staging reads it
    /// rather than opening the path again.
    pub file: File,
    pub build_id: String,
    /// The id of the key whose signature was accepted; `None` when the
    /// signature check was skipped.
    pub signed_by: Option<String>,
    pub rootfs: Location,
}

/// Check the image at `path` and return what it holds.
pub fn verify(path: &Path, trust: Trust) -> Result<VerifiedImage, ImageError> {
    let mut file = File::open(path).context(ReadSnafu { path })?;
    let len = file.metadata().context(ReadSnafu { path })?.len();
    let (body_len, line, signatures) = read_trailer(&mut file, path, len)?;
    let signed_by = match trust {
        Trust::Keys(keys) => Some(check_signature(line.as_bytes(), &signatures, keys)?),
        Trust::SkipSignature => None,
    };

    let field = |key: &str| {
        line.split(' ')
            .find_map(|f| f.strip_prefix(key)?.strip_prefix('='))
            .context(BadImageLineSnafu { line: &line })
    };
    let format: u32 = field("format")?
        .parse()
        .ok()
        .context(BadImageLineSnafu { line: &line })?;
    ensure!(format == FORMAT, UnknownFormatSnafu { format });
    let (product, arch) = (field("product")?, field("arch")?);
    ensure!(
        product == "arete" && arch == "x86_64",
        WrongImageSnafu { product, arch }
    );
    let rootfs = field("rootfs")?
        .split_once(':')
        .and_then(|(offset, size)| {
            Some(Location {
                offset: offset.parse().ok()?,
                size: size.parse().ok()?,
            })
        })
        .filter(|r| {
            r.offset
                .checked_add(r.size)
                .is_some_and(|end| end <= body_len)
        })
        .context(BadImageLineSnafu { line: &line })?;
    let build_id = field("build")?.to_string();

    file.seek(SeekFrom::Start(0)).context(ReadSnafu { path })?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut (&mut file).take(body_len), &mut hasher).context(ReadSnafu { path })?;
    ensure!(
        super::hex(&hasher.finalize()).eq_ignore_ascii_case(field("sha256")?),
        CorruptSnafu
    );

    Ok(VerifiedImage {
        path: path.to_owned(),
        file,
        build_id,
        signed_by,
        rootfs,
    })
}

/// Return the length of the signed body, the `arete-image` line and the
/// signature text after it.
fn read_trailer(
    file: &mut File,
    path: &Path,
    len: u64,
) -> Result<(u64, String, String), ImageError> {
    let start = len.saturating_sub(TRAILER_SEARCH);
    file.seek(SeekFrom::Start(start))
        .context(ReadSnafu { path })?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail).context(ReadSnafu { path })?;
    let at = tail
        .windows(LINE_START.len())
        .rposition(|w| w == LINE_START)
        .context(NoImageLineSnafu)?
        + 1;
    let text = std::str::from_utf8(&tail[at..])
        .ok()
        .context(NoImageLineSnafu)?;
    let (line, signatures) = text.split_once('\n').context(NoImageLineSnafu)?;
    Ok((start + at as u64, line.to_string(), signatures.to_string()))
}

/// Return the id of the first trusted key with a valid signature line.
/// A line that does not parse is skipped, and a bad signature by a
/// trusted key refuses the image only when no other line verifies.
fn check_signature(
    message: &[u8],
    signatures: &str,
    keys: &[TrustedKey],
) -> Result<String, ImageError> {
    let mut ids = Vec::new();
    let mut bad = None;
    for line in signatures.lines() {
        let Some((id, signature)) = line
            .split_once(' ')
            .and_then(|(id, sig)| Some((id, STANDARD.decode(sig.trim()).ok()?)))
        else {
            continue;
        };
        match keys.iter().find(|k| k.id == id) {
            Some(key) if key.verifies(message, &signature) => return Ok(id.to_string()),
            Some(_) => {
                bad.get_or_insert_with(|| id.to_string());
            }
            None => ids.push(id.to_string()),
        }
    }
    if let Some(key_id) = bad {
        return BadSignatureSnafu { key_id }.fail();
    }
    UntrustedSnafu {
        key_ids: ids.join(" "),
    }
    .fail()
}

/// Why an image was refused.
#[derive(Debug, Snafu)]
pub enum ImageError {
    #[snafu(display("failed to read {}: {source}", path.display()))]
    Read {
        source: std::io::Error,
        path: PathBuf,
    },

    #[snafu(display(
        "no arete-image line at the end of the file: incomplete download, or not an Arete installer"
    ))]
    NoImageLine,

    #[snafu(display("the arete-image line is not valid: {line:?}"))]
    BadImageLine { line: String },

    #[snafu(display(
        "image format {format} is newer than this switch reads ({FORMAT}); \
         upgrade through ONIE with arete-reinstall"
    ))]
    UnknownFormat { format: u32 },

    #[snafu(display("image is for {product}/{arch}, not arete/x86_64"))]
    WrongImage { product: String, arch: String },

    #[snafu(display(
        "not signed by a key this switch trusts (signed by: {key_ids:?}); \
         install it through ONIE, or use --dangerous-skip-signature"
    ))]
    Untrusted { key_ids: String },

    #[snafu(display("the signature by key {key_id} does not match the arete-image line"))]
    BadSignature { key_id: String },

    #[snafu(display("the image does not match its sha256: corrupt or changed"))]
    Corrupt,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    struct Signer {
        pair: Ed25519KeyPair,
        trusted: TrustedKey,
    }

    fn signer() -> Signer {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut der = crate::upgrade::keys::ED25519_SPKI_PREFIX.to_vec();
        der.extend_from_slice(pair.public_key().as_ref());
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(der)
        );
        Signer {
            pair,
            trusted: TrustedKey::from_pem(&pem).unwrap(),
        }
    }

    /// What the line's sha256 covers: a stub, a stand-in archive with
    /// the rootfs in it, and the newline before the line.
    const BODY: &[u8] = b"#!/bin/sh\nexit 0\nexit_marker\nheader ROOTFS-BYTES end blocks\n";

    fn image_line(format: u32) -> String {
        let offset = BODY.windows(6).position(|w| w == b"ROOTFS").unwrap();
        format!(
            "arete-image format={format} product=arete arch=x86_64 build=20261130-test \
             rootfs={offset}:12 sha256={}",
            crate::upgrade::hex(&Sha256::digest(BODY))
        )
    }

    fn sign(signer: &Signer, line: &str) -> String {
        let signature = signer.pair.sign(line.as_bytes());
        format!(
            "{} {}\n",
            signer.trusted.id,
            STANDARD.encode(signature.as_ref())
        )
    }

    fn bin(line: &str, signatures: &str) -> Vec<u8> {
        [BODY, line.as_bytes(), b"\n", signatures.as_bytes()].concat()
    }

    fn signed(signer: &Signer) -> Vec<u8> {
        let line = image_line(FORMAT);
        bin(&line, &sign(signer, &line))
    }

    fn check(tag: &str, data: &[u8], trust: Trust) -> Result<VerifiedImage, ImageError> {
        let path =
            std::env::temp_dir().join(format!("areted-image-{tag}-{}.bin", std::process::id()));
        std::fs::write(&path, data).unwrap();
        let result = verify(&path, trust);
        std::fs::remove_file(&path).unwrap();
        result
    }

    #[test]
    fn a_signed_image_verifies_and_locates_its_rootfs() {
        let signer = signer();
        let data = signed(&signer);
        let image = check(
            "valid",
            &data,
            Trust::Keys(std::slice::from_ref(&signer.trusted)),
        )
        .unwrap();
        assert_eq!(image.signed_by.as_deref(), Some(signer.trusted.id.as_str()));
        assert_eq!(image.build_id, "20261130-test");
        let rootfs = &data[image.rootfs.offset as usize..][..image.rootfs.size as usize];
        assert_eq!(rootfs, b"ROOTFS-BYTES");
    }

    #[test]
    fn an_image_signed_by_another_key_is_untrusted() {
        let data = signed(&signer());
        let err = check("other-key", &data, Trust::Keys(&[signer().trusted])).unwrap_err();
        assert!(matches!(err, ImageError::Untrusted { .. }), "{err}");
    }

    /// Any changed byte before the line, in the stub or the archive.
    #[test]
    fn a_changed_byte_is_refused() {
        let signer = signer();
        for at in [3, 40] {
            let mut data = signed(&signer);
            data[at] ^= 1;
            let trust = Trust::Keys(std::slice::from_ref(&signer.trusted));
            let err = check("changed", &data, trust).unwrap_err();
            assert!(matches!(err, ImageError::Corrupt), "{at}: {err}");
        }
    }

    #[test]
    fn a_changed_image_line_is_refused() {
        let signer = signer();
        let text = String::from_utf8(signed(&signer)).unwrap();
        let changed = text.replace("build=20261130-test", "build=20261130-evil");
        let err = check(
            "changed-line",
            changed.as_bytes(),
            Trust::Keys(&[signer.trusted]),
        )
        .unwrap_err();
        assert!(matches!(err, ImageError::BadSignature { .. }), "{err}");
    }

    #[test]
    fn skipping_the_signature_still_checks_the_hash() {
        let mut data = signed(&signer());
        assert!(check("unsigned", &data, Trust::SkipSignature).is_ok());
        data[40] ^= 1;
        let err = check("unsigned-changed", &data, Trust::SkipSignature).unwrap_err();
        assert!(matches!(err, ImageError::Corrupt), "{err}");
    }

    #[test]
    fn a_truncated_download_has_no_image_line() {
        let data = signed(&signer());
        let err = check("truncated", &data[..BODY.len() / 2], Trust::SkipSignature).unwrap_err();
        assert!(matches!(err, ImageError::NoImageLine), "{err}");
    }

    /// A malformed line and a bad line by another trusted key do not
    /// hide a good one, as when a release is signed by two keys.
    #[test]
    fn every_signature_line_is_tried() {
        let good = signer();
        let other = signer();
        let line = image_line(FORMAT);
        let forged = format!(
            "no-space\n{} {}\n",
            other.trusted.id,
            STANDARD.encode([7u8; 64])
        );
        let data = bin(&line, &(forged + &sign(&good, &line)));
        let keys = [other.trusted, good.trusted];
        let image = check("lines", &data, Trust::Keys(&keys)).unwrap();
        assert_eq!(image.signed_by.as_deref(), Some(keys[1].id.as_str()));
        let err = check("bad-only", &data, Trust::Keys(&keys[..1])).unwrap_err();
        assert!(matches!(err, ImageError::BadSignature { .. }), "{err}");
    }

    #[test]
    fn a_newer_format_is_refused() {
        let err = check(
            "format",
            &bin(&image_line(FORMAT + 1), ""),
            Trust::SkipSignature,
        )
        .unwrap_err();
        assert!(matches!(err, ImageError::UnknownFormat { .. }), "{err}");
    }

    #[test]
    fn a_rootfs_past_the_body_is_refused() {
        let line = image_line(FORMAT).replace(":12 ", ":9999 ");
        let err = check("rootfs", &bin(&line, ""), Trust::SkipSignature).unwrap_err();
        assert!(matches!(err, ImageError::BadImageLine { .. }), "{err}");
    }

    /// The real thing: `ARETE_INSTALLER=out/onie-installer-...bin cargo
    /// test -- --ignored real_installer` checks a built installer
    /// against the keys built into this crate.
    #[test]
    #[ignore]
    fn real_installer_verifies() {
        let path = std::env::var("ARETE_INSTALLER").expect("set ARETE_INSTALLER");
        let keys = super::super::keys::built_in();
        let image = verify(Path::new(&path), Trust::Keys(&keys)).unwrap();
        println!("{image:?}");
    }
}
