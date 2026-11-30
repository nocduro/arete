//! Read and check an installer `.bin` as data.
//!
//! The `.bin` is ONIE's sharch format: a shell script (the stub), a
//! line holding only `exit_marker`, then an uncompressed ustar archive.
//! [`verify`] finds the archive, walks its headers by hand and accepts
//! exactly the members in [`MEMBERS`], in order, as regular files,
//! followed by nothing but zero blocks. Then it checks the signature
//! over `manifest.json`, the manifest itself, and the stub's and every
//! other member's size and sha256 against it. Every byte ONIE would
//! run or extract is covered.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use snafu::prelude::*;

use super::keys::TrustedKey;

/// The payload members, in the order the installer writes them.
pub const MEMBERS: [&str; 5] = [
    "installer/manifest.json",
    "installer/manifest.sig",
    "installer/install.sh",
    "installer/grub.cfg",
    "installer/arete-rootfs.tar.gz",
];

/// Indices into [`MEMBERS`]. The manifest lists the members from
/// `LISTED` on.
const MANIFEST: usize = 0;
const SIGNATURE: usize = 1;
const LISTED: usize = 2;
const ROOTFS: usize = 4;

/// The manifest format this build reads.
pub const MANIFEST_FORMAT: u32 = 1;

const MARKER: &[u8] = b"\nexit_marker\n";
/// How far into the file the marker may be: the sharch script is small.
const MARKER_SEARCH: usize = 64 * 1024;
/// The largest manifest.json or manifest.sig accepted.
const SMALL_MEMBER_MAX: u64 = 64 * 1024;
const BLOCK: u64 = 512;

/// Whose signatures to accept.
pub enum Trust<'a> {
    /// A signature by one of these keys is required.
    Keys(&'a [TrustedKey]),
    /// Accept an unsigned image. Member hashes are still checked.
    SkipSignature,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub product: String,
    pub arch: String,
    pub build_id: String,
    pub config_version: u32,
    /// The shell script before the payload, `exit_marker` line included.
    pub stub: Blob,
    pub members: Vec<ManifestMember>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Blob {
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ManifestMember {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// Where a member's data lies in the file.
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
    pub manifest: Manifest,
    /// The id of the key whose signature was accepted; `None` when the
    /// signature check was skipped.
    pub signed_by: Option<String>,
    /// The rootfs tarball, ready to extract into a slot.
    pub rootfs: Location,
    /// The rootfs tarball's sha256 in the manifest.
    pub rootfs_sha256: String,
}

/// Check the image at `path` and return what it holds.
pub fn verify(path: &Path, trust: Trust) -> Result<VerifiedImage, ImageError> {
    let mut file = File::open(path).context(ReadSnafu { path })?;
    let len = file.metadata().context(ReadSnafu { path })?.len();
    let payload = find_payload(&mut file, path)?;
    let members = read_members(&mut file, path, payload, len)?;

    let manifest_json = read_small(&mut file, path, MEMBERS[MANIFEST], members[MANIFEST])?;
    let signatures = read_small(&mut file, path, MEMBERS[SIGNATURE], members[SIGNATURE])?;
    let signed_by = match trust {
        Trust::Keys(keys) => Some(check_signature(&manifest_json, &signatures, keys)?),
        Trust::SkipSignature => None,
    };

    let manifest: Manifest = serde_json::from_slice(&manifest_json).context(ManifestJsonSnafu)?;
    ensure!(
        manifest.format == MANIFEST_FORMAT,
        UnknownFormatSnafu {
            format: manifest.format
        }
    );
    ensure!(
        manifest.product == "arete" && manifest.arch == "x86_64",
        WrongImageSnafu {
            product: manifest.product.clone(),
            arch: manifest.arch.clone()
        }
    );
    ensure!(
        manifest.stub.size == payload,
        SizeMismatchSnafu {
            member: "the stub",
            manifest: manifest.stub.size,
            actual: payload
        }
    );
    let stub = Location {
        offset: 0,
        size: payload,
    };
    ensure!(
        sha256_of(&mut file, path, stub)?.eq_ignore_ascii_case(&manifest.stub.sha256),
        HashMismatchSnafu { member: "the stub" }
    );
    let listed: Vec<&str> = manifest.members.iter().map(|m| m.name.as_str()).collect();
    ensure!(
        listed == MEMBERS[LISTED..],
        ManifestMembersSnafu {
            listed: listed.join(" ")
        }
    );
    for (location, listed) in members[LISTED..].iter().zip(&manifest.members) {
        ensure!(
            location.size == listed.size,
            SizeMismatchSnafu {
                member: listed.name.clone(),
                manifest: listed.size,
                actual: location.size
            }
        );
        let digest = sha256_of(&mut file, path, *location)?;
        ensure!(
            digest.eq_ignore_ascii_case(&listed.sha256),
            HashMismatchSnafu {
                member: listed.name.clone()
            }
        );
    }

    let rootfs_sha256 = manifest.members[ROOTFS - LISTED].sha256.clone();
    Ok(VerifiedImage {
        path: path.to_owned(),
        file,
        manifest,
        signed_by,
        rootfs: members[ROOTFS],
        rootfs_sha256,
    })
}

/// Return the offset of the tar payload: the byte after the first
/// `exit_marker` line.
fn find_payload(file: &mut File, path: &Path) -> Result<u64, ImageError> {
    let mut head = Vec::with_capacity(MARKER_SEARCH);
    file.by_ref()
        .take(MARKER_SEARCH as u64)
        .read_to_end(&mut head)
        .context(ReadSnafu { path })?;
    let at = head
        .windows(MARKER.len())
        .position(|w| w == MARKER)
        .context(NoPayloadSnafu)?;
    Ok((at + MARKER.len()) as u64)
}

/// Walk the tar headers from `offset` and return where each member in
/// [`MEMBERS`] lies. After the last one the file must hold only zero
/// bytes, at least the two blocks that end an archive.
fn read_members(
    file: &mut File,
    path: &Path,
    mut offset: u64,
    len: u64,
) -> Result<[Location; 5], ImageError> {
    let mut found = [Location { offset: 0, size: 0 }; 5];
    for (index, expected) in MEMBERS.iter().enumerate() {
        ensure!(
            offset + BLOCK <= len,
            TruncatedSnafu {
                member: expected.to_string()
            }
        );
        let mut header = [0u8; BLOCK as usize];
        file.seek(SeekFrom::Start(offset))
            .context(ReadSnafu { path })?;
        file.read_exact(&mut header).context(ReadSnafu { path })?;
        let header = parse_header(&header).map_err(|reason| ImageError::BadHeader {
            member: expected.to_string(),
            reason,
        })?;
        ensure!(
            header.name == *expected,
            UnexpectedMemberSnafu {
                index,
                expected: expected.to_string(),
                found: header.name.clone()
            }
        );
        // '0', or NUL from pre-POSIX tars: a regular file.
        ensure!(
            header.typeflag == b'0' || header.typeflag == 0,
            NotAFileSnafu {
                member: header.name.clone()
            }
        );
        let data = offset + BLOCK;
        ensure!(
            data + header.size <= len,
            TruncatedSnafu {
                member: header.name.clone()
            }
        );
        found[index] = Location {
            offset: data,
            size: header.size,
        };
        offset = data + header.size.div_ceil(BLOCK) * BLOCK;
    }
    ensure!(
        offset + 2 * BLOCK <= len,
        TruncatedSnafu {
            member: "the end of the archive"
        }
    );
    file.seek(SeekFrom::Start(offset))
        .context(ReadSnafu { path })?;
    let mut rest = file.by_ref().take(len - offset);
    let mut buf = vec![0; 64 * 1024];
    loop {
        let n = rest.read(&mut buf).context(ReadSnafu { path })?;
        if n == 0 {
            break;
        }
        ensure!(buf[..n].iter().all(|&b| b == 0), TrailingDataSnafu);
    }
    Ok(found)
}

struct Header {
    name: String,
    size: u64,
    typeflag: u8,
}

/// Parse one ustar header block.
fn parse_header(block: &[u8; BLOCK as usize]) -> Result<Header, String> {
    if block.iter().all(|&b| b == 0) {
        return Err("end of archive".into());
    }
    if &block[257..263] != b"ustar\0" {
        return Err("not a ustar header".into());
    }
    let stored = octal(&block[148..156]).ok_or("unreadable checksum")?;
    let computed: u64 = block
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                0x20
            } else {
                u64::from(b)
            }
        })
        .sum();
    if stored != computed {
        return Err(format!("checksum {stored} != {computed}"));
    }
    let name = text(&block[0..100])?;
    let prefix = text(&block[345..500])?;
    Ok(Header {
        name: if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        },
        size: octal(&block[124..136]).ok_or("unreadable size")?,
        typeflag: block[156],
    })
}

/// Read a NUL-padded header field as UTF-8.
fn text(field: &[u8]) -> Result<String, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8(field[..end].to_vec()).map_err(|_| "name is not UTF-8".into())
}

/// Read a NUL- or space-terminated octal header field.
fn octal(field: &[u8]) -> Option<u64> {
    let digits = std::str::from_utf8(field)
        .ok()?
        .trim_matches(|c| c == '\0' || c == ' ');
    u64::from_str_radix(digits, 8).ok()
}

/// Read a member that must be small enough to hold in memory.
fn read_small(
    file: &mut File,
    path: &Path,
    member: &str,
    location: Location,
) -> Result<Vec<u8>, ImageError> {
    ensure!(
        location.size <= SMALL_MEMBER_MAX,
        TooLargeSnafu {
            member: member.to_string(),
            size: location.size
        }
    );
    let mut data = vec![0; location.size as usize];
    file.seek(SeekFrom::Start(location.offset))
        .context(ReadSnafu { path })?;
    file.read_exact(&mut data).context(ReadSnafu { path })?;
    Ok(data)
}

/// Return the lowercase hex sha256 of a member's data.
fn sha256_of(file: &mut File, path: &Path, location: Location) -> Result<String, ImageError> {
    file.seek(SeekFrom::Start(location.offset))
        .context(ReadSnafu { path })?;
    let mut hasher = Sha256::new();
    let mut reader = file.by_ref().take(location.size);
    let mut buf = vec![0; 1 << 20];
    loop {
        let n = reader.read(&mut buf).context(ReadSnafu { path })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(super::hex(&hasher.finalize()))
}

/// Return the id of the first trusted key with a valid signature line.
/// A line that does not parse is skipped, and a bad signature by a
/// trusted key refuses the image only when no other line verifies.
fn check_signature(
    manifest: &[u8],
    signatures: &[u8],
    keys: &[TrustedKey],
) -> Result<String, ImageError> {
    let text = std::str::from_utf8(signatures)
        .ok()
        .context(SignatureTextSnafu)?;
    let mut ids = Vec::new();
    let mut bad = None;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Some((id, signature)) = line
            .split_once(' ')
            .and_then(|(id, sig)| Some((id, STANDARD.decode(sig.trim()).ok()?)))
        else {
            continue;
        };
        if let Some(key) = keys.iter().find(|k| k.id == id) {
            if key.verifies(manifest, &signature) {
                return Ok(id.to_string());
            }
            bad.get_or_insert_with(|| id.to_string());
            continue;
        }
        ids.push(id.to_string());
    }
    if let Some(key_id) = bad {
        return BadSignatureSnafu { key_id }.fail();
    }
    ensure!(!ids.is_empty(), SignatureTextSnafu);
    UntrustedSnafu {
        key_ids: ids.join(" "),
    }
    .fail()
}

/// Why an image was refused. Each kind is a distinct exit code of
/// `arete-upgrade`.
#[derive(Debug, Snafu)]
pub enum ImageError {
    #[snafu(display("failed to read {}: {source}", path.display()))]
    Read {
        source: std::io::Error,
        path: PathBuf,
    },

    #[snafu(display("not an Arete installer: no exit_marker line in its first 64 KiB"))]
    NoPayload,

    #[snafu(display("the file ends inside {member}: incomplete download?"))]
    Truncated { member: String },

    #[snafu(display("bad tar header for {member}: {reason}"))]
    BadHeader { member: String, reason: String },

    #[snafu(display("payload member {index} is {found:?}, expected {expected:?}"))]
    UnexpectedMember {
        index: usize,
        expected: String,
        found: String,
    },

    #[snafu(display("{member} is not a regular file"))]
    NotAFile { member: String },

    #[snafu(display("{member} is {size} bytes, too large"))]
    TooLarge { member: String, size: u64 },

    #[snafu(display("manifest.sig is not lines of \"<key-id> <base64 signature>\""))]
    SignatureText,

    #[snafu(display(
        "signed by key {key_ids:?}, which this switch does not trust \
         (install it through ONIE, or use --dangerous-skip-signature)"
    ))]
    Untrusted { key_ids: String },

    #[snafu(display("the signature by key {key_id} does not match manifest.json"))]
    BadSignature { key_id: String },

    #[snafu(display("manifest.json is not valid: {source}"))]
    ManifestJson { source: serde_json::Error },

    #[snafu(display(
        "manifest format {format} is newer than this switch reads ({MANIFEST_FORMAT}); \
         upgrade through ONIE with arete-reinstall"
    ))]
    UnknownFormat { format: u32 },

    #[snafu(display("image is for {product}/{arch}, not arete/x86_64"))]
    WrongImage { product: String, arch: String },

    #[snafu(display("manifest lists {listed:?}, not the payload members"))]
    ManifestMembers { listed: String },

    #[snafu(display("{member} is {actual} bytes; the manifest says {manifest}"))]
    SizeMismatch {
        member: String,
        manifest: u64,
        actual: u64,
    },

    #[snafu(display("{member} does not match its sha256 in the manifest: corrupt or changed"))]
    HashMismatch { member: String },

    #[snafu(display("data after the last payload member: changed"))]
    TrailingData,
}

/// Builders for test images, shared with the other upgrade modules' tests.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    /// A signing key and the matching [`TrustedKey`].
    pub struct Signer {
        pub pair: Ed25519KeyPair,
        pub trusted: TrustedKey,
    }

    pub fn signer() -> Signer {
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

    /// One ustar header, as GNU tar --format=ustar writes it.
    pub fn ustar_header(name: &str, size: usize, typeflag: u8) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[136..148].copy_from_slice(b"15000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = typeflag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }

    /// The shell stub of every test image.
    pub const STUB: &[u8] = b"#!/bin/sh\necho installer\nexit 0\nexit_marker\n";

    fn hex_sha256(data: &[u8]) -> String {
        crate::upgrade::hex(&Sha256::digest(data))
    }

    /// A sharch-style file: [`STUB`], then a ustar archive of `members`.
    pub fn bin(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, data) in members {
            tar.extend_from_slice(&ustar_header(name, data.len(), b'0'));
            tar.extend_from_slice(data);
            tar.resize(tar.len().div_ceil(512) * 512, 0);
        }
        tar.extend_from_slice(&[0; 1024]);
        [STUB, &tar].concat()
    }

    pub fn manifest_for(members: &[(&str, Vec<u8>)], format: u32) -> Vec<u8> {
        let listed: Vec<_> = members
            .iter()
            .map(|(name, data)| {
                serde_json::json!({
                    "name": name,
                    "size": data.len(),
                    "sha256": hex_sha256(data),
                })
            })
            .collect();
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": format,
            "product": "arete",
            "arch": "x86_64",
            "build_id": "20261130-test",
            "config_version": 1,
            "stub": { "size": STUB.len(), "sha256": hex_sha256(STUB) },
            "members": listed,
        }))
        .unwrap()
    }

    pub fn rest() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            (MEMBERS[2], b"#!/bin/sh\necho install\n".to_vec()),
            (MEMBERS[3], b"set timeout=5\n".to_vec()),
            (
                MEMBERS[4],
                (0..5000u32).flat_map(|i| i.to_le_bytes()).collect(),
            ),
        ]
    }

    /// A valid image's members, signed by `signer`, with `manifest`
    /// overriding the generated manifest.json when given.
    pub fn signed_members(
        signer: &Signer,
        format: u32,
        manifest: Option<Vec<u8>>,
    ) -> Vec<(&'static str, Vec<u8>)> {
        let rest = rest();
        let signed = manifest_for(&rest, format);
        let signature = signer.pair.sign(&signed);
        let sig_line = format!(
            "{} {}\n",
            signer.trusted.id,
            STANDARD.encode(signature.as_ref())
        );
        let mut members = vec![
            (MEMBERS[0], manifest.unwrap_or(signed)),
            (MEMBERS[1], sig_line.into_bytes()),
        ];
        members.extend(rest);
        members
    }

    /// A valid image signed by `signer`, as file bytes.
    pub fn signed_bin(signer: &Signer) -> Vec<u8> {
        bin(&signed_members(signer, MANIFEST_FORMAT, None))
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn write(tag: &str, data: &[u8]) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("areted-image-{tag}-{}.bin", std::process::id()));
        std::fs::write(&path, data).unwrap();
        path
    }

    fn check(tag: &str, data: &[u8], trust: Trust) -> Result<VerifiedImage, ImageError> {
        let path = write(tag, data);
        let result = verify(&path, trust);
        std::fs::remove_file(&path).unwrap();
        result
    }

    #[test]
    fn a_signed_image_verifies_and_locates_its_rootfs() {
        let signer = signer();
        let members = signed_members(&signer, MANIFEST_FORMAT, None);
        let data = bin(&members);
        let path = write("valid", &data);

        let image = verify(&path, Trust::Keys(std::slice::from_ref(&signer.trusted))).unwrap();

        assert_eq!(image.signed_by.as_deref(), Some(signer.trusted.id.as_str()));
        assert_eq!(image.manifest.build_id, "20261130-test");
        let rootfs = &data[image.rootfs.offset as usize..][..image.rootfs.size as usize];
        assert_eq!(rootfs, members[4].1.as_slice());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn an_image_signed_by_another_key_is_untrusted() {
        let data = bin(&signed_members(&signer(), MANIFEST_FORMAT, None));
        let other = signer();
        let err = check("other-key", &data, Trust::Keys(&[other.trusted])).unwrap_err();
        assert!(matches!(err, ImageError::Untrusted { .. }), "{err}");
    }

    #[test]
    fn a_manifest_changed_after_signing_is_refused() {
        let signer = signer();
        let changed = manifest_for(&rest(), MANIFEST_FORMAT)
            .into_iter()
            .map(|b| if b == b'1' { b'2' } else { b })
            .collect();
        let data = bin(&signed_members(&signer, MANIFEST_FORMAT, Some(changed)));
        let err = check("changed-manifest", &data, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(matches!(err, ImageError::BadSignature { .. }), "{err}");
    }

    #[test]
    fn a_changed_rootfs_byte_is_refused() {
        let signer = signer();
        let mut data = bin(&signed_members(&signer, MANIFEST_FORMAT, None));
        let at = data.len() - 1024 - 600;
        data[at] ^= 1;
        let err = check("changed-rootfs", &data, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(
            matches!(&err, ImageError::HashMismatch { member } if member == MEMBERS[4]),
            "{err}"
        );
    }

    /// A bad line by one trusted key does not hide a good line by
    /// another, as when a release is signed by an old and a new key.
    #[test]
    fn a_later_good_signature_line_is_accepted() {
        let good = signer();
        let other = signer();
        let mut members = signed_members(&good, MANIFEST_FORMAT, None);
        let forged = format!("{} {}\n", other.trusted.id, STANDARD.encode([7u8; 64]));
        members[1].1 = [forged.into_bytes(), members[1].1.clone()].concat();
        let data = bin(&members);
        let keys = [other.trusted, good.trusted];
        let image = check("two-lines", &data, Trust::Keys(&keys)).unwrap();
        assert_eq!(image.signed_by.as_deref(), Some(keys[1].id.as_str()));

        let err = check("bad-only", &data, Trust::Keys(&keys[..1])).unwrap_err();
        assert!(matches!(err, ImageError::BadSignature { .. }), "{err}");
    }

    #[test]
    fn a_malformed_signature_line_is_skipped() {
        let signer = signer();
        let mut members = signed_members(&signer, MANIFEST_FORMAT, None);
        members[1].1 = [b"no-space-here\nid not+base64!\n".to_vec(), members[1].1.clone()].concat();
        let data = bin(&members);
        let image = check("malformed", &data, Trust::Keys(std::slice::from_ref(&signer.trusted))).unwrap();
        assert_eq!(image.signed_by.as_deref(), Some(signer.trusted.id.as_str()));

        members[1].1 = b"no-space-here\n".to_vec();
        let err = check("only-malformed", &bin(&members), Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(matches!(err, ImageError::SignatureText), "{err}");
    }

    /// Skipping the signature still checks every member's hash.
    #[test]
    fn skipping_the_signature_still_checks_hashes() {
        let mut members = signed_members(&signer(), MANIFEST_FORMAT, None);
        members[1].1 = b"not a signature".to_vec();
        let data = bin(&members);
        let image = check("unsigned", &data, Trust::SkipSignature).unwrap();
        assert_eq!(image.signed_by, None);

        let mut changed = data.clone();
        let at = changed.len() - 1024 - 600;
        changed[at] ^= 1;
        let err = check("unsigned-changed", &changed, Trust::SkipSignature).unwrap_err();
        assert!(matches!(err, ImageError::HashMismatch { .. }), "{err}");
    }

    #[test]
    fn a_truncated_download_is_refused() {
        let signer = signer();
        let data = bin(&signed_members(&signer, MANIFEST_FORMAT, None));
        let cut = &data[..data.len() - 1024 - 2000];
        let err = check("truncated", cut, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(matches!(err, ImageError::Truncated { .. }), "{err}");
    }

    #[test]
    fn members_in_another_order_are_refused() {
        let signer = signer();
        let mut members = signed_members(&signer, MANIFEST_FORMAT, None);
        members.swap(2, 3);
        let err = check("order", &bin(&members), Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(
            matches!(err, ImageError::UnexpectedMember { index: 2, .. }),
            "{err}"
        );
    }

    #[test]
    fn a_symlink_member_is_refused() {
        let signer = signer();
        let members = signed_members(&signer, MANIFEST_FORMAT, None);
        let mut data = bin(&members[..4]);
        data.truncate(data.len() - 1024);
        data.extend_from_slice(&ustar_header(MEMBERS[4], 0, b'2'));
        data.extend_from_slice(&[0; 1024]);
        let err = check("symlink", &data, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(matches!(err, ImageError::NotAFile { .. }), "{err}");
    }

    /// The stub is what ONIE runs: one changed byte refuses the image.
    #[test]
    fn a_changed_stub_is_refused() {
        let signer = signer();
        let mut data = bin(&signed_members(&signer, MANIFEST_FORMAT, None));
        data[12] = b'X';
        let err = check("changed-stub", &data, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(
            matches!(&err, ImageError::HashMismatch { member } if member == "the stub"),
            "{err}"
        );
    }

    /// ONIE's tar would extract a member after the fifth, and a later
    /// install.sh would replace the checked one.
    #[test]
    fn a_member_after_the_fifth_is_refused() {
        let signer = signer();
        let mut data = bin(&signed_members(&signer, MANIFEST_FORMAT, None));
        data.truncate(data.len() - 1024);
        let script = b"#!/bin/sh\necho changed\n";
        data.extend_from_slice(&ustar_header(MEMBERS[2], script.len(), b'0'));
        data.extend_from_slice(script);
        data.resize(data.len().div_ceil(512) * 512 + 1024, 0);
        let err = check("appended", &data, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(matches!(err, ImageError::TrailingData), "{err}");
    }

    #[test]
    fn a_nonzero_byte_in_the_end_blocks_is_refused() {
        let signer = signer();
        let mut data = bin(&signed_members(&signer, MANIFEST_FORMAT, None));
        let last = data.len() - 1;
        data[last] = 1;
        let err = check("end-blocks", &data, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(matches!(err, ImageError::TrailingData), "{err}");
    }

    #[test]
    fn an_archive_without_its_end_blocks_is_refused() {
        let signer = signer();
        let mut data = bin(&signed_members(&signer, MANIFEST_FORMAT, None));
        data.truncate(data.len() - 1024);
        let err = check("no-end", &data, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(matches!(err, ImageError::Truncated { .. }), "{err}");
    }

    #[test]
    fn a_file_without_the_marker_is_not_an_installer() {
        let err = check("no-marker", b"just some bytes", Trust::SkipSignature).unwrap_err();
        assert!(matches!(err, ImageError::NoPayload), "{err}");
    }

    #[test]
    fn a_newer_manifest_format_is_refused() {
        let signer = signer();
        let data = bin(&signed_members(&signer, MANIFEST_FORMAT + 1, None));
        let err = check("format", &data, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(matches!(err, ImageError::UnknownFormat { .. }), "{err}");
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
