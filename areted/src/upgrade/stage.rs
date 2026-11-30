//! Staging: write a verified image into the slot that is not running.
//!
//! Order matters for a power cut at any point. The target slot's
//! completion record is removed before its partition is touched and
//! written only after the new files are synced and unmounted, so a
//! record always means a whole image. Staging never touches grubenv:
//! a staged slot is ready, not pending, and boots only when activated.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use snafu::prelude::*;

use super::image::{self, ImageError, Trust, VerifiedImage};
use super::slot::{self, Slot};
use crate::persist::atomic_write;

/// The ext4 features every slot gets, whichever mkfs makes it: what
/// ONIE's e2fsprogs 1.42 makes by default (onie/install.sh, section 6).
/// GRUB is installed once and never upgraded, so a slot must never use
/// a feature it cannot read.
pub const EXT4_FEATURES: &str = "none,has_journal,ext_attr,resize_inode,dir_index,filetype,\
                                 extent,64bit,flex_bg,sparse_super,large_file,huge_file,\
                                 uninit_bg,dir_nlink,extra_isize";

/// Where staging reads and writes, relative to a root (`/` on the
/// switch, a scratch directory in tests).
#[derive(Debug, Clone)]
pub struct UpgradePaths {
    pub root: PathBuf,
}

impl UpgradePaths {
    pub fn live() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    pub fn under(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    pub fn cmdline(&self) -> PathBuf {
        self.path("proc/cmdline")
    }

    /// Upgrade state on the config partition.
    pub fn upgrade_dir(&self) -> PathBuf {
        self.path("mnt/config/upgrade")
    }

    /// The record that `slot` holds a complete image.
    pub fn record(&self, slot: Slot) -> PathBuf {
        self.upgrade_dir()
            .join(format!("slot-{}.json", slot.name()))
    }

    /// Where the target slot is mounted while it is written.
    pub fn slot_mount(&self) -> PathBuf {
        self.path("mnt/slot")
    }
}

/// What a completion record says about a slot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlotRecord {
    pub build_id: String,
    pub config_version: u32,
    /// The key that signed the image; `None` if staged with the
    /// signature check skipped.
    pub signed_by: Option<String>,
}

/// The commands staging runs. [`System`] runs them for real; tests
/// record them.
pub trait Host {
    /// Return the block device holding the filesystem labelled `label`.
    fn device_of(&mut self, label: &str) -> Result<PathBuf, StageError>;
    /// Make an empty ext4 filesystem labelled `label` on `device`.
    fn mkfs(&mut self, device: &Path, label: &str) -> Result<(), StageError>;
    fn mount(&mut self, device: &Path, dir: &Path) -> Result<(), StageError>;
    fn umount(&mut self, dir: &Path) -> Result<(), StageError>;
    /// Extract the gzipped tarball read from `tarball` into `dir`,
    /// keeping permissions.
    fn extract(&mut self, tarball: &mut dyn Read, dir: &Path) -> Result<(), StageError>;
    fn sync(&mut self) -> Result<(), StageError>;
}

/// Runs staging's commands on this machine.
pub struct System;

fn run(command: &mut Command) -> Result<String, StageError> {
    let name = format!("{command:?}");
    let output = command.output().context(SpawnSnafu {
        command: name.clone(),
    })?;
    ensure!(
        output.status.success(),
        CommandSnafu {
            command: name,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string()
        }
    );
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

impl Host for System {
    fn device_of(&mut self, label: &str) -> Result<PathBuf, StageError> {
        run(Command::new("findfs").arg(format!("LABEL={label}"))).map(PathBuf::from)
    }

    fn mkfs(&mut self, device: &Path, label: &str) -> Result<(), StageError> {
        run(Command::new("mkfs.ext4")
            .args(["-F", "-q", "-L", label, "-O", EXT4_FEATURES])
            .arg(device))
        .map(drop)
    }

    fn mount(&mut self, device: &Path, dir: &Path) -> Result<(), StageError> {
        run(Command::new("mount").arg(device).arg(dir)).map(drop)
    }

    fn umount(&mut self, dir: &Path) -> Result<(), StageError> {
        run(Command::new("umount").arg(dir)).map(drop)
    }

    fn extract(&mut self, tarball: &mut dyn Read, dir: &Path) -> Result<(), StageError> {
        let mut child = Command::new("tar")
            .args(["-xzpf", "-", "-C"])
            .arg(dir)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context(SpawnSnafu { command: "tar" })?;
        let copied = std::io::copy(tarball, child.stdin.as_mut().unwrap());
        drop(child.stdin.take());
        let output = child
            .wait_with_output()
            .context(SpawnSnafu { command: "tar" })?;
        copied.context(ExtractReadSnafu)?;
        ensure!(
            output.status.success(),
            CommandSnafu {
                command: "tar -xzpf -",
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string()
            }
        );
        Ok(())
    }

    fn sync(&mut self) -> Result<(), StageError> {
        run(&mut Command::new("sync")).map(drop)
    }
}

/// The result of a successful [`stage`].
#[derive(Debug, Clone, PartialEq)]
pub struct Staged {
    pub slot: Slot,
    pub record: SlotRecord,
}

/// Verify the image at `image_path` and write it into the slot that is
/// not running.
pub fn stage(
    paths: &UpgradePaths,
    host: &mut dyn Host,
    image_path: &Path,
    trust: Trust,
) -> Result<Staged, StageError> {
    let cmdline = std::fs::read_to_string(paths.cmdline()).context(ReadSnafu {
        path: paths.cmdline(),
    })?;
    let booted = slot::booted(&cmdline).context(NotBootedFromSlotSnafu)?;
    let image = image::verify(image_path, trust).context(ImageSnafu)?;
    let target = booted.slot.other();

    std::fs::create_dir_all(paths.upgrade_dir()).context(WriteSnafu {
        path: paths.upgrade_dir(),
    })?;
    match std::fs::remove_file(paths.record(target)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).context(WriteSnafu {
                path: paths.record(target),
            });
        }
    }
    host.sync()?;

    let device = host.device_of(target.label())?;
    host.mkfs(&device, target.label())?;
    host.mount(&device, &paths.slot_mount())?;
    let extracted = extract_rootfs(host, &image, &paths.slot_mount());
    let unmounted = host.sync().and_then(|()| host.umount(&paths.slot_mount()));
    extracted?;
    unmounted?;

    let record = SlotRecord {
        build_id: image.manifest.build_id.clone(),
        config_version: image.manifest.config_version,
        signed_by: image.signed_by.clone(),
    };
    let json = serde_json::to_vec_pretty(&record).expect("a SlotRecord serializes");
    atomic_write(&paths.record(target), &json, 0o644).context(WriteSnafu {
        path: paths.record(target),
    })?;
    Ok(Staged {
        slot: target,
        record,
    })
}

/// Return the completion record for `slot`, if it holds a whole image.
pub fn record(paths: &UpgradePaths, slot: Slot) -> Option<SlotRecord> {
    let data = std::fs::read(paths.record(slot)).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Stream the rootfs member into `dir`, hashing it again on the way: a
/// file changed after [`image::verify`] must not be staged.
fn extract_rootfs(
    host: &mut dyn Host,
    image: &VerifiedImage,
    dir: &Path,
) -> Result<(), StageError> {
    let mut file = File::open(&image.path).context(ReadSnafu { path: &image.path })?;
    file.seek(SeekFrom::Start(image.rootfs.offset))
        .context(ReadSnafu { path: &image.path })?;
    let mut reader = HashingReader {
        inner: file.take(image.rootfs.size),
        hasher: Sha256::new(),
    };
    host.extract(&mut reader, dir)?;
    // Drain anything tar did not read, so the hash covers the member.
    std::io::copy(&mut reader, &mut std::io::sink()).context(ReadSnafu { path: &image.path })?;
    let digest: String = reader
        .hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let listed = image
        .manifest
        .members
        .iter()
        .find(|m| m.name == image::MEMBERS[4])
        .map(|m| m.sha256.as_str());
    ensure!(
        listed.is_some_and(|listed| digest.eq_ignore_ascii_case(listed)),
        ChangedSinceVerifySnafu
    );
    Ok(())
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

#[derive(Debug, Snafu)]
pub enum StageError {
    #[snafu(display("failed to read {}: {source}", path.display()))]
    Read {
        source: std::io::Error,
        path: PathBuf,
    },

    #[snafu(display("failed to write {}: {source}", path.display()))]
    Write {
        source: std::io::Error,
        path: PathBuf,
    },

    #[snafu(display(
        "this boot has no arete.slot= on the kernel command line; \
         it was not booted from an A/B slot"
    ))]
    NotBootedFromSlot,

    #[snafu(display("{source}"))]
    Image { source: ImageError },

    #[snafu(display("failed to run {command}: {source}"))]
    Spawn {
        source: std::io::Error,
        command: String,
    },

    #[snafu(display("{command} failed: {stderr}"))]
    Command { command: String, stderr: String },

    #[snafu(display("failed to feed the rootfs to tar: {source}"))]
    ExtractRead { source: std::io::Error },

    #[snafu(display("the image changed after it was verified; the slot is incomplete"))]
    ChangedSinceVerify,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::image::testing::{Signer, rest, signed_bin, signer};

    /// Records the commands staging runs instead of running them.
    #[derive(Default)]
    struct FakeHost {
        calls: Vec<String>,
        extracted: Vec<u8>,
        fail_extract: bool,
    }

    impl Host for FakeHost {
        fn device_of(&mut self, label: &str) -> Result<PathBuf, StageError> {
            self.calls.push(format!("device_of {label}"));
            Ok(PathBuf::from(format!("/dev/{label}")))
        }
        fn mkfs(&mut self, device: &Path, label: &str) -> Result<(), StageError> {
            self.calls
                .push(format!("mkfs {} {label}", device.display()));
            Ok(())
        }
        fn mount(&mut self, device: &Path, _dir: &Path) -> Result<(), StageError> {
            self.calls.push(format!("mount {}", device.display()));
            Ok(())
        }
        fn umount(&mut self, _dir: &Path) -> Result<(), StageError> {
            self.calls.push("umount".into());
            Ok(())
        }
        fn extract(&mut self, tarball: &mut dyn Read, _dir: &Path) -> Result<(), StageError> {
            self.calls.push("extract".into());
            if self.fail_extract {
                return CommandSnafu {
                    command: "tar",
                    stderr: "disk full",
                }
                .fail();
            }
            tarball.read_to_end(&mut self.extracted).unwrap();
            Ok(())
        }
        fn sync(&mut self) -> Result<(), StageError> {
            self.calls.push("sync".into());
            Ok(())
        }
    }

    /// A scratch root booted from `slot`, with a signed image in it.
    fn scratch(tag: &str, slot: &str, signer: &Signer) -> (UpgradePaths, PathBuf) {
        let root = std::env::temp_dir().join(format!("areted-stage-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::write(
            root.join("proc/cmdline"),
            format!("root=LABEL=ARETE-X arete.slot={slot} arete.trial=0\n"),
        )
        .unwrap();
        let image = root.join("image.bin");
        std::fs::write(&image, signed_bin(signer)).unwrap();
        (UpgradePaths::under(root), image)
    }

    fn old_record(paths: &UpgradePaths, slot: Slot) {
        std::fs::create_dir_all(paths.upgrade_dir()).unwrap();
        std::fs::write(
            paths.record(slot),
            r#"{"build_id": "old", "config_version": 1, "signed_by": null}"#,
        )
        .unwrap();
    }

    #[test]
    fn stages_into_the_slot_that_is_not_running() {
        let signer = signer();
        let (paths, image) = scratch("a-to-b", "a", &signer);
        old_record(&paths, Slot::B);
        let mut host = FakeHost::default();

        let staged = stage(
            &paths,
            &mut host,
            &image,
            Trust::Keys(std::slice::from_ref(&signer.trusted)),
        )
        .unwrap();

        assert_eq!(staged.slot, Slot::B);
        assert_eq!(
            host.calls,
            [
                "sync",
                "device_of ARETE-B",
                "mkfs /dev/ARETE-B ARETE-B",
                "mount /dev/ARETE-B",
                "extract",
                "sync",
                "umount"
            ]
        );
        assert_eq!(host.extracted, rest()[2].1);
        assert_eq!(
            record(&paths, Slot::B),
            Some(SlotRecord {
                build_id: "20261130-test".into(),
                config_version: 1,
                signed_by: Some(signer.trusted.id.clone()),
            })
        );
        assert_eq!(record(&paths, Slot::A), None);
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    #[test]
    fn booted_from_b_stages_into_a() {
        let signer = signer();
        let (paths, image) = scratch("b-to-a", "b", &signer);
        let mut host = FakeHost::default();
        let staged = stage(&paths, &mut host, &image, Trust::Keys(&[signer.trusted])).unwrap();
        assert_eq!(staged.slot, Slot::A);
        assert!(
            host.calls
                .contains(&"mkfs /dev/ARETE-A ARETE-A".to_string())
        );
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    /// A refused image leaves the target slot and its record alone.
    #[test]
    fn a_refused_image_touches_nothing() {
        let signer = signer();
        let (paths, image) = scratch("refused", "a", &signer);
        old_record(&paths, Slot::B);
        let mut host = FakeHost::default();

        let err = stage(&paths, &mut host, &image, Trust::Keys(&[])).unwrap_err();

        assert!(matches!(err, StageError::Image { .. }), "{err}");
        assert!(host.calls.is_empty(), "{:?}", host.calls);
        assert_eq!(record(&paths, Slot::B).unwrap().build_id, "old");
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    #[test]
    fn a_failed_extract_unmounts_and_leaves_no_record() {
        let signer = signer();
        let (paths, image) = scratch("extract-fails", "a", &signer);
        old_record(&paths, Slot::B);
        let mut host = FakeHost {
            fail_extract: true,
            ..Default::default()
        };

        let err = stage(&paths, &mut host, &image, Trust::Keys(&[signer.trusted])).unwrap_err();

        assert!(matches!(err, StageError::Command { .. }), "{err}");
        assert_eq!(host.calls.last().map(String::as_str), Some("umount"));
        assert_eq!(record(&paths, Slot::B), None);
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    #[test]
    fn a_boot_without_a_slot_is_refused() {
        let signer = signer();
        let (paths, image) = scratch("no-slot", "a", &signer);
        std::fs::write(paths.cmdline(), "root=LABEL=ARETE-ROOT quiet\n").unwrap();
        let mut host = FakeHost::default();
        let err = stage(&paths, &mut host, &image, Trust::SkipSignature).unwrap_err();
        assert!(matches!(err, StageError::NotBootedFromSlot), "{err}");
        assert!(host.calls.is_empty());
        std::fs::remove_dir_all(&paths.root).unwrap();
    }
}
