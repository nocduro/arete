//! Staging and activation: write a verified image into the slot that
//! is not running, then boot it once. Follows the rules in the module
//! doc of [`super`]: a record means a whole image, grubenv last, never
//! write the slot the next reboot goes to. A staged slot is ready, not
//! pending: [`activate`] sets `slot_try` just before the reboot, so an
//! unplanned reboot never boots a staged image by surprise.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use snafu::prelude::*;

use super::grubenv::{self, GrubEnvError};
use super::image::{self, ImageError, Trust, VerifiedImage};
use super::slot::{self, Booted, Slot};
use super::state::{self, State};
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
    pub fn lock(&self) -> PathBuf {
        self.upgrade_dir().join("lock")
    }

    pub fn record(&self, slot: Slot) -> PathBuf {
        self.upgrade_dir()
            .join(format!("slot-{}.json", slot.name()))
    }

    /// Where the target slot is mounted while it is written.
    pub fn slot_mount(&self) -> PathBuf {
        self.path("mnt/slot")
    }

    /// Where ARETE-BOOT is mounted to change grubenv.
    pub fn boot_mount(&self) -> PathBuf {
        self.path("mnt/arete-boot")
    }

    pub fn grubenv(&self) -> PathBuf {
        self.boot_mount().join("grub/grubenv")
    }

    pub fn release(&self) -> PathBuf {
        self.path("etc/arete-release")
    }

    /// Return the running build's id from /etc/arete-release.
    pub fn build_id(&self) -> Option<String> {
        let release = std::fs::read_to_string(self.release()).ok()?;
        release
            .lines()
            .find_map(|line| line.strip_prefix("ARETE_BUILD_ID="))
            .map(Into::into)
    }

    pub fn config_json(&self) -> PathBuf {
        self.path("mnt/config/areted/config.json")
    }

    /// The copy of config.json saved for `build_id` when it activated
    /// another image: what that build restores after a rollback.
    pub fn config_snapshot(&self, build_id: &str) -> PathBuf {
        self.upgrade_dir().join(format!("config-{build_id}.json"))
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
    /// Mount `device` at `dir` with mount options (`-o`), if any.
    fn mount(&mut self, device: &Path, dir: &Path, options: &[&str]) -> Result<(), StageError>;
    fn umount(&mut self, dir: &Path) -> Result<(), StageError>;
    /// Return the name of the disk that holds the partition `device`.
    fn disk_of(&mut self, device: &Path) -> Result<String, StageError>;
    /// Return whether a filesystem is mounted at `dir`.
    fn is_mounted(&mut self, dir: &Path) -> Result<bool, StageError>;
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

    fn mount(&mut self, device: &Path, dir: &Path, options: &[&str]) -> Result<(), StageError> {
        let mut command = Command::new("mount");
        if !options.is_empty() {
            command.arg("-o").arg(options.join(","));
        }
        run(command.arg(device).arg(dir)).map(drop)
    }

    fn umount(&mut self, dir: &Path) -> Result<(), StageError> {
        run(Command::new("umount").arg(dir)).map(drop)
    }

    fn disk_of(&mut self, device: &Path) -> Result<String, StageError> {
        // A partition's sysfs directory sits inside its disk's.
        let sys = Path::new("/sys/class/block").join(device.file_name().unwrap_or_default());
        let real = std::fs::canonicalize(&sys).context(ReadSnafu { path: &sys })?;
        Ok(real
            .parent()
            .and_then(Path::file_name)
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default())
    }

    fn is_mounted(&mut self, dir: &Path) -> Result<bool, StageError> {
        let mounts = Path::new("/proc/self/mounts");
        let table = std::fs::read_to_string(mounts).context(ReadSnafu { path: mounts })?;
        let dir = dir.to_string_lossy();
        Ok(table
            .lines()
            .any(|line| line.split(' ').nth(1) == Some(dir.as_ref())))
    }

    fn extract(&mut self, tarball: &mut dyn Read, dir: &Path) -> Result<(), StageError> {
        let mut child = Command::new("tar")
            .args(["-xzpf", "-", "-C"])
            .arg(dir)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context(SpawnSnafu { command: "tar" })?;
        // Drain stderr while feeding stdin, so tar never blocks on a
        // full pipe.
        let mut stderr = child.stderr.take().unwrap();
        let drain = std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = stderr.read_to_end(&mut text);
            text
        });
        let copied = std::io::copy(tarball, child.stdin.as_mut().unwrap());
        drop(child.stdin.take());
        let status = child.wait().context(SpawnSnafu { command: "tar" })?;
        let stderr = drain.join().unwrap_or_default();
        // A broken pipe means tar stopped reading: its own error says why.
        if let Err(e) = &copied
            && e.kind() != std::io::ErrorKind::BrokenPipe
        {
            return copied.map(drop).context(ExtractReadSnafu);
        }
        ensure!(
            status.success(),
            CommandSnafu {
                command: "tar -xzpf -",
                stderr: String::from_utf8_lossy(&stderr).trim().to_string()
            }
        );
        copied.map(drop).context(ExtractReadSnafu)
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
    let booted = read_booted(paths)?;
    let _lock = lock(paths)?;
    let image = image::verify(image_path, trust).context(ImageSnafu)?;
    let target = booted.slot.other();
    // Staging is allowed only while running the active slot. When the
    // next boot was set to try the target, unset that first: the slot is
    // about to be rewritten.
    with_grubenv(paths, host, |env| match state::derive(booted, env) {
        State::Steady { .. } => Ok(false),
        State::Armed { .. } => {
            env.unset("slot_try");
            Ok(true)
        }
        state => WrongStateSnafu {
            action: "staging",
            state,
        }
        .fail(),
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
    let boot = host.device_of("ARETE-BOOT")?;
    ensure!(
        host.disk_of(&device)? == host.disk_of(&boot)?,
        OtherDiskSnafu {
            label: target.label(),
            device
        }
    );
    unmount_stale(host, &paths.slot_mount())?;
    host.mkfs(&device, target.label())?;
    // Setuid bits and device nodes stay inert while the slot is written.
    host.mount(&device, &paths.slot_mount(), &["nosuid", "nodev"])?;
    let extracted = extract_rootfs(host, &image, &paths.slot_mount());
    let synced = host.sync();
    let unmounted = host.umount(&paths.slot_mount());
    extracted?;
    synced?;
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

/// What [`activate`] set up.
#[derive(Debug, Clone, PartialEq)]
pub struct Activated {
    pub slot: Slot,
    pub record: SlotRecord,
    /// The running build, whose config.json was saved.
    pub from_build: String,
}

/// Make the next boot try the staged slot once: save config.json for
/// the running build, then set `slot_try` in grubenv. The caller
/// reboots.
pub fn activate(paths: &UpgradePaths, host: &mut dyn Host) -> Result<Activated, StageError> {
    let booted = read_booted(paths)?;
    let _lock = lock(paths)?;
    let target = booted.slot.other();
    let staged = record(paths, target).context(NothingStagedSnafu { slot: target })?;
    let from_build = paths.build_id().context(NoBuildIdSnafu)?;

    with_grubenv(paths, host, |env| {
        match state::derive(booted, env) {
            State::Steady { .. } | State::Armed { .. } => {}
            state => {
                return WrongStateSnafu {
                    action: "activating",
                    state,
                }
                .fail();
            }
        }
        // config.json is saved first: the copy is only read after a
        // trial of the other slot, which slot_try below starts.
        let config = std::fs::read(paths.config_json()).context(ReadSnafu {
            path: paths.config_json(),
        })?;
        atomic_write(&paths.config_snapshot(&from_build), &config, 0o600).context(WriteSnafu {
            path: paths.config_snapshot(&from_build),
        })?;
        env.set("slot_try", target.name()).context(GrubEnvSnafu)?;
        Ok(true)
    })?;
    Ok(Activated {
        slot: target,
        record: staged,
        from_build,
    })
}

/// Mount ARETE-BOOT and run `change` on its grubenv, writing the
/// result back when `change` returns true. A damaged block reads as
/// empty, as GRUB treats it.
fn with_grubenv(
    paths: &UpgradePaths,
    host: &mut dyn Host,
    change: impl FnOnce(&mut grubenv::GrubEnv) -> Result<bool, StageError>,
) -> Result<(), StageError> {
    let device = host.device_of("ARETE-BOOT")?;
    unmount_stale(host, &paths.boot_mount())?;
    host.mount(&device, &paths.boot_mount(), &[])?;
    let mut env = grubenv::read(&paths.grubenv()).unwrap_or_default();
    let changed = change(&mut env).and_then(|write| {
        if write {
            grubenv::write(&paths.grubenv(), &env).context(GrubEnvSnafu)?;
        }
        Ok(())
    });
    let synced = host.sync();
    let unmounted = host.umount(&paths.boot_mount());
    changed?;
    synced?;
    unmounted
}

/// Take the upgrade lock; it is held until the returned file is
/// dropped.
fn lock(paths: &UpgradePaths) -> Result<File, StageError> {
    let path = paths.lock();
    std::fs::create_dir_all(paths.upgrade_dir()).context(WriteSnafu { path: &path })?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .context(WriteSnafu { path: &path })?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => BusySnafu.fail(),
        Err(std::fs::TryLockError::Error(e)) => Err(e).context(WriteSnafu { path }),
    }
}

/// Unmount `dir` if a killed run left something mounted there.
fn unmount_stale(host: &mut dyn Host, dir: &Path) -> Result<(), StageError> {
    if host.is_mounted(dir)? {
        host.umount(dir)?;
    }
    Ok(())
}

/// The last upgrade action and how it ended, in
/// /mnt/config/upgrade/last.json, for the web UI after a reboot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Outcome {
    /// "stage" or "activate".
    pub action: String,
    pub ok: bool,
    pub message: String,
    pub build_id: Option<String>,
    pub slot: Option<String>,
    pub signed_by: Option<String>,
    pub at_unix: u64,
}

impl UpgradePaths {
    pub fn last(&self) -> PathBuf {
        self.upgrade_dir().join("last.json")
    }
}

/// Record `outcome` as the last upgrade action.
pub fn write_outcome(paths: &UpgradePaths, outcome: &Outcome) -> std::io::Result<()> {
    std::fs::create_dir_all(paths.upgrade_dir())?;
    let json = serde_json::to_vec_pretty(outcome).expect("an Outcome serializes");
    atomic_write(&paths.last(), &json, 0o644)
}

/// Where the switch stands: how it booted, grubenv, the derived state
/// and both slots' records.
#[derive(Debug, Clone, PartialEq)]
pub struct Status {
    pub booted: Booted,
    pub env: grubenv::GrubEnv,
    pub state: State,
    pub a: Option<SlotRecord>,
    pub b: Option<SlotRecord>,
}

/// Read the current [`Status`].
pub fn status(paths: &UpgradePaths, host: &mut dyn Host) -> Result<Status, StageError> {
    let booted = read_booted(paths)?;
    let env = read_grubenv(paths, host)?;
    Ok(Status {
        booted,
        state: state::derive(booted, &env),
        env,
        a: record(paths, Slot::A),
        b: record(paths, Slot::B),
    })
}

fn read_booted(paths: &UpgradePaths) -> Result<Booted, StageError> {
    let cmdline = std::fs::read_to_string(paths.cmdline()).context(ReadSnafu {
        path: paths.cmdline(),
    })?;
    slot::booted(&cmdline).context(NotBootedFromSlotSnafu)
}

/// Mount ARETE-BOOT read-only and return its grubenv; a damaged block
/// reads as empty.
fn read_grubenv(paths: &UpgradePaths, host: &mut dyn Host) -> Result<grubenv::GrubEnv, StageError> {
    let device = host.device_of("ARETE-BOOT")?;
    unmount_stale(host, &paths.boot_mount())?;
    host.mount(&device, &paths.boot_mount(), &["ro"])?;
    let env = grubenv::read(&paths.grubenv()).unwrap_or_default();
    host.umount(&paths.boot_mount())?;
    Ok(env)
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
    let mut file = &image.file;
    file.seek(SeekFrom::Start(image.rootfs.offset))
        .context(ReadSnafu { path: &image.path })?;
    let mut reader = HashingReader {
        inner: file.take(image.rootfs.size),
        hasher: Sha256::new(),
    };
    host.extract(&mut reader, dir)?;
    // Drain anything tar did not read, so the hash covers the member.
    std::io::copy(&mut reader, &mut std::io::sink()).context(ReadSnafu { path: &image.path })?;
    let digest = super::hex(&reader.hasher.finalize());
    ensure!(
        digest.eq_ignore_ascii_case(&image.rootfs_sha256),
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

    #[snafu(display("{slot} holds no complete image; stage one first with arete-upgrade FILE"))]
    NothingStaged { slot: Slot },

    #[snafu(display("no readable ARETE_BUILD_ID in /etc/arete-release"))]
    NoBuildId,

    #[snafu(display("{source}"))]
    GrubEnv { source: GrubEnvError },

    #[snafu(display(
        "{label} is {}, which is not on the disk holding ARETE-BOOT; not writing it",
        device.display()
    ))]
    OtherDisk { label: &'static str, device: PathBuf },

    #[snafu(display("{action} refused: {state}"))]
    WrongState { action: &'static str, state: State },

    #[snafu(display("another arete-upgrade is staging or activating"))]
    Busy,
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
        mounted: Vec<PathBuf>,
        /// Labels whose partition is on another disk.
        elsewhere: Vec<&'static str>,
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
        fn mount(&mut self, device: &Path, dir: &Path, options: &[&str]) -> Result<(), StageError> {
            let mut call = format!("mount {}", device.display());
            if !options.is_empty() {
                call = format!("{call} {}", options.join(","));
            }
            self.calls.push(call);
            ensure!(
                !self.mounted.iter().any(|d| d == dir),
                CommandSnafu {
                    command: "mount",
                    stderr: "already mounted"
                }
            );
            self.mounted.push(dir.to_owned());
            Ok(())
        }
        fn umount(&mut self, dir: &Path) -> Result<(), StageError> {
            self.calls.push("umount".into());
            self.mounted.retain(|d| d != dir);
            Ok(())
        }
        fn is_mounted(&mut self, dir: &Path) -> Result<bool, StageError> {
            Ok(self.mounted.iter().any(|d| d == dir))
        }
        fn disk_of(&mut self, device: &Path) -> Result<String, StageError> {
            let label = device.file_name().unwrap().to_str().unwrap();
            Ok(if self.elsewhere.contains(&label) {
                "usb".into()
            } else {
                "ssd".into()
            })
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
        let paths = UpgradePaths::under(root);
        set_env(&paths, &[("slot_active", slot)]);
        (paths, image)
    }

    fn set_env(paths: &UpgradePaths, vars: &[(&str, &str)]) {
        std::fs::create_dir_all(paths.grubenv().parent().unwrap()).unwrap();
        let mut env = grubenv::GrubEnv::default();
        for (k, v) in vars {
            env.set(k, v).unwrap();
        }
        grubenv::write(&paths.grubenv(), &env).unwrap();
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
                "device_of ARETE-BOOT",
                "mount /dev/ARETE-BOOT",
                "sync",
                "umount",
                "sync",
                "device_of ARETE-B",
                "device_of ARETE-BOOT",
                "mkfs /dev/ARETE-B ARETE-B",
                "mount /dev/ARETE-B nosuid,nodev",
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

    /// Bytes changed in place after the check are caught by the
    /// re-hash; a file renamed over the path is never read.
    #[test]
    fn extract_reads_the_verified_file() {
        let signer = signer();
        let (paths, image_path) = scratch("changed", "a", &signer);
        let trust = || Trust::Keys(std::slice::from_ref(&signer.trusted));

        let image = image::verify(&image_path, trust()).unwrap();
        let other = paths.root.join("other.bin");
        std::fs::write(&other, b"not this").unwrap();
        std::fs::rename(&other, &image_path).unwrap();
        let mut host = FakeHost::default();
        extract_rootfs(&mut host, &image, &paths.slot_mount()).unwrap();
        assert_eq!(host.extracted, rest()[2].1);

        std::fs::write(&image_path, signed_bin(&signer)).unwrap();
        let image = image::verify(&image_path, trust()).unwrap();
        let mut data = std::fs::read(&image_path).unwrap();
        data[image.rootfs.offset as usize] ^= 1;
        std::fs::OpenOptions::new()
            .write(true)
            .open(&image_path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &data))
            .unwrap();
        let err = extract_rootfs(&mut FakeHost::default(), &image, &paths.slot_mount()).unwrap_err();
        assert!(matches!(err, StageError::ChangedSinceVerify), "{err}");
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    #[test]
    fn a_second_upgrade_is_refused_while_one_runs() {
        let signer = signer();
        let (paths, image) = scratch("busy", "a", &signer);
        let held = lock(&paths).unwrap();
        let mut host = FakeHost::default();
        let err = stage(&paths, &mut host, &image, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(matches!(err, StageError::Busy), "{err}");
        assert!(host.calls.is_empty(), "{:?}", host.calls);
        drop(held);
        let paths = activatable("busy-activate");
        let _held = lock(&paths).unwrap();
        let err = activate(&paths, &mut FakeHost::default()).unwrap_err();
        assert!(matches!(err, StageError::Busy), "{err}");
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    /// A second disk carrying the label is never formatted.
    #[test]
    fn a_slot_label_on_another_disk_is_refused() {
        let signer = signer();
        let (paths, image) = scratch("other-disk", "a", &signer);
        let mut host = FakeHost {
            elsewhere: vec!["ARETE-B"],
            ..Default::default()
        };
        let err = stage(&paths, &mut host, &image, Trust::Keys(&[signer.trusted])).unwrap_err();
        assert!(matches!(err, StageError::OtherDisk { .. }), "{err}");
        assert!(!host.calls.iter().any(|c| c.starts_with("mkfs")), "{:?}", host.calls);
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    #[test]
    fn status_mounts_arete_boot_read_only() {
        let signer = signer();
        let (paths, _) = scratch("status", "a", &signer);
        let mut host = FakeHost::default();
        let status = status(&paths, &mut host).unwrap();
        assert_eq!(status.state, State::Steady { active: Slot::A });
        assert_eq!(
            host.calls,
            ["device_of ARETE-BOOT", "mount /dev/ARETE-BOOT ro", "umount"]
        );
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    /// A killed stage left the slot and ARETE-BOOT mounted: the next
    /// stage unmounts both first.
    #[test]
    fn stale_mounts_are_unmounted_first() {
        let signer = signer();
        let (paths, image) = scratch("stale-mounts", "a", &signer);
        let mut host = FakeHost {
            mounted: vec![paths.slot_mount(), paths.boot_mount()],
            ..Default::default()
        };

        stage(&paths, &mut host, &image, Trust::Keys(&[signer.trusted])).unwrap();

        assert!(host.mounted.is_empty(), "{:?}", host.mounted);
        assert_eq!(
            host.calls[..3],
            ["device_of ARETE-BOOT", "umount", "mount /dev/ARETE-BOOT"]
        );
        assert!(record(&paths, Slot::B).is_some());
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    /// tar that quits early is reported with its own stderr, not as a
    /// broken pipe. Runs the host's tar.
    #[test]
    fn tar_quitting_early_reports_its_own_error() {
        let dir = std::env::temp_dir().join(format!("areted-tar-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let garbage = vec![0x5au8; 4 << 20];
        let err = System
            .extract(&mut garbage.as_slice(), &dir)
            .unwrap_err();
        assert!(
            matches!(&err, StageError::Command { stderr, .. } if !stderr.is_empty()),
            "{err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A root booted from slot A with B staged, a config.json, and the
    /// installer's grubenv.
    fn activatable(tag: &str) -> UpgradePaths {
        let signer = signer();
        let (paths, _) = scratch(tag, "a", &signer);
        old_record(&paths, Slot::B);
        std::fs::create_dir_all(paths.root.join("etc")).unwrap();
        std::fs::write(paths.release(), "ARETE_BUILD_ID=20261129-running\n").unwrap();
        std::fs::create_dir_all(paths.config_json().parent().unwrap()).unwrap();
        std::fs::write(paths.config_json(), r#"{"system": {}}"#).unwrap();
        paths
    }

    #[test]
    fn activate_saves_the_config_and_sets_slot_try() {
        let paths = activatable("activate");
        let mut host = FakeHost::default();

        let activated = activate(&paths, &mut host).unwrap();

        assert_eq!(activated.slot, Slot::B);
        assert_eq!(activated.from_build, "20261129-running");
        assert_eq!(
            host.calls,
            [
                "device_of ARETE-BOOT",
                "mount /dev/ARETE-BOOT",
                "sync",
                "umount"
            ]
        );
        let env = grubenv::read(&paths.grubenv()).unwrap();
        assert_eq!(env.get("slot_try"), Some("b"));
        assert_eq!(env.get("slot_active"), Some("a"));
        assert_eq!(
            std::fs::read_to_string(paths.config_snapshot("20261129-running")).unwrap(),
            r#"{"system": {}}"#
        );
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    /// Activating needs a complete image in the other slot.
    #[test]
    fn activate_without_a_staged_image_changes_nothing() {
        let paths = activatable("nothing-staged");
        std::fs::remove_file(paths.record(Slot::B)).unwrap();
        let before = std::fs::read(paths.grubenv()).unwrap();
        let mut host = FakeHost::default();

        let err = activate(&paths, &mut host).unwrap_err();

        assert!(
            matches!(err, StageError::NothingStaged { slot: Slot::B }),
            "{err}"
        );
        assert!(host.calls.is_empty());
        assert_eq!(std::fs::read(paths.grubenv()).unwrap(), before);
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    #[test]
    fn activate_replaces_a_damaged_grubenv() {
        let paths = activatable("damaged-env");
        std::fs::write(paths.grubenv(), [0xffu8; 1024]).unwrap();
        activate(&paths, &mut FakeHost::default()).unwrap();
        let env = grubenv::read(&paths.grubenv()).unwrap();
        assert_eq!(env.get("slot_try"), Some("b"));
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    /// A trial boot of B: A is where the next reboot goes, so it must
    /// not be overwritten.
    #[test]
    fn staging_during_a_trial_is_refused() {
        let signer = signer();
        let (paths, image) = scratch("trial", "b", &signer);
        std::fs::write(paths.cmdline(), "arete.slot=b arete.trial=1\n").unwrap();
        set_env(&paths, &[("slot_active", "a"), ("slot_try", "")]);
        old_record(&paths, Slot::A);
        let mut host = FakeHost::default();

        let err = stage(&paths, &mut host, &image, Trust::Keys(&[signer.trusted])).unwrap_err();

        assert!(
            matches!(
                err,
                StageError::WrongState {
                    state: State::Trial { .. },
                    ..
                }
            ),
            "{err}"
        );
        assert!(
            !host.calls.iter().any(|c| c.starts_with("mkfs")),
            "{:?}",
            host.calls
        );
        assert_eq!(record(&paths, Slot::A).unwrap().build_id, "old");
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    /// Armed for B and B is restaged: slot_try goes first, so a power
    /// cut mid-write cannot trial-boot a half-written slot.
    #[test]
    fn staging_while_armed_unsets_slot_try() {
        let signer = signer();
        let (paths, image) = scratch("armed", "a", &signer);
        set_env(&paths, &[("slot_active", "a"), ("slot_try", "b")]);
        stage(
            &paths,
            &mut FakeHost::default(),
            &image,
            Trust::Keys(&[signer.trusted]),
        )
        .unwrap();
        let env = grubenv::read(&paths.grubenv()).unwrap();
        assert_eq!(env.get("slot_try"), None);
        assert_eq!(env.get("slot_active"), Some("a"));
        std::fs::remove_dir_all(&paths.root).unwrap();
    }

    #[test]
    fn activating_off_the_active_slot_is_refused() {
        let paths = activatable("off-active");
        // GRUB fell back to A past a broken B.
        set_env(&paths, &[("slot_active", "b")]);
        let err = activate(&paths, &mut FakeHost::default()).unwrap_err();
        assert!(
            matches!(
                err,
                StageError::WrongState {
                    state: State::OffActive { .. },
                    ..
                }
            ),
            "{err}"
        );
        assert!(!paths.config_snapshot("20261129-running").exists());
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
