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

/// Where staging reads and writes.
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

    /// The upgrade log: one line per action, for people to read.
    pub fn log(&self) -> PathBuf {
        self.path("mnt/config/arete-upgrade.log")
    }

    pub fn lock(&self) -> PathBuf {
        self.upgrade_dir().join("lock")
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

/// Return the block device holding the filesystem labelled `label`.
fn device_of(label: &str) -> Result<PathBuf, StageError> {
    run(Command::new("findfs").arg(format!("LABEL={label}"))).map(PathBuf::from)
}

/// Make an empty ext4 filesystem labelled `label` on `device`.
fn mkfs(device: &Path, label: &str) -> Result<(), StageError> {
    run(Command::new("mkfs.ext4")
        .args(["-F", "-q", "-L", label, "-O", EXT4_FEATURES])
        .arg(device))
    .map(drop)
}

/// Mount `device` at `dir` with mount options (`-o`), if any.
fn mount(device: &Path, dir: &Path, options: &[&str]) -> Result<(), StageError> {
    let mut command = Command::new("mount");
    if !options.is_empty() {
        command.arg("-o").arg(options.join(","));
    }
    run(command.arg(device).arg(dir)).map(drop)
}

fn umount(dir: &Path) -> Result<(), StageError> {
    run(Command::new("umount").arg(dir)).map(drop)
}

/// Return the name of the disk that holds the partition `device`.
fn disk_of(device: &Path) -> Result<String, StageError> {
    // A partition's sysfs directory sits inside its disk's.
    let sys = Path::new("/sys/class/block").join(device.file_name().unwrap_or_default());
    let real = std::fs::canonicalize(&sys).context(ReadSnafu { path: &sys })?;
    Ok(real
        .parent()
        .and_then(Path::file_name)
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default())
}

/// Return whether a filesystem is mounted at `dir`.
fn is_mounted(dir: &Path) -> Result<bool, StageError> {
    let mounts = Path::new("/proc/self/mounts");
    let table = std::fs::read_to_string(mounts).context(ReadSnafu { path: mounts })?;
    let dir = dir.to_string_lossy();
    Ok(table
        .lines()
        .any(|line| line.split(' ').nth(1) == Some(dir.as_ref())))
}

/// Extract the gzipped tarball read from `tarball` into `dir`,
/// keeping permissions.
fn extract(tarball: &mut dyn Read, dir: &Path) -> Result<(), StageError> {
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

fn sync() -> Result<(), StageError> {
    run(&mut Command::new("sync")).map(drop)
}

/// The result of a successful [`stage`].
#[derive(Debug, Clone, PartialEq)]
pub struct Staged {
    pub slot: Slot,
    pub record: SlotRecord,
}

/// Verify the image at `image_path` and write it into the slot that is
/// not running.
pub fn stage(paths: &UpgradePaths, image_path: &Path, trust: Trust) -> Result<Staged, StageError> {
    let booted = read_booted(paths)?;
    let _lock = lock(paths)?;
    let image = image::verify(image_path, trust).context(ImageSnafu)?;
    let target = booted.slot.other();
    // Staging is allowed only while running the active slot. When the
    // next boot was set to try the target, unset that first: the slot is
    // about to be rewritten.
    with_grubenv(paths, |env| match state::derive(booted, env) {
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

    let device = device_of(target.label())?;
    let boot = device_of("ARETE-BOOT")?;
    ensure!(
        disk_of(&device)? == disk_of(&boot)?,
        OtherDiskSnafu {
            label: target.label(),
            device
        }
    );
    let record =
        write_slot(paths, &image, target, &device).map_err(|source| StageError::Erased {
            slot: target,
            source: Box::new(source),
        })?;
    Ok(Staged {
        slot: target,
        record,
    })
}

/// Erase `target` and write the image into it, then record it.
fn write_slot(
    paths: &UpgradePaths,
    image: &VerifiedImage,
    target: Slot,
    device: &Path,
) -> Result<SlotRecord, StageError> {
    match std::fs::remove_file(paths.record(target)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).context(WriteSnafu {
                path: paths.record(target),
            });
        }
    }
    sync()?;
    unmount_stale(&paths.slot_mount())?;
    mkfs(device, target.label())?;
    // Setuid bits and device nodes stay inert while the slot is written.
    mount(device, &paths.slot_mount(), &["nosuid", "nodev"])?;
    let extracted = extract_rootfs(image, &paths.slot_mount());
    let synced = sync();
    let unmounted = umount(&paths.slot_mount());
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
    Ok(record)
}

/// What [`activate`] set up.
#[derive(Debug, Clone, PartialEq)]
pub struct Activated {
    pub slot: Slot,
    pub record: SlotRecord,
    /// The running build.
    pub from_build: String,
}

/// Make the next boot try the staged slot once by setting `slot_try`
/// in grubenv. The caller reboots.
pub fn activate(paths: &UpgradePaths) -> Result<Activated, StageError> {
    let booted = read_booted(paths)?;
    let _lock = lock(paths)?;
    let target = booted.slot.other();
    let staged = record(paths, target).context(NothingStagedSnafu { slot: target })?;
    let from_build = paths.build_id().context(NoBuildIdSnafu)?;

    with_grubenv(paths, |env| {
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
    change: impl FnOnce(&mut grubenv::GrubEnv) -> Result<bool, StageError>,
) -> Result<(), StageError> {
    let device = device_of("ARETE-BOOT")?;
    unmount_stale(&paths.boot_mount())?;
    mount(&device, &paths.boot_mount(), &[])?;
    let mut env = grubenv::read(&paths.grubenv()).unwrap_or_default();
    let changed = change(&mut env).and_then(|write| {
        if write {
            grubenv::write(&paths.grubenv(), &env).context(GrubEnvSnafu)?;
        }
        Ok(())
    });
    let synced = sync();
    let unmounted = umount(&paths.boot_mount());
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
fn unmount_stale(dir: &Path) -> Result<(), StageError> {
    if is_mounted(dir)? {
        umount(dir)?;
    }
    Ok(())
}

/// Append `line` to the upgrade log, after the UTC time.
pub fn log(paths: &UpgradePaths, line: &str) -> std::io::Result<()> {
    use std::io::Write;
    let t = time::OffsetDateTime::now_utc();
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths.log())?;
    writeln!(
        file,
        "{}-{:02}-{:02}T{:02}:{:02}:{:02}Z {line}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// Return the last `n` lines of the upgrade log.
pub fn log_tail(paths: &UpgradePaths, n: usize) -> Vec<String> {
    let text = std::fs::read_to_string(paths.log()).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..]
        .iter()
        .map(|l| l.to_string())
        .collect()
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
pub fn status(paths: &UpgradePaths) -> Result<Status, StageError> {
    let booted = read_booted(paths)?;
    let env = read_grubenv(paths)?;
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
fn read_grubenv(paths: &UpgradePaths) -> Result<grubenv::GrubEnv, StageError> {
    let device = device_of("ARETE-BOOT")?;
    unmount_stale(&paths.boot_mount())?;
    mount(&device, &paths.boot_mount(), &["ro"])?;
    let env = grubenv::read(&paths.grubenv()).unwrap_or_default();
    umount(&paths.boot_mount())?;
    Ok(env)
}

/// Return the completion record for `slot`, if it holds a whole image.
pub fn record(paths: &UpgradePaths, slot: Slot) -> Option<SlotRecord> {
    let data = std::fs::read(paths.record(slot)).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Stream the rootfs member into `dir`, hashing it again on the way: a
/// file changed after [`image::verify`] must not be staged.
fn extract_rootfs(image: &VerifiedImage, dir: &Path) -> Result<(), StageError> {
    let mut file = &image.file;
    file.seek(SeekFrom::Start(image.rootfs.offset))
        .context(ReadSnafu { path: &image.path })?;
    let mut reader = HashingReader {
        inner: file.take(image.rootfs.size),
        hasher: Sha256::new(),
    };
    extract(&mut reader, dir)?;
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
    OtherDisk {
        label: &'static str,
        device: PathBuf,
    },

    #[snafu(display("{action} refused: {state}"))]
    WrongState { action: &'static str, state: State },

    #[snafu(display("another arete-upgrade is staging or activating"))]
    Busy,

    #[snafu(display("{slot} is erased and holds no usable image: {source}"))]
    Erased { slot: Slot, source: Box<StageError> },
}
