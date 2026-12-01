//! The upgrade commands: write a verified image into the slot that is
//! not running and boot it once, roll back to the image already
//! there, cancel a pending trial, and report where the switch stands.
//! Follows the rules in the module doc of [`super`]: a label means a
//! whole image, grubenv last, never write the slot the next reboot
//! goes to.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use snafu::prelude::*;

use super::grubenv::{self, GrubEnvError};
use super::image::{self, ImageError, Trust, VerifiedImage};
use super::slot::{self, Booted, Slot, State};

/// The ext4 features every slot gets, whichever mkfs makes it: what
/// ONIE's e2fsprogs 1.42 makes by default (onie/install.sh, section 6).
/// GRUB is installed once and never upgraded, so a slot must never use
/// a feature it cannot read.
pub const EXT4_FEATURES: &str = "none,has_journal,ext_attr,resize_inode,dir_index,filetype,\
                                 extent,64bit,flex_bg,sparse_super,large_file,huge_file,\
                                 uninit_bg,dir_nlink,extra_isize";

/// The upgrade log: one line per action, for people to read.
pub const LOG: &str = "/mnt/config/arete-upgrade.log";

/// Present once this boot's slot was confirmed; the trial timer
/// (init.d/arete-trial) reboots a trial without it.
const CONFIRMED: &str = "/run/arete-confirmed";

/// The upgrade lock, shared with arete-reinstall.
const LOCK: &str = "/run/arete-upgrade.lock";

/// Where the target slot is mounted while it is written.
const SLOT_MOUNT: &str = "/mnt/slot";

/// Where ARETE-BOOT is mounted read-only from boot on.
const BOOT_MOUNT: &str = "/mnt/arete-boot";

const GRUBENV: &str = "/mnt/arete-boot/grub/grubenv";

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

/// Make an empty, unlabelled ext4 filesystem on `device`.
fn mkfs(device: &Path) -> Result<(), StageError> {
    run(Command::new("mkfs.ext4")
        .args(["-F", "-q", "-O", EXT4_FEATURES])
        .arg(device))
    .map(drop)
}

/// Set the filesystem label of `device`.
fn set_label(device: &Path, label: &str) -> Result<(), StageError> {
    run(Command::new("e2label").arg(device).arg(label)).map(drop)
}

/// Return whether `device` holds a whole image of `slot`: its
/// filesystem carries the slot's label.
fn holds_image(device: &Path, slot: Slot) -> bool {
    run(Command::new("e2label").arg(device)).is_ok_and(|label| label == slot.label())
}

/// Mount `device` at `dir` with mount options (`-o`), if any.
fn mount(device: &Path, dir: &Path, options: &[&str]) -> Result<(), StageError> {
    let mut command = Command::new("mount");
    if !options.is_empty() {
        command.arg("-o").arg(options.join(","));
    }
    run(command.arg(device).arg(dir)).map(drop)
}

/// Remount the filesystem at `dir` with `mode`: `rw` or `ro`.
fn remount(dir: &Path, mode: &str) -> Result<(), StageError> {
    run(Command::new("mount")
        .args(["-o", &format!("remount,{mode}")])
        .arg(dir))
    .map(drop)
}

fn umount(dir: &Path) -> Result<(), StageError> {
    run(Command::new("umount").arg(dir)).map(drop)
}

/// Return the device of the slot that is not running: the partition
/// next to the one mounted at /media/root-ro (4 is slot A, 5 slot B).
fn other_slot_device(running: Slot) -> Result<PathBuf, StageError> {
    let root = mount_table()?
        .lines()
        .find_map(|line| {
            let mut fields = line.split(' ');
            let device = fields.next()?;
            (fields.next()? == "/media/root-ro").then(|| device.to_string())
        })
        .unwrap_or_default();
    let (own, other) = match running {
        Slot::A => ('4', '5'),
        Slot::B => ('5', '4'),
    };
    let stem = root
        .strip_suffix(own)
        .filter(|stem| stem.starts_with("/dev/") && !stem.ends_with(|c: char| c.is_ascii_digit()))
        .context(RootDeviceSnafu { device: &root })?;
    Ok(PathBuf::from(format!("{stem}{other}")))
}

/// Return /proc/self/mounts.
fn mount_table() -> Result<String, StageError> {
    let mounts = Path::new("/proc/self/mounts");
    std::fs::read_to_string(mounts).context(ReadSnafu { path: mounts })
}

/// Return whether a filesystem is mounted at `dir`.
fn is_mounted(dir: &Path) -> Result<bool, StageError> {
    let dir = dir.to_string_lossy();
    Ok(mount_table()?
        .lines()
        .any(|line| line.split(' ').nth(1) == Some(dir.as_ref())))
}

/// Return where `device` is mounted, if anywhere.
fn mount_point(device: &Path) -> Result<Option<String>, StageError> {
    let device = device.to_string_lossy();
    Ok(mount_table()?.lines().find_map(|line| {
        let mut fields = line.split(' ');
        let (dev, dir) = (fields.next()?, fields.next()?);
        (dev == device).then(|| dir.to_string())
    }))
}

/// Extract the gzipped tarball read from `tarball` into `dir`,
/// keeping permissions. tar's own messages go to stderr.
fn extract(tarball: &mut dyn Read, dir: &Path) -> Result<(), StageError> {
    let mut child = Command::new("tar")
        .args(["-xzpf", "-", "-C"])
        .arg(dir)
        .stdin(Stdio::piped())
        .spawn()
        .context(SpawnSnafu { command: "tar" })?;
    let copied = std::io::copy(tarball, child.stdin.as_mut().unwrap());
    drop(child.stdin.take());
    let status = child.wait().context(SpawnSnafu { command: "tar" })?;
    ensure!(
        status.success(),
        CommandSnafu {
            command: "tar -xzpf -",
            stderr: "see its messages above"
        }
    );
    copied.map(drop).context(SpawnSnafu { command: "tar" })
}

fn sync() -> Result<(), StageError> {
    run(&mut Command::new("sync")).map(drop)
}

/// The result of a successful [`upgrade`].
#[derive(Debug, Clone, PartialEq)]
pub struct Upgraded {
    pub slot: Slot,
    pub build_id: String,
    /// The key that signed the image; `None` if written with the
    /// signature check skipped.
    pub signed_by: Option<String>,
}

/// Verify the image at `image_path`, write it into the slot that is
/// not running, and make the next boot try it once.
pub fn upgrade(image_path: &Path, trust: Trust) -> Result<Upgraded, StageError> {
    let booted = read_booted()?;
    let _lock = lock()?;
    let image = image::verify(image_path, trust).context(ImageSnafu)?;
    let target = booted.slot.other();
    let device = other_slot_device(booted.slot)?;
    unmount_stale(Path::new(SLOT_MOUNT))?;
    if let Some(dir) = mount_point(&device)? {
        return SlotMountedSnafu { slot: target, dir }.fail();
    }
    // A trial of the target that is already set goes first: the slot is
    // about to be rewritten.
    with_grubenv(|env| {
        require_active(booted, env, "upgrading")?;
        let set = env.get("slot_try").is_some();
        env.unset("slot_try");
        Ok(set)
    })?;
    // Logged first, so a run killed while writing still leaves a line.
    let _ = log(&format!(
        "arete-upgrade: writing build {} into {target}",
        image.build_id
    ));
    write_slot(&image, target, &device).map_err(|source| StageError::Erased {
        slot: target,
        source: Box::new(source),
    })?;
    arm(target).map_err(|source| StageError::NotArmed {
        slot: target,
        source: Box::new(source),
    })?;
    Ok(Upgraded {
        slot: target,
        build_id: image.build_id.clone(),
        signed_by: image.signed_by.clone(),
    })
}

/// Erase `target`, write the image into it, and label it last.
fn write_slot(image: &VerifiedImage, target: Slot, device: &Path) -> Result<(), StageError> {
    let dir = Path::new(SLOT_MOUNT);
    // Label off first: a power cut inside mkfs can leave the old superblock.
    if holds_image(device, target) {
        set_label(device, "")?;
    }
    mkfs(device)?;
    // Setuid bits and device nodes stay inert while the slot is written.
    mount(device, dir, &["nosuid", "nodev"])?;
    let extracted = extract_rootfs(image, dir);
    let synced = sync();
    let unmounted = umount(dir);
    extracted?;
    synced?;
    unmounted?;
    set_label(device, target.label())
}

/// Make the next boot try the image already in the other slot once.
/// Returns that slot.
pub fn rollback() -> Result<Slot, StageError> {
    let booted = read_booted()?;
    let _lock = lock()?;
    let target = booted.slot.other();
    require_active(booted, &read_grubenv()?, "rolling back")?;
    ensure!(
        holds_image(&other_slot_device(booted.slot)?, target),
        NoImageSnafu { slot: target }
    );
    arm(target)?;
    Ok(target)
}

/// Remove a trial set for the next boot. Returns whether one was set.
pub fn cancel() -> Result<bool, StageError> {
    let booted = read_booted()?;
    let _lock = lock()?;
    let mut armed = false;
    with_grubenv(|env| {
        armed = matches!(require_active(booted, env, "cancelling")?, State::Armed { .. });
        let set = env.get("slot_try").is_some();
        env.unset("slot_try");
        Ok(set)
    })?;
    Ok(armed)
}

/// Keep the slot this boot is running: make it the active one, remove
/// `slot_try`, and mark this boot confirmed. Returns the slot.
pub fn confirm() -> Result<Slot, StageError> {
    let booted = read_booted()?;
    let _lock = lock()?;
    with_grubenv(|env| {
        let state = slot::derive(booted, env);
        ensure!(
            matches!(state, State::Unconfirmed { .. }),
            NothingToConfirmSnafu { state }
        );
        env.set("slot_active", booted.slot.name()).context(GrubEnvSnafu)?;
        env.unset("slot_try");
        Ok(true)
    })?;
    // The slot is active now, so a trial timer that still fires reboots into it.
    if let Err(e) = std::fs::write(CONFIRMED, b"") {
        eprintln!("warning: could not write {CONFIRMED}: {e}");
    }
    Ok(booted.slot)
}

/// Set `slot_try` to `target`, re-checking that the running slot is
/// the active one.
fn arm(target: Slot) -> Result<(), StageError> {
    let booted = read_booted()?;
    with_grubenv(|env| {
        require_active(booted, env, "arming")?;
        env.set("slot_try", target.name()).context(GrubEnvSnafu)?;
        Ok(true)
    })
}

/// Return the state, or refuse `action` unless the running slot is the
/// active one.
fn require_active(booted: Booted, env: &grubenv::GrubEnv, action: &'static str) -> Result<State, StageError> {
    match slot::derive(booted, env) {
        state @ (State::Steady { .. } | State::Armed { .. }) => Ok(state),
        state => WrongStateSnafu { action, state }.fail(),
    }
}

/// Run `change` on grubenv. When it returns true, remount ARETE-BOOT
/// read-write, write the result back, and remount it read-only. A
/// failed remount to read-only is a warning.
fn with_grubenv(
    change: impl FnOnce(&mut grubenv::GrubEnv) -> Result<bool, StageError>,
) -> Result<(), StageError> {
    let mut env = read_grubenv()?;
    if !change(&mut env)? {
        return Ok(());
    }
    remount(Path::new(BOOT_MOUNT), "rw")?;
    let written = grubenv::write(Path::new(GRUBENV), &env).context(GrubEnvSnafu);
    if let Err(e) = remount(Path::new(BOOT_MOUNT), "ro") {
        eprintln!("warning: ARETE-BOOT is still read-write: {e}");
    }
    written
}

/// Take the upgrade lock; it is held until the returned file is
/// dropped.
fn lock() -> Result<File, StageError> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(LOCK)
        .context(WriteSnafu { path: LOCK })?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => BusySnafu.fail(),
        Err(std::fs::TryLockError::Error(e)) => Err(e).context(WriteSnafu { path: LOCK }),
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
pub fn log(line: &str) -> std::io::Result<()> {
    use std::io::Write;
    let t = time::OffsetDateTime::now_utc();
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(LOG)?;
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
pub fn log_tail(n: usize) -> Vec<String> {
    let text = std::fs::read_to_string(LOG).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..]
        .iter()
        .map(|l| l.to_string())
        .collect()
}

/// Where the switch stands: how it booted, grubenv, the derived state
/// and whether the other slot holds an image.
#[derive(Debug, Clone, PartialEq)]
pub struct Status {
    pub booted: Booted,
    pub env: grubenv::GrubEnv,
    pub state: State,
    pub other_holds_image: bool,
}

/// Read the current [`Status`].
pub fn status() -> Result<Status, StageError> {
    let booted = read_booted()?;
    let env = read_grubenv()?;
    Ok(Status {
        booted,
        state: slot::derive(booted, &env),
        env,
        other_holds_image: holds_image(&other_slot_device(booted.slot)?, booted.slot.other()),
    })
}

fn read_booted() -> Result<Booted, StageError> {
    let cmdline = std::fs::read_to_string("/proc/cmdline").context(ReadSnafu {
        path: "/proc/cmdline",
    })?;
    slot::booted(&cmdline).context(NotBootedFromSlotSnafu)
}

/// Return grubenv from the mounted ARETE-BOOT; a damaged block reads
/// as empty, as GRUB treats it.
fn read_grubenv() -> Result<grubenv::GrubEnv, StageError> {
    ensure!(is_mounted(Path::new(BOOT_MOUNT))?, BootNotMountedSnafu);
    Ok(grubenv::read(Path::new(GRUBENV)).unwrap_or_default())
}

/// Extract the rootfs member of the verified file into `dir`.
fn extract_rootfs(image: &VerifiedImage, dir: &Path) -> Result<(), StageError> {
    let mut file = &image.file;
    file.seek(SeekFrom::Start(image.rootfs.offset))
        .context(ReadSnafu { path: &image.path })?;
    extract(&mut file.take(image.rootfs.size), dir)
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

    #[snafu(display("nothing to confirm: {state}"))]
    NothingToConfirm { state: State },

    #[snafu(display("{slot} holds no complete image"))]
    NoImage { slot: Slot },

    #[snafu(display("{source}"))]
    GrubEnv { source: GrubEnvError },

    #[snafu(display("{action} refused: {state}"))]
    WrongState { action: &'static str, state: State },

    #[snafu(display(
        "the running root is {device:?}, not partition 4 or 5 of a disk as the slot says"
    ))]
    RootDevice { device: String },

    #[snafu(display("ARETE-BOOT is not mounted at /mnt/arete-boot"))]
    BootNotMounted,

    #[snafu(display("{slot} is mounted at {dir}; unmount it first"))]
    SlotMounted { slot: Slot, dir: String },

    #[snafu(display("another arete-upgrade is staging or activating"))]
    Busy,

    #[snafu(display("{slot} is erased and holds no usable image: {source}"))]
    Erased { slot: Slot, source: Box<StageError> },

    #[snafu(display(
        "{slot} holds the new image, but the next boot was not set to try it: {source} \
         (arm it with arete-upgrade --rollback)"
    ))]
    NotArmed { slot: Slot, source: Box<StageError> },
}
