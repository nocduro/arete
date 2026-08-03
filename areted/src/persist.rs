//! Atomic file writes.
//!
//! All the filesystem edge cases live here so callers don't carry them:
//! temp-file modes, fsync ordering, and empty parent paths. Callers get
//! one guarantee: after [`atomic_write`] returns Ok, the file holds
//! exactly the new bytes with the requested mode, survives a power cut,
//! and was never observable in a partial state.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Write `bytes` to `path` atomically (temp file, fsync, rename) with
/// mode `mode`, so a power cut mid-write can't corrupt the file.
///
/// The temp file gets `mode` before anything is written to it: a
/// default-mode temp file would expose the contents for the width of
/// the write and then hand that mode to the real file on rename.
/// `mode()` only applies on create, so a leftover temp file from an
/// interrupted earlier write is chmodded explicitly.
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    // Appended, not substituted for the existing extension: the system
    // apply writes /etc/dhcpcd.conf, and `with_extension` would aim the
    // temp file at /etc/dhcpcd.tmp — a different file's name.
    let tmp = tmp_path(path);
    let write = || -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        // Syncing the file only makes its *contents* durable; the rename
        // lives in the parent directory and can still be lost on a power
        // cut, silently reverting the write. Without this, "write
        // succeeded" doesn't mean "survives a reboot".
        std::fs::File::open(parent_dir(path))?.sync_all()?;
        Ok(())
    };
    write().inspect_err(|_| {
        // Don't leave a partial temp file lying around for someone to
        // find (and wonder about) during an incident.
        let _ = std::fs::remove_file(&tmp);
    })
}

/// [`atomic_write`] at mode 0600, for files no other user may ever read
/// — the config holds password hashes.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    atomic_write(path, bytes, 0o600)
}

/// The temp file `path` is staged through: `<path>.tmp`.
fn tmp_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    name.into()
}

/// The directory holding `path`, for fsyncing a rename into place.
///
/// A bare filename's parent is `Some("")`, not `None` — and gen_users
/// runs on exactly that, `config.json` relative to /etc/areted (the
/// daemon resolves its path against the cwd at startup). Opening `""`
/// fails, so the empty parent has to become `.` rather than be
/// skipped, or the directory sync silently never happens.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("areted-persist-{tag}-{}.dat", std::process::id()))
    }

    /// The daemon's config path is a bare filename relative to its
    /// working directory, and `Path::parent` reports that as `Some("")`
    /// rather than `None`. Treating the empty parent as "no directory"
    /// skips the post-rename fsync on exactly the path production uses.
    #[test]
    fn parent_dir_of_a_bare_filename_is_the_cwd() {
        assert_eq!(parent_dir(Path::new("config.json")), Path::new("."));
        assert_eq!(
            parent_dir(Path::new("/etc/areted/config.json")),
            Path::new("/etc/areted")
        );
        assert_eq!(parent_dir(Path::new("./config.json")), Path::new("."));
    }

    /// A leftover temp file from an interrupted write is the interesting
    /// case: `mode()` is a no-op when the file already exists, and the
    /// rename would hand its stale mode to the real file.
    #[test]
    fn written_file_is_not_group_or_world_readable() {
        let path = temp_path("perms");
        let _ = std::fs::remove_file(&path);
        let tmp = tmp_path(&path);
        std::fs::write(&tmp, b"stale").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();

        atomic_write_private(&path, b"secret").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "file is readable beyond its owner");
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");

        std::fs::remove_file(&path).unwrap();
    }

    /// The system apply writes world-readable files (/etc/hostname,
    /// /etc/dhcpcd.conf), so the requested mode has to be honoured rather
    /// than clamped to the config file's 0600 — a 0600 /etc/hostname would
    /// break every non-root reader of it.
    #[test]
    fn requested_mode_is_honoured() {
        let path = temp_path("mode");
        let _ = std::fs::remove_file(&path);

        atomic_write(&path, b"leaf-01\n", 0o644).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);

        std::fs::remove_file(&path).unwrap();
    }

    /// The temp file is `<path>.tmp`, appended rather than substituted for
    /// the extension: `with_extension` would stage /etc/dhcpcd.conf through
    /// /etc/dhcpcd.tmp, which is a different file's name.
    #[test]
    fn temp_path_appends_rather_than_replaces() {
        assert_eq!(
            tmp_path(Path::new("/etc/dhcpcd.conf")),
            Path::new("/etc/dhcpcd.conf.tmp")
        );
        assert_eq!(
            tmp_path(Path::new("/etc/hostname")),
            Path::new("/etc/hostname.tmp")
        );
    }

    /// The module's core guarantee, exercised on the failure path: a
    /// write that can't complete leaves the previous contents intact
    /// and no temp file behind. (Assumes the tests don't run as root,
    /// which ignores permission bits.)
    #[test]
    fn failed_write_leaves_the_previous_contents_intact() {
        let dir = std::env::temp_dir().join(format!("areted-persist-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("data");
        atomic_write_private(&path, b"old").unwrap();

        // Read-only directory: creating the temp file fails.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = atomic_write_private(&path, b"new");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        result.unwrap_err();
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert!(!tmp_path(&path).exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A failure after the temp file was written (here: the rename,
    /// because the target is a directory) must clean the temp file up
    /// rather than leave it for someone to find during an incident.
    #[test]
    fn failed_rename_cleans_up_the_temp_file() {
        let dir = std::env::temp_dir().join(format!("areted-persist-isdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("target");
        std::fs::create_dir(&path).unwrap(); // rename file -> dir fails

        atomic_write_private(&path, b"x").unwrap_err();

        assert!(!tmp_path(&path).exists());
        assert!(path.is_dir(), "the existing target must be untouched");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
