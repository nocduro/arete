//! Atomic, owner-only file writes.
//!
//! All the filesystem edge cases live here so callers don't carry them:
//! temp-file modes, fsync ordering, and empty parent paths. Callers get
//! one guarantee: after `atomic_write_private` returns Ok, the file
//! holds exactly the new bytes with mode 0600, survives a power cut,
//! and was never observable in a partial state.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Write `bytes` to `path` atomically (temp file, fsync, rename) with
/// mode 0600, so a power cut mid-write can't corrupt the file and no
/// other user can ever read it.
///
/// The temp file is 0600 before anything is written to it: a
/// default-mode temp file would expose the contents for the width of
/// the write and then hand that mode to the real file on rename.
/// `mode()` only applies on create, so a leftover temp file from an
/// interrupted earlier write is chmodded explicitly.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let write = || -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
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
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, b"stale").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();

        atomic_write_private(&path, b"secret").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "file is readable beyond its owner");
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");

        std::fs::remove_file(&path).unwrap();
    }
}
