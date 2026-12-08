//! Atomic file writes (temp file, fsync, rename, dir fsync).

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Write `bytes` to `path` atomically with permissions `mode`.
/// Chmods explicitly because `OpenOptions::mode` only applies on creation.
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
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
        // Fsync parent directory so the rename itself survives a power cut.
        std::fs::File::open(parent_dir(path))?.sync_all()?;
        Ok(())
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// [`atomic_write`] with mode `0600` (for files with password hashes).
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    atomic_write(path, bytes, 0o600)
}

/// Append `.tmp` rather than replacing the existing extension.
fn tmp_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    name.into()
}

/// Parent directory for fsync; maps a bare filename's empty parent to `.`.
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

    #[test]
    fn parent_dir_of_a_bare_filename_is_the_cwd() {
        assert_eq!(parent_dir(Path::new("config.json")), Path::new("."));
        assert_eq!(
            parent_dir(Path::new("/etc/areted/config.json")),
            Path::new("/etc/areted")
        );
        assert_eq!(parent_dir(Path::new("./config.json")), Path::new("."));
    }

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

    #[test]
    fn requested_mode_is_honoured() {
        let path = temp_path("mode");
        let _ = std::fs::remove_file(&path);

        atomic_write(&path, b"leaf-01\n", 0o644).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);

        std::fs::remove_file(&path).unwrap();
    }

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

    // Assumes tests don't run as root (which ignores directory permissions).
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
