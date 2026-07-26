//! Switch configuration: one file, one transaction.
//!
//! [`Config`] is the whole desired state of the box, split into a
//! [`system`] section (the daemon and the OS around it) and a
//! [`dataplane`] section (the switching hardware). Both live in a single
//! JSON file so a commit is one atomic write and can't tear.
//!
//! [`ConfigStore`] is the only writer. It owns the running config, the
//! revert target, and the apply/rollback machinery — the transaction is
//! over the *whole* config, but each section only applies when it
//! actually changed, so editing a port doesn't re-run the system work.

pub mod dataplane;
pub mod device_map;
pub mod platforms_gen;
pub mod system;

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use netlink_arena::SwitchManager;
use serde::{Deserialize, Serialize};
use snafu::prelude::*;

use crate::config::dataplane::{DataplaneConfig, DataplaneError, ManagementDisabledSnafu};
use crate::config::system::{SystemChange, SystemConfig, SystemError};
use crate::state::ConfigPublisher;

/// The complete desired state of the switch.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub system: SystemConfig,
    #[serde(default)]
    pub dataplane: DataplaneConfig,
}

impl Config {
    /// Load from `path`. Returns `None` if the file doesn't exist.
    ///
    /// A file that exists but doesn't parse is an error rather than a
    /// fallback to defaults: silently starting from defaults would wipe
    /// the switch's real config on the next apply.
    pub fn load(path: &Path) -> Result<Option<Self>, PersistError> {
        let data = match std::fs::read_to_string(path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(PersistError::ReadFile {
                    source,
                    path: path.to_owned(),
                });
            }
        };
        let config: Self = serde_json::from_str(&data).context(ParseSnafu { path })?;
        config.system.validate().context(ValidateSnafu { path })?;
        Ok(Some(config))
    }

    /// Persist to `path` atomically (temp file, fsync, rename) so a power
    /// cut mid-write can't corrupt the stored config.
    ///
    /// The temp file is 0600 before anything is written to it: the
    /// system section holds password hashes, and a default-mode temp
    /// file would expose them for the width of the write and then hand
    /// that mode to the real config on rename. `mode()` only applies on
    /// create, so a leftover temp file is chmodded explicitly.
    pub fn save(&self, path: &Path) -> Result<(), PersistError> {
        let json = serde_json::to_vec_pretty(self).context(SerializeSnafu)?;
        let tmp = path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            file.write_all(&json)?;
            file.sync_all()?;
            std::fs::rename(&tmp, path)?;
            // Syncing the file only makes its *contents* durable; the
            // rename lives in the parent directory and can still be lost
            // on a power cut, silently reverting the commit. Without
            // this, "commit succeeded" doesn't mean "survives a reboot".
            std::fs::File::open(parent_dir(path))?.sync_all()?;
            Ok(())
        };
        write().context(WriteFileSnafu { path })
    }
}

/// The directory holding `path`, for fsyncing a rename into place.
///
/// A bare filename's parent is `Some("")`, not `None` — and the daemon
/// runs on exactly that, `config.json` relative to /etc/areted. Opening
/// `""` fails, so the empty parent has to become `.` rather than be
/// skipped, or the directory sync silently never happens in production.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// The single writer for [`Config`], and the owner of rollback.
///
/// `running` is what the box has been driven to. `last_good` is the
/// revert target; it tracks `running` today and diverges only once
/// commit-confirmed lands, where a candidate config becomes running
/// while `last_good` stays put until the operator confirms.
pub struct ConfigStore {
    running: Config,
    last_good: Config,
    path: PathBuf,
    /// Write half of the lock-free snapshot handlers read from.
    /// Republished on every successful commit, so it can never drift
    /// from `running`. Owning the sole [`ConfigPublisher`] makes this
    /// struct the only possible writer.
    published: ConfigPublisher,
}

impl ConfigStore {
    pub fn new(config: Config, path: impl Into<PathBuf>, published: ConfigPublisher) -> Self {
        Self {
            last_good: config.clone(),
            running: config,
            path: path.into(),
            published,
        }
    }

    /// The config the box is currently driven to.
    pub fn running(&self) -> &Config {
        &self.running
    }

    /// Whether the daemon is allowed to touch kernel network state.
    pub fn managed(&self) -> bool {
        self.running.system.manage_dataplane
    }

    /// Force a full re-apply of the running dataplane config, ignoring
    /// diffs. Used at boot and by the manual reconcile action, where the
    /// kernel — not the previous config — is what may have drifted.
    ///
    /// The system section is deliberately not re-applied: the daemon
    /// started with it, so there is nothing to converge.
    pub fn reapply(&mut self, manager: &mut SwitchManager) -> Result<(), DataplaneError> {
        ensure!(self.managed(), ManagementDisabledSnafu);
        self.running.dataplane.apply_all(manager)
    }

    /// Apply `new` as one transaction and make it the running config.
    ///
    /// Sections only apply when they actually changed — diffing is free,
    /// applying is not. The transaction still spans both: if the
    /// dataplane apply fails, a system change committed alongside it is
    /// rolled back too, and the whole commit reverts to last-known-good.
    ///
    /// On success the config is persisted and republished. The kernel is
    /// already at the new state by then, so a failed write still leaves
    /// `new` running — the caller just learns it won't survive a restart.
    pub fn commit(
        &mut self,
        mut new: Config,
        manager: &mut SwitchManager,
    ) -> Result<CommitOutcome, CommitError> {
        let system_changed = new.system != self.running.system;
        let dataplane_changed = new.dataplane != self.running.dataplane;
        if !system_changed && !dataplane_changed {
            return Ok(CommitOutcome::default());
        }

        // Refuse up front, before anything is applied. Both inputs are
        // known here, so an unmanaged dataplane edit never reaches a
        // state that needs unwinding. The new value governs: a commit
        // that enables management and changes ports in one go applies.
        ensure!(
            !dataplane_changed || new.system.manage_dataplane,
            NotManagedSnafu
        );

        // System first: it's the cheaper section to undo, so a dataplane
        // failure below can still unwind cleanly.
        let system = if system_changed {
            new.system
                .apply(Some(&self.running.system))
                .context(SystemSnafu)?
        } else {
            SystemChange::default()
        };

        if dataplane_changed && let Err(primary) = new.dataplane.apply_all(manager) {
            tracing::error!(?primary, "apply failed; rolling back to last-known-good");
            // The world is at `new`, not at `running` — that's the state
            // the unwind has to diff against.
            if let Some(rollback) = self.rollback(&new, system_changed, manager) {
                return Err(CommitError::RollbackFailed {
                    primary: Box::new(primary),
                    rollback: Box::new(rollback),
                });
            }
            return Err(CommitError::RolledBack { primary });
        }

        self.running = new.clone();
        self.last_good = new;
        self.publish();
        self.running.save(&self.path)?;

        let outcome = CommitOutcome {
            system,
            system_changed,
            dataplane_changed,
        };
        tracing::info!(
            system = outcome.system_changed,
            dataplane = outcome.dataplane_changed,
            needs_restart = ?outcome.system.needs_restart,
            "committed config"
        );
        Ok(outcome)
    }

    /// Re-apply last-known-good, in reverse order of the apply, to undo
    /// a commit that failed partway. Returns the dataplane error if the
    /// rollback itself failed, which means the switch is inconsistent
    /// and no longer matches any config we hold.
    ///
    /// `applied` is the candidate config the world was driven to — the
    /// state each section has to diff against to know what to undo.
    /// Diffing against `running` instead would be a silent no-op, since
    /// outside a pending confirmed commit it equals `last_good`.
    fn rollback(
        &mut self,
        applied: &Config,
        system_changed: bool,
        manager: &mut SwitchManager,
    ) -> Option<DataplaneError> {
        let failed = self
            .last_good
            .dataplane
            .apply_all(manager)
            .inspect_err(|e| {
                tracing::error!(?e, "rollback of dataplane failed; switch is inconsistent")
            })
            .err();

        if system_changed {
            // last_good was validated when it was committed, so this can
            // only fail if the world changed underneath us. Log and carry
            // on: the dataplane error is the one worth reporting.
            if let Err(e) = self.last_good.system.apply(Some(&applied.system)) {
                tracing::error!(?e, "rollback of system config failed");
            }
        }
        failed
    }

    /// Republish the read snapshot. A plain store: the snapshot is just
    /// the config, so there is no other state to carry forward and
    /// nothing for a concurrent reader or writer to race against.
    fn publish(&self) {
        self.published.store(Arc::new(self.running.clone()));
    }
}

/// What a commit actually did, so callers can tell the operator whether
/// their change is live or waiting on a restart.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CommitOutcome {
    pub system: SystemChange,
    pub system_changed: bool,
    pub dataplane_changed: bool,
}

#[derive(Debug, Snafu)]
pub enum PersistError {
    #[snafu(display("failed to read config {}: {source}", path.display()))]
    ReadFile {
        source: std::io::Error,
        path: PathBuf,
    },

    #[snafu(display("invalid config {}: {source}", path.display()))]
    Parse {
        source: serde_json::Error,
        path: PathBuf,
    },

    #[snafu(display("invalid config {}: {source}", path.display()))]
    Validate { source: SystemError, path: PathBuf },

    #[snafu(display("failed to serialize config"))]
    Serialize { source: serde_json::Error },

    #[snafu(display("failed to write config {}: {source}", path.display()))]
    WriteFile {
        source: std::io::Error,
        path: PathBuf,
    },
}

#[derive(Debug, Snafu)]
pub enum CommitError {
    #[snafu(display("invalid system config: {source}"))]
    System { source: SystemError },

    /// Reuses the dataplane's own wording rather than restating it, so
    /// there is exactly one place this sentence is written.
    #[snafu(display("{}", DataplaneError::ManagementDisabled))]
    NotManaged,

    #[snafu(display("apply failed; rolled back to last-known-good: {primary}"))]
    RolledBack { primary: DataplaneError },

    /// Boxed: carrying two `DataplaneError`s inline would make every
    /// commit's `Result` pay for the rarest, most terminal outcome.
    #[snafu(display(
        "apply failed AND rollback to last-known-good failed; the switch is inconsistent. \
         primary: {primary}; rollback: {rollback}"
    ))]
    RollbackFailed {
        primary: Box<DataplaneError>,
        rollback: Box<DataplaneError>,
    },

    #[snafu(transparent)]
    Persist { source: PersistError },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::dataplane::PortConfig;
    use crate::config::system::UserEntry;

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("areted-config-{tag}-{}.json", std::process::id()))
    }

    #[test]
    fn save_load_round_trip() {
        let path = temp_path("round-trip");
        let _ = std::fs::remove_file(&path);

        assert!(Config::load(&path).unwrap().is_none());

        let mut config = Config::default();
        config.system.users.push(UserEntry {
            username: "admin".into(),
            password_hash: "x".into(),
        });
        config.dataplane.bridge.name = "br-test".to_string();
        config.dataplane.ports.push(PortConfig::new("swp1"));
        config.save(&path).unwrap();

        let loaded = Config::load(&path).unwrap().unwrap();
        assert_eq!(loaded, config);

        std::fs::remove_file(&path).unwrap();
    }

    /// The daemon's config path is a bare filename relative to its
    /// working directory, and `Path::parent` reports that as `Some("")`
    /// rather than `None`. Treating the empty parent as "no directory"
    /// skips the post-rename fsync on exactly the path production uses —
    /// invisibly, since every other test here builds an absolute path.
    #[test]
    fn parent_dir_of_a_bare_filename_is_the_cwd() {
        assert_eq!(parent_dir(Path::new("config.json")), Path::new("."));
        assert_eq!(
            parent_dir(Path::new("/etc/areted/config.json")),
            Path::new("/etc/areted")
        );
        assert_eq!(parent_dir(Path::new("./config.json")), Path::new("."));
    }

    /// The file holds password hashes, so it must never be readable by
    /// anyone but the daemon. A leftover temp file from an interrupted
    /// write is the interesting case: `mode()` is a no-op when the file
    /// already exists, and the rename would hand its mode to the config.
    #[test]
    fn saved_config_is_not_group_or_world_readable() {
        let path = temp_path("perms");
        let _ = std::fs::remove_file(&path);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, b"stale").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();

        Config::default().save(&path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "config is readable beyond its owner");

        std::fs::remove_file(&path).unwrap();
    }

    /// Both sections live in one file; a config that omits a section
    /// falls back to that section's defaults rather than failing.
    #[test]
    fn missing_section_uses_defaults() {
        let config: Config = serde_json::from_str(r#"{"system": {"domain": "sw1"}}"#).unwrap();
        assert_eq!(config.system.domain, "sw1");
        assert_eq!(config.system.https_port, 443);
        assert_eq!(config.dataplane, DataplaneConfig::default());
    }

    fn base_config() -> Config {
        let mut config = Config::default();
        config.system.users.push(UserEntry {
            username: "admin".into(),
            password_hash: "x".into(),
        });
        config
    }

    /// A store over a temp file. `manage_dataplane` stays false so the
    /// dataplane path can be asserted on without writing to the kernel.
    fn store(tag: &str) -> (ConfigStore, PathBuf, crate::state::ConfigReader) {
        let path = temp_path(tag);
        let _ = std::fs::remove_file(&path);
        let config = base_config();
        let (publisher, reader) = crate::state::config_channel(config.clone());
        let store = ConfigStore::new(config, &path, publisher);
        (store, path, reader)
    }

    /// Opening a netlink socket is unprivileged; nothing in these tests
    /// reaches a write, because no dataplane apply is ever allowed to run.
    fn manager() -> SwitchManager {
        SwitchManager::new().expect("netlink init")
    }

    /// The question this design turns on: a system-only change must not
    /// drag the dataplane through an apply, and vice versa. Diffing is
    /// free; applying is what costs, so the gate is on the apply.
    #[test]
    fn system_only_change_does_not_touch_the_dataplane() {
        let (mut store, path, published) = store("system-only");
        let mut new = store.running().clone();
        new.system.https_port = 8443;
        new.system.users[0].password_hash = "y".into();

        let outcome = store.commit(new, &mut manager()).unwrap();

        assert!(outcome.system_changed);
        // False here is the whole point: manage_dataplane is off, so a
        // commit that also touched the dataplane would have been refused.
        assert!(!outcome.dataplane_changed);
        assert_eq!(outcome.system.needs_restart, &["https_port"]);

        // Persisted and republished, both sections in one file.
        let on_disk = Config::load(&path).unwrap().unwrap();
        assert_eq!(on_disk.system.https_port, 8443);
        assert_eq!(published.load().system.https_port, 8443);

        std::fs::remove_file(&path).unwrap();
    }

    /// Committing the running config is a no-op: no apply, no write.
    #[test]
    fn unchanged_commit_is_a_noop() {
        let (mut store, path, _) = store("noop");
        let same = store.running().clone();

        let outcome = store.commit(same, &mut manager()).unwrap();

        assert_eq!(outcome, CommitOutcome::default());
        assert!(!path.exists(), "a no-op commit should not write the file");
    }

    /// With management off, a dataplane change is refused — and the
    /// refusal must not itself apply anything, since re-applying
    /// last-known-good is the exact write the flag forbids.
    #[test]
    fn dataplane_change_refused_when_unmanaged() {
        let (mut store, path, published) = store("unmanaged");
        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));

        let err = store.commit(new, &mut manager()).unwrap_err();

        assert!(matches!(err, CommitError::NotManaged), "got {err}");
        assert!(store.running().dataplane.ports.is_empty());
        assert!(published.load().dataplane.ports.is_empty());
        assert!(!path.exists(), "a refused commit should not write the file");
    }

    /// An invalid system section is rejected before anything is applied,
    /// so the running config and the file are left alone.
    #[test]
    fn invalid_system_config_is_rejected_before_apply() {
        let (mut store, path, _) = store("invalid");
        let mut new = store.running().clone();
        new.system.listen = "eth0".into();

        let err = store.commit(new, &mut manager()).unwrap_err();

        assert!(matches!(err, CommitError::System { .. }), "got {err}");
        assert_eq!(store.running().system.listen, "0.0.0.0");
        assert!(!path.exists());
    }

    /// The unwind has to diff last-known-good against the config the
    /// world was actually driven to, not against `running` — outside a
    /// pending confirmed commit those are equal, so the apply would be a
    /// silent no-op and hostname/mgmt-IP changes would never come back.
    ///
    /// Asserted on the diff directly, since `SystemConfig::apply` has no
    /// external effect yet to observe — which is exactly why the wrong
    /// argument was invisible.
    #[test]
    fn system_unwind_diffs_against_the_applied_config() {
        let last_good = base_config();
        let mut applied = last_good.clone();
        applied.system.mdns_iface = "eth1".into();

        // What rollback does: re-apply last_good over the applied state.
        let change = last_good
            .system
            .apply(Some(&applied.system))
            .unwrap()
            .needs_restart;
        assert_eq!(change, &["mdns_iface"], "unwind must see the field revert");

        // What the buggy version did: diff last_good against running,
        // which equals last_good — an empty, do-nothing diff.
        let noop = last_good
            .system
            .apply(Some(&last_good.system))
            .unwrap()
            .needs_restart;
        assert!(noop.is_empty());
    }

    /// A commit republishes the read snapshot as-is: the snapshot is the
    /// config and nothing else, so there is no adjacent state (like a
    /// session key) that a republish could accidentally reset.
    #[test]
    fn commit_republishes_the_snapshot() {
        let (mut store, path, published) = store("republish");

        let mut new = store.running().clone();
        new.system.domain = "sw1".into();
        store.commit(new, &mut manager()).unwrap();

        assert_eq!(published.load().system.domain, "sw1");
        std::fs::remove_file(&path).unwrap();
    }
}
