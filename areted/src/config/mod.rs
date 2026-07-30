//! Switch configuration: one file, one transaction.
//!
//! [`Config`] is the whole desired state of the box, split into a
//! [`system`] section (the daemon and the OS around it) and a
//! [`dataplane`] section (the switching hardware). Both live in a single
//! JSON file so a commit is one atomic write and can't tear.
//!
//! [`ConfigStore`] is the only writer while the daemon runs — the one
//! other writer, gen_users, edits the file offline and its docs say to
//! restart afterwards. The store owns the running config and the
//! apply/rollback machinery — the transaction is over the *whole*
//! config, but each section only applies when it actually changed, so
//! editing a port doesn't re-run the system work.

pub mod dataplane;
pub mod device_map;
pub mod platforms_gen;
pub mod system;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use netlink_arena::SwitchManager;
use serde::{Deserialize, Serialize};
use snafu::prelude::*;

use crate::config::dataplane::{
    DataplaneConfig, DataplaneError, InvalidDataplane, ManagementDisabledSnafu,
};
use crate::config::system::{SystemConfig, SystemError};
use crate::persist::atomic_write_private;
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
        // A bad dataplane section is loud but not fatal: the daemon has
        // to boot and serve the UI so the operator can fix it. Nothing
        // applies the section while it's invalid — reapply and commit
        // both validate first — and commit only checks sections it's
        // acting on, so system edits still work meanwhile. A bad system
        // section stays fatal above: the daemon can't even listen on it.
        if let Err(e) = config.dataplane.validate() {
            tracing::error!(
                "config {}: invalid dataplane section, it will not be applied until fixed: {e}",
                path.display()
            );
        }
        Ok(Some(config))
    }

    /// Persist to `path`. Atomic and owner-only readable (the system
    /// section holds password hashes) — see [`atomic_write_private`].
    pub fn save(&self, path: &Path) -> Result<(), PersistError> {
        let json = serde_json::to_vec_pretty(self).context(SerializeSnafu)?;
        atomic_write_private(path, &json).context(WriteFileSnafu { path })
    }
}

/// The one operation the store needs from the dataplane: drive the
/// kernel to a desired state. [`SwitchManager`] is the production impl;
/// tests substitute a scripted fake, which is the only way to exercise
/// the rollback branches — they exist for kernels that fail mid-apply,
/// and a real kernel can't be made to do that on cue.
pub trait DataplaneApply {
    fn apply(&mut self, dataplane: &DataplaneConfig) -> Result<(), DataplaneError>;
}

impl DataplaneApply for SwitchManager {
    fn apply(&mut self, dataplane: &DataplaneConfig) -> Result<(), DataplaneError> {
        dataplane.apply_all(self)
    }
}

/// The single writer for [`Config`], and the owner of rollback.
///
/// `running` is what the box has been driven to; it only ever advances
/// on a fully successful apply, which is what makes it the revert
/// target when a later apply fails partway.
pub struct ConfigStore {
    running: Config,
    path: PathBuf,
    /// `running` is applied but not yet on disk: the previous commit's
    /// save failed. Without this, retrying an identical commit would
    /// diff as "no change" and report success while the config still
    /// can't survive a reboot.
    unsaved: bool,
    /// The kernel may not match `running`: an apply failed AND the
    /// rollback failed partway. Without this, the operator's natural
    /// recovery — re-committing the known-good config — would diff as
    /// "no change" and report success without touching the kernel.
    /// Cleared by any full apply of `running` that succeeds.
    needs_reapply: bool,
    /// Write half of the lock-free snapshot handlers read from.
    /// Republished on every successful commit, so it can never drift
    /// from `running`. Owning the sole [`ConfigPublisher`] makes this
    /// struct the only possible writer.
    published: ConfigPublisher,
}

impl ConfigStore {
    pub fn new(config: Config, path: impl Into<PathBuf>, published: ConfigPublisher) -> Self {
        Self {
            running: config,
            path: path.into(),
            unsaved: false,
            needs_reapply: false,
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

    /// The running config is not on disk (a save failed) and will be
    /// lost on reboot. Surfaced so the UI can say so instead of leaving
    /// the one dismissed error toast as the only evidence.
    pub fn unsaved(&self) -> bool {
        self.unsaved
    }

    /// The kernel may not match `running` (a rollback failed partway).
    /// The next managed commit or reapply converges and clears it.
    pub fn needs_reapply(&self) -> bool {
        self.needs_reapply
    }

    /// Force a full re-apply of the running dataplane config, ignoring
    /// diffs. Used at boot and by the manual reconcile action, where the
    /// kernel — not the previous config — is what may have drifted.
    ///
    /// The system section is deliberately not re-applied: the daemon
    /// started with it, so there is nothing to converge.
    pub fn reapply(&mut self, manager: &mut impl DataplaneApply) -> Result<(), DataplaneError> {
        ensure!(self.managed(), ManagementDisabledSnafu);
        self.running.dataplane.validate()?;
        if let Err(e) = manager.apply(&self.running.dataplane) {
            // The port reconcile keeps going past per-port failures, so
            // a failed apply means partially applied — the kernel may no
            // longer match `running`. This is the boot path and the
            // manual reconcile, the two most likely places to diverge;
            // without this, only a failed rollback raised the flag.
            self.needs_reapply = true;
            return Err(e);
        }
        self.needs_reapply = false;
        Ok(())
    }

    /// Apply `new` as one transaction and make it the running config.
    ///
    /// Sections only apply when they actually changed — diffing is free,
    /// applying is not. Today only the dataplane has anything to apply:
    /// every system field is either read from the published snapshot on
    /// use (`users`) or consumed once at startup. A system setting that
    /// grows real runtime effect (hostname, management addressing) adds
    /// its apply — and its unwind — here.
    ///
    /// On success the config is persisted and republished. The kernel is
    /// already at the new state by then, so a failed write still leaves
    /// `new` running — the caller just learns it won't survive a restart.
    pub fn commit(
        &mut self,
        new: Config,
        manager: &mut impl DataplaneApply,
    ) -> Result<(), CommitError> {
        let (system_changed, dataplane_changed) = self.changes(&new);
        if !system_changed && !dataplane_changed {
            // "No change" against a running config that never reached
            // disk is exactly the operator retrying after a failed save;
            // reporting success without writing would strand the config
            // in memory until an unrelated edit happened to flush it.
            if self.unsaved {
                self.running.save(&self.path)?;
                self.unsaved = false;
            }
            return Ok(());
        }

        // Refuse up front, before anything is applied. Both inputs are
        // known here, so an unmanaged dataplane edit never reaches a
        // state that needs unwinding. The new value governs: a commit
        // that enables management and changes ports in one go applies.
        ensure!(
            !dataplane_changed || new.system.manage_dataplane,
            NotManagedSnafu
        );
        // Only the sections this commit acts on are validated, so a bad
        // dataplane inherited from a hand-edited file can't hold system
        // edits hostage: it sits inert until a commit actually touches
        // it. `dataplane_changed` includes the forced-apply cases, which
        // is exactly when an unchanged section still needs to be valid.
        if system_changed {
            new.system.validate().context(SystemSnafu)?;
        }
        if dataplane_changed {
            new.dataplane.validate().context(DataplaneSnafu)?;
        }

        if dataplane_changed && let Err(primary) = manager.apply(&new.dataplane) {
            tracing::error!(?primary, "apply failed; rolling back to running config");
            if let Err(rollback) = manager.apply(&self.running.dataplane) {
                tracing::error!(?rollback, "rollback failed; switch is inconsistent");
                self.needs_reapply = true;
                return Err(CommitError::RollbackFailed {
                    primary: Box::new(primary),
                    rollback: Box::new(rollback),
                });
            }
            // A successful rollback IS a full apply of `running`, which
            // is exactly what any pending reapply was waiting for.
            self.needs_reapply = false;
            return Err(CommitError::RolledBack { primary });
        }
        if dataplane_changed {
            self.needs_reapply = false;
        }

        self.running = new;
        self.publish();
        self.unsaved = true;
        self.running.save(&self.path)?;
        self.unsaved = false;

        tracing::info!(
            system = system_changed,
            dataplane = dataplane_changed,
            "committed config"
        );
        Ok(())
    }

    /// Which sections a commit has to act on: (system, dataplane).
    ///
    /// Mostly a plain diff, with one exception: enabling
    /// `manage_dataplane` is a system-section edit with a dataplane
    /// consequence — the kernel was never converged while management
    /// was off, so the flip forces an apply even though the dataplane
    /// section itself is unchanged. Disabling it forces nothing: the
    /// whole point of turning it off is that the kernel isn't touched.
    fn changes(&self, new: &Config) -> (bool, bool) {
        let system = new.system != self.running.system;
        // `needs_reapply` only forces an apply the commit is allowed to
        // run: with management off, forcing it would turn the operator's
        // escape hatch (disable management, stop touching the kernel)
        // into a NotManaged dead end.
        let dataplane = new.dataplane != self.running.dataplane
            || (new.system.manage_dataplane && !self.running.system.manage_dataplane)
            || (self.needs_reapply && new.system.manage_dataplane);
        (system, dataplane)
    }

    /// Republish the read snapshot. A plain store: the snapshot is just
    /// the config, so there is no other state to carry forward and
    /// nothing for a concurrent reader or writer to race against.
    fn publish(&self) {
        self.published.store(Arc::new(self.running.clone()));
    }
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

    #[snafu(display("invalid dataplane config: {source}"))]
    Dataplane { source: InvalidDataplane },

    /// Reuses the dataplane's own wording rather than restating it, so
    /// there is exactly one place this sentence is written.
    #[snafu(display("{}", DataplaneError::ManagementDisabled))]
    NotManaged,

    #[snafu(display("apply failed; rolled back to the running config: {primary}"))]
    RolledBack { primary: DataplaneError },

    /// Boxed: carrying two `DataplaneError`s inline would make every
    /// commit's `Result` pay for the rarest, most terminal outcome.
    #[snafu(display(
        "apply failed AND rollback failed; the switch is inconsistent. \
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

    /// Both sections live in one file; a config that omits a section
    /// falls back to that section's defaults rather than failing.
    #[test]
    fn missing_section_uses_defaults() {
        let config: Config = serde_json::from_str(r#"{"system": {"domain": "sw1"}}"#).unwrap();
        assert_eq!(config.system.domain, "sw1");
        assert_eq!(config.system.https_port, 443);
        assert_eq!(config.dataplane, DataplaneConfig::default());
    }

    /// The invariant load's doc calls load-bearing: a file that exists
    /// but doesn't parse must be an error, never a fallback to defaults
    /// — defaults would wipe the switch's real config on the next apply.
    #[test]
    fn malformed_config_file_is_an_error_not_defaults() {
        let path = temp_path("malformed");
        std::fs::write(&path, "{ not json").unwrap();

        let err = Config::load(&path).unwrap_err();

        assert!(matches!(err, PersistError::Parse { .. }), "got {err}");
        std::fs::remove_file(&path).unwrap();
    }

    /// A file that parses but fails system validation is rejected at
    /// load: `{}` is valid JSON whose defaults have no users, and a box
    /// nobody can log in to must not boot quietly.
    #[test]
    fn config_failing_system_validation_is_rejected_at_load() {
        let path = temp_path("invalid-system");
        std::fs::write(&path, "{}").unwrap();

        let err = Config::load(&path).unwrap_err();

        assert!(matches!(err, PersistError::Validate { .. }), "got {err}");
        std::fs::remove_file(&path).unwrap();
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

    /// A store whose config is managed, for driving commits through the
    /// scripted [`FakeApply`] instead of a kernel.
    fn managed_store(tag: &str) -> (ConfigStore, PathBuf, crate::state::ConfigReader) {
        let path = temp_path(tag);
        let _ = std::fs::remove_file(&path);
        let mut config = base_config();
        config.system.manage_dataplane = true;
        let (publisher, reader) = crate::state::config_channel(config.clone());
        let store = ConfigStore::new(config, &path, publisher);
        (store, path, reader)
    }

    /// Scripted dataplane: hands out one prepared result per apply and
    /// records every desired state it was asked to drive. The recording
    /// is what lets tests assert the rollback re-applied the *old*
    /// config rather than merely that an error came back.
    struct FakeApply {
        results: Vec<Result<(), DataplaneError>>,
        applied: Vec<DataplaneConfig>,
    }

    impl FakeApply {
        fn scripted(results: Vec<Result<(), DataplaneError>>) -> Self {
            Self {
                results,
                applied: Vec::new(),
            }
        }

        /// Any error works; the store only propagates it.
        fn failure() -> Result<(), DataplaneError> {
            Err(DataplaneError::ManagementDisabled)
        }
    }

    impl DataplaneApply for FakeApply {
        fn apply(&mut self, dataplane: &DataplaneConfig) -> Result<(), DataplaneError> {
            self.applied.push(dataplane.clone());
            self.results.remove(0)
        }
    }

    /// The path production actually uses: a managed dataplane commit
    /// applies, persists, and republishes — in that order of importance.
    #[test]
    fn managed_dataplane_commit_applies_persists_republishes() {
        let (mut store, path, published) = managed_store("managed-ok");
        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));

        let mut fake = FakeApply::scripted(vec![Ok(())]);
        store.commit(new.clone(), &mut fake).unwrap();

        assert_eq!(fake.applied, vec![new.dataplane.clone()]);
        assert_eq!(store.running(), &new);
        assert_eq!(published.load().dataplane, new.dataplane);
        assert_eq!(Config::load(&path).unwrap().unwrap(), new);

        std::fs::remove_file(&path).unwrap();
    }

    /// A failed apply rolls back by re-applying the *old* dataplane, and
    /// leaves every observable — running, the published snapshot, the
    /// file — exactly as before the commit.
    #[test]
    fn failed_apply_rolls_back_and_changes_nothing() {
        let (mut store, path, published) = managed_store("rollback");
        let before = store.running().clone();
        let mut new = before.clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));

        let mut fake = FakeApply::scripted(vec![FakeApply::failure(), Ok(())]);
        let err = store.commit(new.clone(), &mut fake).unwrap_err();

        assert!(matches!(err, CommitError::RolledBack { .. }), "got {err}");
        assert_eq!(
            fake.applied,
            vec![new.dataplane, before.dataplane.clone()],
            "rollback must re-apply the old dataplane"
        );
        assert_eq!(store.running(), &before);
        assert_eq!(published.load().dataplane, before.dataplane);
        assert!(!path.exists(), "a rolled-back commit must not persist");
    }

    /// When the rollback fails too, the kernel no longer matches
    /// `running` — the store must remember that, and the next managed
    /// commit (even an identical one) must drive a full apply.
    #[test]
    fn failed_rollback_forces_the_next_commit_to_reapply() {
        let (mut store, path, _) = managed_store("rollback-failed");
        let before = store.running().clone();
        let mut new = before.clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));

        let mut fake = FakeApply::scripted(vec![FakeApply::failure(), FakeApply::failure()]);
        let err = store.commit(new, &mut fake).unwrap_err();
        assert!(
            matches!(err, CommitError::RollbackFailed { .. }),
            "got {err}"
        );
        assert_eq!(store.running(), &before, "running must not advance");

        // Re-committing the identical config would have diffed as "no
        // change"; needs_reapply turns it into the convergence retry —
        // which must also clear the flag and persist.
        let mut retry = FakeApply::scripted(vec![Ok(())]);
        store.commit(before.clone(), &mut retry).unwrap();
        assert_eq!(retry.applied, vec![before.dataplane.clone()]);
        assert!(!store.needs_reapply());
        assert_eq!(Config::load(&path).unwrap().unwrap(), before);

        std::fs::remove_file(&path).unwrap();
    }

    /// reapply refuses to touch the kernel while management is off —
    /// the guard that keeps the manual reconcile button from writing to
    /// a dev machine — and clears needs_reapply on success.
    #[test]
    fn reapply_respects_the_management_gate() {
        let (mut store, _path, _) = store("reapply-gate");
        let mut fake = FakeApply::scripted(vec![]);
        let err = store.reapply(&mut fake).unwrap_err();
        assert!(
            matches!(err, DataplaneError::ManagementDisabled),
            "got {err}"
        );
        assert!(fake.applied.is_empty(), "nothing may be applied unmanaged");

        let (mut store, _path, _) = managed_store("reapply-managed");
        store.needs_reapply = true;
        let mut fake = FakeApply::scripted(vec![Ok(())]);
        store.reapply(&mut fake).unwrap();
        assert_eq!(fake.applied.len(), 1);
        assert!(!store.needs_reapply);
    }

    /// A failed reapply means partially applied — the port reconcile
    /// continues past per-port failures — so it must raise the same
    /// flag a failed rollback does. This is the boot path: without it,
    /// a switch whose startup apply failed showed no banner and a
    /// system-only commit would never force convergence.
    #[test]
    fn failed_reapply_sets_needs_reapply() {
        let (mut store, _path, _) = managed_store("reapply-failed");
        let mut fake = FakeApply::scripted(vec![FakeApply::failure()]);
        store.reapply(&mut fake).unwrap_err();
        assert!(store.needs_reapply());
    }

    /// The claim the UI makes on a failed save — "the change is live
    /// now" — pinned: after CommitError::Persist the new config was
    /// applied, is the running config, and is the published snapshot.
    /// Only durability failed.
    #[test]
    fn persist_failure_leaves_the_new_config_live_and_published() {
        let dir = std::env::temp_dir().join(format!("areted-persist-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("config.json");
        let mut config = base_config();
        config.system.manage_dataplane = true;
        let (publisher, published) = crate::state::config_channel(config.clone());
        let mut store = ConfigStore::new(config, &path, publisher);

        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));

        // The parent directory doesn't exist, so the save fails after
        // the apply already succeeded.
        let mut fake = FakeApply::scripted(vec![Ok(())]);
        let err = store.commit(new.clone(), &mut fake).unwrap_err();

        assert!(matches!(err, CommitError::Persist { .. }), "got {err}");
        assert_eq!(fake.applied, vec![new.dataplane.clone()]);
        assert_eq!(store.running(), &new);
        assert_eq!(published.load().dataplane, new.dataplane);
    }

    /// A successful rollback IS a full apply of `running` — exactly the
    /// convergence a pending needs_reapply was waiting for, so it
    /// clears the flag even though the commit itself failed.
    #[test]
    fn successful_rollback_clears_needs_reapply() {
        let (mut store, _path, _) = managed_store("rollback-clears");
        store.needs_reapply = true;

        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));
        let mut fake = FakeApply::scripted(vec![FakeApply::failure(), Ok(())]);
        let err = store.commit(new, &mut fake).unwrap_err();

        assert!(matches!(err, CommitError::RolledBack { .. }), "got {err}");
        assert!(!store.needs_reapply());
    }

    /// A pending save must survive an unrelated rolled-back commit: the
    /// rollback path returns before the save, so `unsaved` stays set
    /// and the eventual identical re-commit still retries the write.
    #[test]
    fn unsaved_survives_a_rolled_back_commit() {
        let dir = std::env::temp_dir().join(format!("areted-unsaved-rb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("config.json");
        let mut config = base_config();
        config.system.manage_dataplane = true;
        let (publisher, _reader) = crate::state::config_channel(config.clone());
        let mut store = ConfigStore::new(config, &path, publisher);

        // Commit A: system-only, applies nothing, save fails (no dir).
        let mut a = store.running().clone();
        a.system.domain = "sw1".into();
        let err = store
            .commit(a.clone(), &mut FakeApply::scripted(vec![]))
            .unwrap_err();
        assert!(matches!(err, CommitError::Persist { .. }), "got {err}");
        assert!(store.unsaved());

        // Commit B: a dataplane change whose apply fails and rolls back.
        let mut b = store.running().clone();
        b.dataplane.ports.push(PortConfig::new("swp1"));
        let mut fake = FakeApply::scripted(vec![FakeApply::failure(), Ok(())]);
        let err = store.commit(b, &mut fake).unwrap_err();
        assert!(matches!(err, CommitError::RolledBack { .. }), "got {err}");
        assert!(store.unsaved(), "rollback must not clear the pending save");

        // Disk fixed: the identical no-change commit retries the write,
        // with no apply (empty script would panic on one).
        std::fs::create_dir_all(&dir).unwrap();
        store.commit(a, &mut FakeApply::scripted(vec![])).unwrap();
        assert!(!store.unsaved());
        assert_eq!(&Config::load(&path).unwrap().unwrap(), store.running());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// reapply validates before applying, so an invalid running config
    /// (inheritable from a hand-edited file) is refused with zero
    /// applies rather than driven at the kernel.
    #[test]
    fn reapply_rejects_an_invalid_running_config() {
        let (mut store, _path, _) = managed_store("reapply-invalid");
        store.running.dataplane.ports.push(PortConfig::new("swp1"));
        store.running.dataplane.ports.push(PortConfig::new("swp1"));

        let mut fake = FakeApply::scripted(vec![]);
        let err = store.reapply(&mut fake).unwrap_err();

        assert!(matches!(err, DataplaneError::Invalid { .. }), "got {err}");
        assert!(fake.applied.is_empty());
    }

    /// The question this design turns on: a system-only change must not
    /// drag the dataplane through an apply, and vice versa. Diffing is
    /// free; applying is what costs, so the gate is on the apply.
    ///
    /// The store here has `manage_dataplane` off, so this commit
    /// succeeding proves the dataplane path never ran: any attempt to
    /// apply it would have been refused.
    #[test]
    fn system_only_change_does_not_touch_the_dataplane() {
        let (mut store, path, published) = store("system-only");
        let mut new = store.running().clone();
        new.system.https_port = 8443;
        new.system.users[0].password_hash = "y".into();

        store.commit(new, &mut manager()).unwrap();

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

        store.commit(same, &mut manager()).unwrap();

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

    /// An invalid dataplane section is rejected before anything is
    /// applied — even when the same commit enables management, so the
    /// unmanaged gate can't be what saved us.
    #[test]
    fn invalid_dataplane_config_is_rejected_before_apply() {
        let (mut store, path, _) = store("invalid-dataplane");
        let mut new = store.running().clone();
        new.system.manage_dataplane = true;
        new.dataplane.ports.push(PortConfig::new("swp1"));
        new.dataplane.ports.push(PortConfig::new("swp1"));

        let err = store.commit(new, &mut manager()).unwrap_err();

        assert!(matches!(err, CommitError::Dataplane { .. }), "got {err}");
        assert!(store.running().dataplane.ports.is_empty());
        assert!(!path.exists());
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

    /// A commit whose apply succeeded but whose save failed leaves the
    /// config live in memory; the operator's natural next move is to
    /// retry the identical edit. That retry diffs as "no change" — it
    /// must retry the write, not report success while the config would
    /// still be lost on reboot.
    #[test]
    fn failed_save_is_retried_by_an_identical_commit() {
        let dir = std::env::temp_dir().join(format!("areted-retry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("config.json");
        let config = base_config();
        let (publisher, _reader) = crate::state::config_channel(config.clone());
        let mut store = ConfigStore::new(config, &path, publisher);

        // The parent directory doesn't exist, so the save fails after
        // the commit already applied and republished.
        let mut new = store.running().clone();
        new.system.domain = "sw1".into();
        let err = store.commit(new.clone(), &mut manager()).unwrap_err();
        assert!(matches!(err, CommitError::Persist { .. }), "got {err}");
        assert_eq!(store.running().system.domain, "sw1", "config stays live");

        // Once the underlying problem is fixed, retrying the identical
        // edit must actually write the file.
        std::fs::create_dir_all(&dir).unwrap();
        store.commit(new, &mut manager()).unwrap();
        let on_disk = Config::load(&path).unwrap().unwrap();
        assert_eq!(on_disk.system.domain, "sw1");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An invalid dataplane inherited from a hand-edited file must not
    /// hold system edits hostage: commit validates only the sections it
    /// acts on, so the bad section sits inert until actually touched.
    #[test]
    fn system_edit_commits_over_an_invalid_inherited_dataplane() {
        let (mut store, path, _) = store("inherited-bad-dataplane");
        // Simulate the hand-edited file: running holds a duplicate port,
        // which validate() rejects. The store itself never validated it.
        store.running.dataplane.ports.push(PortConfig::new("swp1"));
        store.running.dataplane.ports.push(PortConfig::new("swp1"));

        let mut new = store.running().clone();
        new.system.domain = "sw1".into();
        // An empty script panics on any apply — the assertion that the
        // dataplane path never ran, not just that commit returned Ok.
        store.commit(new, &mut FakeApply::scripted(vec![])).unwrap();

        assert_eq!(store.running().system.domain, "sw1");
        std::fs::remove_file(&path).unwrap();
    }

    /// The one case where section-scoped validation has teeth: the
    /// dataplane section is unchanged but invalid, and a forced apply
    /// (here needs_reapply) is about to drive it — the commit must be
    /// rejected as Dataplane before anything reaches the kernel.
    #[test]
    fn forced_apply_still_validates_an_unchanged_dataplane() {
        let (mut store, path, _) = managed_store("forced-validate");
        store.running.dataplane.ports.push(PortConfig::new("swp1"));
        store.running.dataplane.ports.push(PortConfig::new("swp1"));
        store.needs_reapply = true;

        let same = store.running().clone();
        let mut fake = FakeApply::scripted(vec![]);
        let err = store.commit(same, &mut fake).unwrap_err();

        assert!(matches!(err, CommitError::Dataplane { .. }), "got {err}");
        assert!(fake.applied.is_empty());
        assert!(!path.exists());
    }

    /// A file whose dataplane section is invalid still loads: the daemon
    /// has to boot and serve the UI so the operator can fix it. Only a
    /// bad system section (which the daemon can't even listen on) or a
    /// parse error is fatal at load.
    #[test]
    fn load_tolerates_an_invalid_dataplane_section() {
        let path = temp_path("load-bad-dataplane");
        let mut config = base_config();
        config.dataplane.ports.push(PortConfig::new("swp1"));
        config.dataplane.ports.push(PortConfig::new("swp1"));
        config.save(&path).unwrap();

        let loaded = Config::load(&path).unwrap().unwrap();
        assert_eq!(loaded.dataplane.ports.len(), 2);

        std::fs::remove_file(&path).unwrap();
    }

    /// Enabling management must count as a dataplane change even though
    /// it lives in the system section: the kernel was never converged
    /// while it was off, so the enabling commit has to run the apply.
    /// Disabling it must not — turning management off is precisely the
    /// promise not to touch the kernel.
    #[test]
    fn enabling_management_forces_a_dataplane_apply() {
        let (mut store, _path, _) = store("enable-managed");

        let mut enable = store.running().clone();
        enable.system.manage_dataplane = true;
        let (system, dataplane) = store.changes(&enable);
        assert!(system);
        assert!(dataplane, "the flip alone must schedule an apply");

        // Flag already on and staying on: back to a plain diff.
        store.running.system.manage_dataplane = true;
        let (_, dataplane) = store.changes(&enable);
        assert!(!dataplane);

        // Turning it off applies nothing.
        let mut disable = store.running().clone();
        disable.system.manage_dataplane = false;
        let (system, dataplane) = store.changes(&disable);
        assert!(system);
        assert!(!dataplane);
    }

    /// After a failed rollback the kernel no longer matches `running`,
    /// so re-committing the identical config must schedule an apply
    /// instead of diffing as "no change" — but only while management is
    /// on: with it off, forcing the apply would turn the operator's
    /// escape hatch into a NotManaged dead end.
    #[test]
    fn needs_reapply_forces_an_apply_only_while_managed() {
        let (mut store, _path, _) = store("needs-reapply");
        store.running.system.manage_dataplane = true;
        store.needs_reapply = true;

        let same = store.running().clone();
        let (system, dataplane) = store.changes(&same);
        assert!(!system);
        assert!(dataplane, "identical commit must still re-apply");

        let mut disable = store.running().clone();
        disable.system.manage_dataplane = false;
        let (_, dataplane) = store.changes(&disable);
        assert!(!dataplane, "disabling management must not force an apply");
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
