//! Switch configuration: one JSON file ([`Config`]) with three sections:
//! [`bootstrap`] (startup-only, immutable at runtime), [`system`] (OS/daemon),
//! and [`dataplane`] (bridge and ports).
//!
//! [`ConfigStore`] is the single runtime writer and owns transactions,
//! commit-confirmed windows, and rollback. Section applies reconcile against
//! observed state, so the store does not diff old vs. new config.
//!
//! # Invariants
//!
//! - Commits refuse changes that cannot be applied at runtime (bootstrap
//!   fields or unmanaged dataplane changes).
//! - Failures in one section or port do not skip the rest (though the first
//!   error still fails the commit).
//! - Rollback and revert simply re-apply the previous config in the normal
//!   order (dataplane before system).
//! - Disk always holds the last confirmed config; commits save only after a
//!   clean apply, and commit-confirmed changes save only on confirm.
//!
//! # Compatibility
//!
//! `config_version` prevents an older image (after an A/B rollback) from
//! loading a newer format; files without it are version 1. Adding a field with
//! a serde default needs no bump; breaking changes (new enum variants,
//! renames/retypes, fields in `deny_unknown_fields` structs) bump
//! [`CONFIG_VERSION`]. Before the first bump, an unconfirmed A/B trial must
//! not save in the new format (`config_version_is_still_1` is the reminder).

pub mod bootstrap;
pub mod dataplane;
pub mod device_map;
pub mod platforms_gen;
pub mod system;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use snafu::prelude::*;

use crate::config::bootstrap::{BootConfig, BootError};
use crate::config::dataplane::{DataplaneConfig, DataplaneError, InvalidDataplane};
use crate::config::system::{SystemConfig, SystemError};
use crate::converge::system::SystemApplyError;
use crate::persist::atomic_write_private;
use crate::state::{ConfigPublisher, PendingPublisher, PendingView};

/// Fixed name of the switch bridge (shared by dataplane and in-band system links).
pub const BRIDGE_NAME: &str = "bridge";

/// Current config file format version (see module doc).
pub const CONFIG_VERSION: u32 = 1;

/// The version field of a config file, read before the rest.
#[derive(Deserialize)]
struct FileVersion {
    #[serde(default = "first_version")]
    config_version: u32,
}

fn first_version() -> u32 {
    1
}

/// Read the `config_version` of a config file's text, without parsing
/// the rest. A file without it is version 1.
pub fn file_version(data: &str) -> Result<u32, serde_json::Error> {
    serde_json::from_str::<FileVersion>(data).map(|v| v.config_version)
}

/// A config as written to disk: the version first, then the sections.
#[derive(Serialize)]
struct VersionedConfig<'a> {
    config_version: u32,
    #[serde(flatten)]
    config: &'a Config,
}

/// The complete desired state of the switch.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Config {
    /// Startup-only settings, immutable while the daemon runs — see
    /// [`bootstrap`]. Commit refuses any change to this section.
    #[serde(default)]
    pub bootstrap: BootConfig,
    #[serde(default)]
    pub system: SystemConfig,
    #[serde(default)]
    pub dataplane: DataplaneConfig,
}

impl Config {
    /// Load from `path`, or `Ok(None)` if absent. Parse errors are fatal so
    /// a corrupt file never silently resets to defaults.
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
        let version = file_version(&data).context(ParseSnafu { path })?;
        ensure!(
            version <= CONFIG_VERSION,
            TooNewSnafu {
                found: version,
                path
            }
        );
        let config: Self = serde_json::from_str(&data).context(ParseSnafu { path })?;
        config
            .bootstrap
            .validate()
            .context(ValidateBootstrapSnafu { path })?;
        config.system.validate().context(ValidateSnafu { path })?;
        // Dataplane and cross-section errors are logged rather than fatal so
        // the daemon still boots to let the operator fix them; apply() re-checks.
        if let Err(e) = config.dataplane.validate() {
            tracing::error!(
                "config {}: invalid dataplane section, it will not be applied until fixed: {e}",
                path.display()
            );
        }
        if let Err(e) = config.validate_cross() {
            tracing::error!(
                "config {}: invalid section combination, it will not be applied until fixed: {e}",
                path.display()
            );
        }
        Ok(Some(config))
    }

    /// Persist atomically with 0600 permissions (contains password hashes).
    pub fn save(&self, path: &Path) -> Result<(), PersistError> {
        let versioned = VersionedConfig {
            config_version: CONFIG_VERSION,
            config: self,
        };
        let json = serde_json::to_vec_pretty(&versioned).context(SerializeSnafu)?;
        atomic_write_private(path, &json).context(WriteFileSnafu { path })
    }

    /// Cross-section checks: OOB management cannot be a switch/dataplane port,
    /// and in-band management requires `manage_dataplane`.
    pub fn validate_cross(&self) -> Result<(), CrossError> {
        if let Some(oob) = &self.system.management.oob {
            ensure!(
                !oob.name.starts_with("swp"),
                MgmtOnSwitchPortSnafu {
                    name: oob.name.clone()
                }
            );
            ensure!(
                !self.dataplane.ports.iter().any(|p| p.name == oob.name),
                MgmtIsDataplanePortSnafu {
                    name: oob.name.clone()
                }
            );
        }
        if self.system.management.inband.is_some() {
            // Don't require a bridged port yet — dhcpcd can wait until one joins.
            ensure!(self.bootstrap.manage_dataplane, InBandNeedsDataplaneSnafu);
        }
        Ok(())
    }
}

#[derive(Debug, Snafu)]
pub enum CrossError {
    #[snafu(display(
        "management interface {name:?} is a switch port; management over \
         switch ports is the in-band slot (native or a tagged vid)"
    ))]
    MgmtOnSwitchPort { name: String },

    #[snafu(display("management interface {name:?} is configured as a dataplane port"))]
    MgmtIsDataplanePort { name: String },

    #[snafu(display(
        "in-band management needs manage_dataplane, or the bridge it \
         hangs off will never exist"
    ))]
    InBandNeedsDataplane,
}

/// Section apply seam: [`KernelApply`](crate::state::KernelApply) in
/// production, scripted fakes in tests.
pub trait SwitchApply {
    fn apply_dataplane(&mut self, dataplane: &DataplaneConfig) -> Result<(), DataplaneError>;
    fn apply_system(&mut self, system: &SystemConfig) -> Result<(), SystemApplyError>;
}

/// Which section's apply failed. Both rollback variants carry this
/// because either section can be the one that broke.
#[derive(Debug, Snafu)]
pub enum ApplyError {
    #[snafu(transparent)]
    Dataplane { source: DataplaneError },

    #[snafu(transparent)]
    System { source: SystemApplyError },

    #[snafu(transparent)]
    Cross { source: CrossError },
}

/// Identifies an applied-but-unconfirmed commit. String-shaped so a
/// future gNMI Commit extension can pass a client-chosen id through
/// unchanged; web-armed windows get a generated one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitId(pub String);

impl std::fmt::Display for CommitId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// An applied-but-unconfirmed commit. `saved` is what disk still holds
/// — the revert target — kept in memory so a revert never depends on
/// re-reading (or re-parsing) the file.
#[derive(Debug)]
pub struct PendingCommit {
    id: CommitId,
    saved: Config,
    deadline: Instant,
}

impl PendingCommit {
    pub fn id(&self) -> &CommitId {
        &self.id
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Time left in the window, zero once expired. For rendering.
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

/// Single writer for [`Config`], owning running state, persistence, and rollback.
pub struct ConfigStore {
    running: Config,
    path: PathBuf,
    /// True after a failed save; informational (every commit saves unconditionally).
    unsaved: bool,
    /// True after a failed apply/rollback; cleared by the next successful apply.
    needs_reapply: bool,
    published: ConfigPublisher,
    /// Live but unconfirmed commit (memory-only; disk still holds `saved`).
    pending: Option<PendingCommit>,
    next_pending_id: u64,
    pending_published: PendingPublisher,
}

impl ConfigStore {
    pub fn new(
        config: Config,
        path: impl Into<PathBuf>,
        published: ConfigPublisher,
        pending_published: PendingPublisher,
    ) -> Self {
        Self {
            running: config,
            path: path.into(),
            unsaved: false,
            needs_reapply: false,
            published,
            pending: None,
            next_pending_id: 0,
            pending_published,
        }
    }

    pub fn running(&self) -> &Config {
        &self.running
    }

    pub fn manages_dataplane(&self) -> bool {
        self.running.bootstrap.manage_dataplane
    }

    pub fn manages_system(&self) -> bool {
        self.running.bootstrap.manage_system
    }

    pub fn unsaved(&self) -> bool {
        self.unsaved
    }

    pub fn needs_reapply(&self) -> bool {
        self.needs_reapply
    }

    pub fn pending(&self) -> Option<&PendingCommit> {
        self.pending.as_ref()
    }

    /// Re-apply `running` (used at boot and for manual reconcile). During a
    /// confirm window this converges the live candidate without resolving it.
    pub fn reapply(&mut self, applier: &mut impl SwitchApply) -> Result<(), ApplyError> {
        if let Err(e) = Self::apply(applier, &self.running) {
            self.needs_reapply = true;
            return Err(e);
        }
        self.needs_reapply = false;
        Ok(())
    }

    /// Apply managed sections in order (dataplane before system, since in-band
    /// VLANs hang off the bridge). Both sections run even if dataplane fails;
    /// the first error is returned. Re-validates here because boot/rollback
    /// bypass `validate_incoming`.
    fn apply(applier: &mut impl SwitchApply, config: &Config) -> Result<(), ApplyError> {
        if config.bootstrap.manage_system {
            config.validate_cross()?;
        }
        let dataplane = config
            .bootstrap
            .manage_dataplane
            .then(|| {
                config
                    .dataplane
                    .validate()
                    .map_err(DataplaneError::from)
                    .and_then(|()| applier.apply_dataplane(&config.dataplane))
                    .err()
            })
            .flatten();
        let system = config
            .bootstrap
            .manage_system
            .then(|| applier.apply_system(&config.system).err())
            .flatten();
        match (dataplane, system) {
            (Some(dataplane), system) => {
                if let Some(system) = system {
                    tracing::error!("system apply also failed: {system}");
                }
                Err(dataplane.into())
            }
            (None, Some(system)) => Err(system.into()),
            (None, None) => Ok(()),
        }
    }

    /// Apply, publish, and save `new`. A failed save leaves `new` live and sets `unsaved`.
    pub fn commit(
        &mut self,
        new: Config,
        applier: &mut impl SwitchApply,
    ) -> Result<(), CommitError> {
        self.ensure_no_pending()?;
        self.validate_incoming(&new)?;
        self.apply_with_rollback(&new, applier)?;

        self.set_running(new);
        self.save_running()?;

        tracing::info!("committed config");
        Ok(())
    }

    /// Apply `new` without saving; reverts via [`Self::revert`] unless
    /// [`Self::confirm`] arrives before `window` (the caller owns the timer).
    pub fn commit_confirmed(
        &mut self,
        new: Config,
        window: Duration,
        id: Option<CommitId>,
        applier: &mut impl SwitchApply,
    ) -> Result<&PendingCommit, CommitError> {
        self.ensure_no_pending()?;
        self.validate_incoming(&new)?;
        self.apply_with_rollback(&new, applier)?;

        let id = id.unwrap_or_else(|| {
            self.next_pending_id += 1;
            CommitId(format!("web-{}", self.next_pending_id))
        });
        tracing::info!("applied config, awaiting confirmation of {id}");
        let old = self.set_running(new);
        self.set_pending(Some(PendingCommit {
            id,
            saved: old,
            deadline: Instant::now() + window,
        }));
        Ok(self.pending.as_ref().expect("just set"))
    }

    /// Persist the pending commit and close the window (even if saving fails,
    /// since the operator explicitly confirmed).
    pub fn confirm(&mut self, id: &CommitId) -> Result<(), ConfirmError> {
        let pending = self.pending.as_ref().ok_or(ConfirmError::NoPending)?;
        if pending.id != *id {
            return Err(ConfirmError::WrongId {
                pending: pending.id.clone(),
                given: id.clone(),
            });
        }
        self.set_pending(None);
        self.save_running()?;

        tracing::info!("confirmed config {id}");
        Ok(())
    }

    /// Re-apply the last saved config for an unconfirmed commit (Cancel or timer expiry).
    pub fn revert(
        &mut self,
        id: &CommitId,
        applier: &mut impl SwitchApply,
    ) -> Result<(), RevertError> {
        let pending = self.pending.as_ref().ok_or(RevertError::NoPending)?;
        if pending.id != *id {
            return Err(RevertError::WrongId {
                pending: pending.id.clone(),
                given: id.clone(),
            });
        }
        let saved = self.set_pending(None).expect("checked above").saved;
        let result = Self::apply(applier, &saved);
        // Always restore `running` to the saved config, even if apply partially failed.
        self.set_running(saved);
        match result {
            Ok(()) => {
                self.needs_reapply = false;
                tracing::warn!("reverted unconfirmed config {id}");
                Ok(())
            }
            Err(source) => {
                self.needs_reapply = true;
                Err(RevertError::Apply { source })
            }
        }
    }

    fn ensure_no_pending(&self) -> Result<(), CommitError> {
        match &self.pending {
            Some(p) => ConfirmPendingSnafu { id: p.id.clone() }.fail(),
            None => Ok(()),
        }
    }

    fn validate_incoming(&self, new: &Config) -> Result<(), CommitError> {
        ensure!(
            new.bootstrap == self.running.bootstrap,
            BootstrapChangedSnafu
        );
        ensure!(
            new.dataplane == self.running.dataplane || new.bootstrap.manage_dataplane,
            NotManagedSnafu
        );
        // System is always validated (the daemon uses it even when manage_system is off).
        new.system.validate().context(SystemSnafu)?;
        if new.bootstrap.manage_dataplane {
            new.dataplane.validate().context(DataplaneSnafu)?;
        }
        new.validate_cross().context(CrossSnafu)?;
        Ok(())
    }

    fn apply_with_rollback(
        &mut self,
        new: &Config,
        applier: &mut impl SwitchApply,
    ) -> Result<(), CommitError> {
        if let Err(primary) = Self::apply(applier, new) {
            tracing::error!(?primary, "apply failed; rolling back to running config");
            if let Err(rollback) = Self::apply(applier, &self.running) {
                tracing::error!(?rollback, "rollback failed; the box is inconsistent");
                self.needs_reapply = true;
                return Err(CommitError::RollbackFailed {
                    primary: Box::new(primary),
                    rollback: Box::new(rollback),
                });
            }
            self.needs_reapply = false;
            return Err(CommitError::RolledBack { primary });
        }
        self.needs_reapply = false;
        Ok(())
    }

    fn set_running(&mut self, new: Config) -> Config {
        let old = std::mem::replace(&mut self.running, new);
        self.published.store(Arc::new(self.running.clone()));
        old
    }

    fn set_pending(&mut self, pending: Option<PendingCommit>) -> Option<PendingCommit> {
        let old = std::mem::replace(&mut self.pending, pending);
        self.pending_published
            .store(self.pending.as_ref().map(|p| PendingView {
                id: p.id.clone(),
                deadline: p.deadline,
            }));
        old
    }

    fn save_running(&mut self) -> Result<(), PersistError> {
        self.unsaved = true;
        self.running.save(&self.path)?;
        self.unsaved = false;
        Ok(())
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

    #[snafu(display(
        "config {} is version {found}, newer than this build reads ({}); \
         it was written by a newer image",
        path.display(),
        CONFIG_VERSION
    ))]
    TooNew { found: u32, path: PathBuf },

    #[snafu(display("invalid config {}: {source}", path.display()))]
    ValidateBootstrap { source: BootError, path: PathBuf },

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

    #[snafu(display("invalid config: {source}"))]
    Cross { source: CrossError },

    /// Reuses the dataplane's own wording rather than restating it, so
    /// there is exactly one place this sentence is written.
    #[snafu(display("{}", DataplaneError::ManagementDisabled))]
    NotManaged,

    #[snafu(display(
        "bootstrap settings (listeners, TLS, manage gates) are read-only \
         while the daemon runs; edit config.json and restart areted"
    ))]
    BootstrapChanged,

    #[snafu(display(
        "a change is awaiting confirmation ({id}); confirm or cancel it \
         before committing another"
    ))]
    ConfirmPending { id: CommitId },

    #[snafu(display("apply failed; rolled back to the running config: {primary}"))]
    RolledBack { primary: ApplyError },

    /// Boxed: carrying two `ApplyError`s inline would make every
    /// commit's `Result` pay for the rarest, most terminal outcome.
    #[snafu(display(
        "apply failed AND rollback failed; the switch is inconsistent. \
         primary: {primary}; rollback: {rollback}"
    ))]
    RollbackFailed {
        primary: Box<ApplyError>,
        rollback: Box<ApplyError>,
    },

    #[snafu(transparent)]
    Persist { source: PersistError },
}

#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ConfirmError {
    #[snafu(display(
        "nothing is awaiting confirmation — the window may have expired \
         and the change reverted"
    ))]
    NoPending,

    #[snafu(display("pending change is {pending}, not {given}"))]
    WrongId { pending: CommitId, given: CommitId },

    /// The confirmed config is live but not on disk — the same state as
    /// a plain commit whose save failed, surfaced the same way.
    #[snafu(transparent)]
    Persist { source: PersistError },
}

#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum RevertError {
    #[snafu(display("nothing is awaiting confirmation"))]
    NoPending,

    #[snafu(display("pending change is {pending}, not {given}"))]
    WrongId { pending: CommitId, given: CommitId },

    #[snafu(display("revert failed; the switch may not match the config: {source}"))]
    Apply { source: ApplyError },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::dataplane::PortConfig;
    use crate::config::system::{Addressing, Inband, OobIface, UserEntry};

    /// Fails on the first CONFIG_VERSION bump, which needs the rule in
    /// the module doc's Compatibility section.
    #[test]
    fn config_version_is_still_1() {
        assert_eq!(CONFIG_VERSION, 1);
    }

    fn oob(name: &str) -> Option<OobIface> {
        Some(OobIface {
            name: name.into(),
            addressing: Addressing::default(),
        })
    }

    fn inband(vid: u16) -> Option<Inband> {
        Some(Inband::Vlan {
            vid,
            addressing: Addressing::default(),
        })
    }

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
        config.dataplane.bridge.vlan_filtering = false;
        config.dataplane.ports.push(PortConfig::new("swp1"));
        config.save(&path).unwrap();

        let loaded = Config::load(&path).unwrap().unwrap();
        assert_eq!(loaded, config);

        std::fs::remove_file(&path).unwrap();
    }

    /// The shipped factory config must parse into the daemon's own
    /// types and pass every validation gate — the same role the
    /// dhcpcd golden test plays for the other shipped file. Without
    /// this, a model change quietly turns every fresh box into a boot
    /// panic (or, worse, into a config that only loads by accident of
    /// serde internals).
    #[test]
    fn shipped_default_config_loads_and_validates() {
        let shipped = include_str!("../../../packages/areted/default-config.json");
        let config: Config = serde_json::from_str(shipped).expect("factory config must parse");
        config.bootstrap.validate().unwrap();
        config.system.validate().unwrap();
        config.dataplane.validate().unwrap();
        config.validate_cross().unwrap();
        assert_eq!(
            config
                .system
                .management
                .oob
                .as_ref()
                .map(|o| o.name.as_str()),
            Some("eth0")
        );
        assert!(config.system.management.inband.is_none());
    }

    /// All sections live in one file; a config that omits a section
    /// falls back to that section's defaults rather than failing.
    #[test]
    fn missing_section_uses_defaults() {
        let config: Config = serde_json::from_str(r#"{"system": {"domain": "sw1"}}"#).unwrap();
        assert_eq!(config.system.domain, "sw1");
        assert_eq!(config.bootstrap, BootConfig::default());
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

    #[test]
    fn save_writes_the_config_version() {
        let path = temp_path("version-written");
        base_config().save(&path).unwrap();

        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();

        assert_eq!(written["config_version"], CONFIG_VERSION);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn config_without_a_version_loads_as_version_1() {
        let path = temp_path("version-missing");
        base_config().save(&path).unwrap();
        let mut json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        json.as_object_mut().unwrap().remove("config_version");
        std::fs::write(&path, json.to_string()).unwrap();

        assert_eq!(Config::load(&path).unwrap().unwrap(), base_config());
        std::fs::remove_file(&path).unwrap();
    }

    /// Checked before the rest of the file is parsed, so a newer file
    /// that this build cannot parse still reports why.
    #[test]
    fn config_from_a_newer_build_is_refused() {
        let path = temp_path("version-newer");
        base_config().save(&path).unwrap();
        let mut json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        json["config_version"] = (CONFIG_VERSION + 1).into();
        json["system"]["management"]["field_from_the_future"] = true.into();
        std::fs::write(&path, json.to_string()).unwrap();

        let err = Config::load(&path).unwrap_err();

        assert!(
            matches!(err, PersistError::TooNew { found, .. } if found == CONFIG_VERSION + 1),
            "got {err}"
        );
        std::fs::remove_file(&path).unwrap();
    }

    fn fixtures_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/config/fixtures")
    }

    /// Every released sample file loads and validates in this build
    /// (module doc, Compatibility).
    #[test]
    fn released_config_samples_load() {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(fixtures_dir()).unwrap() {
            let path = entry.unwrap().path();
            let config = Config::load(&path)
                .unwrap_or_else(|e| panic!("{e}"))
                .unwrap();
            config.dataplane.validate().unwrap();
            config.validate_cross().unwrap();
            names.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
        let full = Config::load(&fixtures_dir().join("v1-full.json"))
            .unwrap()
            .unwrap();
        assert!(matches!(
            full.system.management.inband,
            Some(Inband::Vlan { vid: 10, .. })
        ));
        assert_eq!(full.dataplane.ports.len(), 2);
        assert_eq!(full.system.ssh_authorized_keys.len(), 1);
        assert!(
            names
                .iter()
                .any(|n| n.starts_with(&format!("v{CONFIG_VERSION}-"))),
            "no sample config for CONFIG_VERSION {CONFIG_VERSION} in {names:?}"
        );
    }

    /// Which structs reject unknown fields. An older build reads a
    /// newer file by these rules, so changing one changes which
    /// changes need a CONFIG_VERSION bump.
    #[test]
    fn unknown_fields_are_ignored_except_in_strict_structs() {
        let sample: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fixtures_dir().join("v1-full.json")).unwrap(),
        )
        .unwrap();
        let cases = [
            ("", true),
            ("/bootstrap", true),
            ("/system", true),
            ("/system/management", false),
            ("/system/management/oob", true),
            ("/system/users/0", true),
            ("/dataplane", true),
            ("/dataplane/bridge", false),
            ("/dataplane/ports/0", true),
        ];
        for (pointer, accepted) in cases {
            let mut json = sample.clone();
            json.pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("field_from_the_future".into(), true.into());
            let parsed = serde_json::from_value::<Config>(json);
            assert_eq!(
                parsed.is_ok(),
                accepted,
                "unknown field at {pointer:?}: {parsed:?}"
            );
        }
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

    /// The bootstrap twin: the daemon can't listen on a bad bootstrap,
    /// so it is just as fatal at load — and checked first, since the
    /// section is never re-validated while the daemon runs.
    #[test]
    fn config_failing_bootstrap_validation_is_rejected_at_load() {
        let path = temp_path("invalid-bootstrap");
        let mut config = base_config();
        config.bootstrap.http_port = config.bootstrap.https_port;
        config.save(&path).unwrap();

        let err = Config::load(&path).unwrap_err();

        assert!(
            matches!(err, PersistError::ValidateBootstrap { .. }),
            "got {err}"
        );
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

    /// A store managing nothing, so an empty-scripted [`FakeApply`] is
    /// the standing assertion that no apply ever runs through it.
    fn store(tag: &str) -> (ConfigStore, PathBuf, crate::state::ConfigReader) {
        store_with(tag, base_config())
    }

    /// A store whose config manages the dataplane.
    fn managed_store(tag: &str) -> (ConfigStore, PathBuf, crate::state::ConfigReader) {
        let mut config = base_config();
        config.bootstrap.manage_dataplane = true;
        store_with(tag, config)
    }

    /// A store whose config manages the OS but not the dataplane.
    fn system_managed_store(tag: &str) -> (ConfigStore, PathBuf, crate::state::ConfigReader) {
        let mut config = base_config();
        config.bootstrap.manage_system = true;
        store_with(tag, config)
    }

    /// A store whose config manages both sections.
    fn both_managed_store(tag: &str) -> (ConfigStore, PathBuf, crate::state::ConfigReader) {
        let mut config = base_config();
        config.bootstrap.manage_dataplane = true;
        config.bootstrap.manage_system = true;
        store_with(tag, config)
    }

    fn store_with(tag: &str, config: Config) -> (ConfigStore, PathBuf, crate::state::ConfigReader) {
        let path = temp_path(tag);
        let _ = std::fs::remove_file(&path);
        let (publisher, reader) = crate::state::config_channel(config.clone());
        let (pending_publisher, _) = crate::state::pending_channel();
        let store = ConfigStore::new(config, &path, publisher, pending_publisher);
        (store, path, reader)
    }

    /// Which section an apply drove, with the desired state it was asked
    /// to drive. One shared recording in call order: the ordering
    /// assertions (dataplane before system, unwind included) read it.
    #[derive(Debug, Clone, PartialEq)]
    enum Applied {
        Dataplane(DataplaneConfig),
        System(SystemConfig),
    }

    /// Scripted applier: hands out one prepared result per call, per
    /// section, and records every desired state it was asked to drive.
    /// The recording is what lets tests assert the rollback re-applied
    /// the *old* config rather than merely that an error came back; an
    /// empty script panics on any call, which is the positive assertion
    /// that no apply ran at all.
    struct FakeApply {
        dataplane_results: Vec<Result<(), DataplaneError>>,
        system_results: Vec<Result<(), SystemApplyError>>,
        applied: Vec<Applied>,
    }

    impl FakeApply {
        /// Dataplane-only script; any system apply panics.
        fn scripted(dataplane: Vec<Result<(), DataplaneError>>) -> Self {
            Self::scripted_both(dataplane, vec![])
        }

        fn scripted_both(
            dataplane: Vec<Result<(), DataplaneError>>,
            system: Vec<Result<(), SystemApplyError>>,
        ) -> Self {
            Self {
                dataplane_results: dataplane,
                system_results: system,
                applied: Vec::new(),
            }
        }

        /// Any error works; the store only propagates it.
        fn failure() -> Result<(), DataplaneError> {
            Err(DataplaneError::ManagementDisabled)
        }

        fn system_failure() -> Result<(), SystemApplyError> {
            Err(SystemApplyError::Write {
                source: std::io::Error::other("scripted failure"),
                path: "/scripted".into(),
            })
        }
    }

    impl SwitchApply for FakeApply {
        fn apply_dataplane(&mut self, dataplane: &DataplaneConfig) -> Result<(), DataplaneError> {
            self.applied.push(Applied::Dataplane(dataplane.clone()));
            self.dataplane_results.remove(0)
        }

        fn apply_system(&mut self, system: &SystemConfig) -> Result<(), SystemApplyError> {
            self.applied.push(Applied::System(system.clone()));
            self.system_results.remove(0)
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

        assert_eq!(
            fake.applied,
            vec![Applied::Dataplane(new.dataplane.clone())]
        );
        assert_eq!(store.running(), &new);
        assert_eq!(published.load().dataplane, new.dataplane);
        assert_eq!(Config::load(&path).unwrap().unwrap(), new);

        std::fs::remove_file(&path).unwrap();
    }

    /// The system section goes through the same transaction: with
    /// manage_system on, a hostname edit drives a system apply, then
    /// persists and republishes.
    #[test]
    fn system_managed_commit_applies_the_system_section() {
        let (mut store, path, published) = system_managed_store("system-ok");
        let mut new = store.running().clone();
        new.system.hostname = "leaf-01".into();

        let mut fake = FakeApply::scripted_both(vec![], vec![Ok(())]);
        store.commit(new.clone(), &mut fake).unwrap();

        assert_eq!(fake.applied, vec![Applied::System(new.system.clone())]);
        assert_eq!(published.load().system.hostname, "leaf-01");
        assert_eq!(Config::load(&path).unwrap().unwrap(), new);

        std::fs::remove_file(&path).unwrap();
    }

    /// Both sections apply in order (dataplane before system, since
    /// in-band VLANs hang off the bridge), and rollback re-applies the
    /// old config in the same order — there is no reverse-order path.
    /// Kernel-level revert behavior is tested in `tests/netns_execute.rs`.
    #[test]
    fn sections_apply_in_order_and_unwind_forward() {
        let (mut store, path, _) = both_managed_store("ordering");
        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));
        new.system.hostname = "leaf-01".into();

        let mut fake = FakeApply::scripted_both(vec![Ok(())], vec![Ok(())]);
        store.commit(new.clone(), &mut fake).unwrap();
        assert_eq!(
            fake.applied,
            vec![
                Applied::Dataplane(new.dataplane.clone()),
                Applied::System(new.system.clone()),
            ]
        );

        let mut worse = new.clone();
        worse.system.hostname = "leaf-02".into();
        let mut fake = FakeApply::scripted_both(
            vec![Ok(()), Ok(())],
            vec![FakeApply::system_failure(), Ok(())],
        );
        let err = store.commit(worse.clone(), &mut fake).unwrap_err();

        assert!(matches!(err, CommitError::RolledBack { .. }), "got {err}");
        assert_eq!(
            fake.applied,
            vec![
                Applied::Dataplane(worse.dataplane.clone()),
                Applied::System(worse.system.clone()),
                Applied::Dataplane(new.dataplane.clone()),
                Applied::System(new.system.clone()),
            ],
            "the unwind must converge the old config in forward order"
        );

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
            vec![
                Applied::Dataplane(new.dataplane),
                Applied::Dataplane(before.dataplane.clone()),
            ],
            "rollback must re-apply the old dataplane"
        );
        assert_eq!(store.running(), &before);
        assert_eq!(published.load().dataplane, before.dataplane);
        assert!(!path.exists(), "a rolled-back commit must not persist");
    }

    /// The bootstrap section is read-only at runtime: its fields were
    /// consumed at startup, so accepting a change now would silently
    /// defer it until the next restart. Refused before anything is
    /// validated, applied, or written. This also keeps the manage gates
    /// constant for the life of the process.
    #[test]
    fn bootstrap_changes_are_refused() {
        let (mut store, path, published) = store("bootstrap-immutable");
        let before = store.running().clone();

        for break_it in [
            |c: &mut Config| c.bootstrap.manage_dataplane = true,
            |c: &mut Config| c.bootstrap.manage_system = true,
            |c: &mut Config| c.bootstrap.https_port = 8443,
            |c: &mut Config| c.bootstrap.listen = "127.0.0.1".into(),
        ] {
            let mut new = before.clone();
            break_it(&mut new);
            let mut fake = FakeApply::scripted(vec![]);
            let err = store.commit(new, &mut fake).unwrap_err();
            assert!(matches!(err, CommitError::BootstrapChanged), "got {err}");
            assert!(fake.applied.is_empty());
        }
        assert_eq!(store.running(), &before);
        assert_eq!(*published.load().clone(), before);
        assert!(!path.exists(), "a refused commit must not write the file");
    }

    /// When the rollback fails too, the box no longer matches `running`
    /// — the store must remember that for the UI. Recovery needs no
    /// special routing: the next commit converges everything managed
    /// anyway, even an identical config.
    #[test]
    fn failed_rollback_is_converged_by_the_next_commit() {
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
        assert!(store.needs_reapply());
        assert_eq!(store.running(), &before, "running must not advance");

        // The operator's natural recovery: re-commit the known-good
        // config. It converges, clears the flag, and persists.
        let mut retry = FakeApply::scripted(vec![Ok(())]);
        store.commit(before.clone(), &mut retry).unwrap();
        assert_eq!(
            retry.applied,
            vec![Applied::Dataplane(before.dataplane.clone())]
        );
        assert!(!store.needs_reapply());
        assert_eq!(Config::load(&path).unwrap().unwrap(), before);

        std::fs::remove_file(&path).unwrap();
    }

    /// With nothing managed there is nothing to converge: reapply is a
    /// successful no-op, not an error. The empty script is the proof no
    /// apply ran — the guard that keeps the manual reconcile button
    /// from writing to a dev machine.
    #[test]
    fn unmanaged_reapply_converges_nothing() {
        let (mut store, _path, _) = store("reapply-unmanaged");
        let mut fake = FakeApply::scripted(vec![]);
        store.reapply(&mut fake).unwrap();
        assert!(fake.applied.is_empty());
    }

    /// A managed reapply drives the full running config and clears
    /// needs_reapply — this is the boot path and the manual reconcile.
    #[test]
    fn managed_reapply_applies_and_clears_needs_reapply() {
        let (mut store, _path, _) = managed_store("reapply-managed");
        store.needs_reapply = true;
        let mut fake = FakeApply::scripted(vec![Ok(())]);
        store.reapply(&mut fake).unwrap();
        assert_eq!(fake.applied.len(), 1);
        assert!(!store.needs_reapply);
    }

    /// A failed reapply means partially applied — the port reconcile
    /// continues past per-port failures — so it must raise the same
    /// flag a failed rollback does. Without it, a switch whose startup
    /// apply failed would show no banner.
    #[test]
    fn failed_reapply_sets_needs_reapply() {
        let (mut store, _path, _) = managed_store("reapply-failed");
        let mut fake = FakeApply::scripted(vec![FakeApply::failure()]);
        store.reapply(&mut fake).unwrap_err();
        assert!(store.needs_reapply());
    }

    /// One failing section must not skip the other. This is the boot
    /// path of an in-band box with one bad port: the system apply is
    /// what recreates the management link each boot, so skipping it
    /// over an independent port failure means no management that boot.
    /// The dataplane error still fails the reapply.
    #[test]
    fn dataplane_failure_does_not_skip_the_system_apply() {
        let (mut store, _path, _) = both_managed_store("dp-fail-sys-runs");
        let mut fake = FakeApply::scripted_both(vec![FakeApply::failure()], vec![Ok(())]);
        let err = store.reapply(&mut fake).unwrap_err();

        assert!(matches!(err, ApplyError::Dataplane { .. }), "got {err}");
        assert_eq!(
            fake.applied.len(),
            2,
            "the system section must still converge: {:?}",
            fake.applied
        );
        assert!(matches!(fake.applied[1], Applied::System(_)));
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
        config.bootstrap.manage_dataplane = true;
        let (publisher, published) = crate::state::config_channel(config.clone());
        let (pending_publisher, _) = crate::state::pending_channel();
        let mut store = ConfigStore::new(config, &path, publisher, pending_publisher);

        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));

        // The parent directory doesn't exist, so the save fails after
        // the apply already succeeded.
        let mut fake = FakeApply::scripted(vec![Ok(())]);
        let err = store.commit(new.clone(), &mut fake).unwrap_err();

        assert!(matches!(err, CommitError::Persist { .. }), "got {err}");
        assert_eq!(
            fake.applied,
            vec![Applied::Dataplane(new.dataplane.clone())]
        );
        assert_eq!(store.running(), &new);
        assert_eq!(published.load().dataplane, new.dataplane);
        assert!(store.unsaved());
    }

    /// A successful rollback IS a full converge of `running` — exactly
    /// what a pending needs_reapply was waiting for, so it clears the
    /// flag even though the commit itself failed.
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
    /// and the eventual re-commit still retries the write.
    #[test]
    fn unsaved_survives_a_rolled_back_commit() {
        let dir = std::env::temp_dir().join(format!("areted-unsaved-rb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("config.json");
        let mut config = base_config();
        config.bootstrap.manage_dataplane = true;
        let (publisher, _reader) = crate::state::config_channel(config.clone());
        let (pending_publisher, _) = crate::state::pending_channel();
        let mut store = ConfigStore::new(config, &path, publisher, pending_publisher);

        // Commit A: a system-only edit. The managed dataplane still
        // converges (one Ok consumed); the save fails (no dir).
        let mut a = store.running().clone();
        a.system.domain = "sw1".into();
        let err = store
            .commit(a.clone(), &mut FakeApply::scripted(vec![Ok(())]))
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

        // Disk fixed: re-committing the identical config converges and
        // finally lands the write.
        std::fs::create_dir_all(&dir).unwrap();
        store
            .commit(a, &mut FakeApply::scripted(vec![Ok(())]))
            .unwrap();
        assert!(!store.unsaved());
        assert_eq!(&Config::load(&path).unwrap().unwrap(), store.running());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The apply validates first, so an invalid running config
    /// (inheritable from a hand-edited file) is refused with zero
    /// applies rather than driven at the kernel.
    #[test]
    fn reapply_rejects_an_invalid_running_config() {
        let (mut store, _path, _) = managed_store("reapply-invalid");
        store.running.dataplane.ports.push(PortConfig::new("swp1"));
        store.running.dataplane.ports.push(PortConfig::new("swp1"));

        let mut fake = FakeApply::scripted(vec![]);
        let err = store.reapply(&mut fake).unwrap_err();

        assert!(
            matches!(
                err,
                ApplyError::Dataplane {
                    source: DataplaneError::Invalid { .. }
                }
            ),
            "got {err}"
        );
        assert!(fake.applied.is_empty());
    }

    /// The unwind is held to the same rule: rolling back to a running
    /// config that was inherited invalid refuses instead of driving it.
    /// Reachable by a hand-edited file that boot's reapply already
    /// refused, an operator commit on top of it, and a forward apply
    /// that fails.
    #[test]
    fn rollback_refuses_to_drive_an_invalid_running_config() {
        let (mut store, path, _) = managed_store("rollback-invalid");
        store.running.dataplane.ports.push(PortConfig::new("swp1"));
        store.running.dataplane.ports.push(PortConfig::new("swp1"));

        let mut new = store.running().clone();
        new.dataplane.ports = vec![PortConfig::new("swp1")];

        let mut fake = FakeApply::scripted(vec![FakeApply::failure()]);
        let err = store.commit(new.clone(), &mut fake).unwrap_err();

        match err {
            CommitError::RollbackFailed { rollback, .. } => assert!(
                matches!(
                    *rollback,
                    ApplyError::Dataplane {
                        source: DataplaneError::Invalid { .. }
                    }
                ),
                "got {rollback}"
            ),
            other => panic!("got {other}"),
        }
        assert_eq!(
            fake.applied,
            vec![Applied::Dataplane(new.dataplane)],
            "only the forward apply may reach the box"
        );
        assert!(store.needs_reapply());
        assert!(!path.exists());
    }

    /// Revert's twin, and the one reachable without any apply failure:
    /// the window's revert target is the config on disk, which can be
    /// that same inherited-invalid section. Refused rather than driven —
    /// and running still returns to it, since desired state must not
    /// keep pointing at the abandoned candidate.
    #[test]
    fn revert_refuses_to_drive_an_invalid_saved_config() {
        let (mut store, path, _) = managed_store("revert-invalid");
        store.running.dataplane.ports.push(PortConfig::new("swp1"));
        store.running.dataplane.ports.push(PortConfig::new("swp1"));
        let saved = store.running().clone();

        let mut new = saved.clone();
        new.dataplane.ports = vec![PortConfig::new("swp1")];
        let id = store
            .commit_confirmed(new, WINDOW, None, &mut FakeApply::scripted(vec![Ok(())]))
            .unwrap()
            .id()
            .clone();

        let mut fake = FakeApply::scripted(vec![]);
        let err = store.revert(&id, &mut fake).unwrap_err();

        assert!(
            matches!(
                err,
                RevertError::Apply {
                    source: ApplyError::Dataplane {
                        source: DataplaneError::Invalid { .. }
                    }
                }
            ),
            "got {err}"
        );
        assert!(fake.applied.is_empty(), "nothing may reach the box");
        assert_eq!(store.running(), &saved);
        assert!(store.pending().is_none());
        assert!(store.needs_reapply());
        assert!(!path.exists());
    }

    /// A system-only change on a box managing nothing touches neither
    /// the kernel nor the OS — the empty script is the proof — but still
    /// persists and republishes, all sections in one file.
    #[test]
    fn system_only_change_does_not_touch_the_dataplane() {
        let (mut store, path, published) = store("system-only");
        let mut new = store.running().clone();
        new.system.domain = "example.net".into();
        new.system.users[0].password_hash = "y".into();

        store.commit(new, &mut FakeApply::scripted(vec![])).unwrap();

        let on_disk = Config::load(&path).unwrap().unwrap();
        assert_eq!(on_disk.system.domain, "example.net");
        assert_eq!(published.load().system.domain, "example.net");

        std::fs::remove_file(&path).unwrap();
    }

    /// Commit ends in a save unconditionally — even a no-change commit
    /// writes the file. That one rule is what makes "retry after a
    /// failed save" work with no special case: the retry is just a
    /// commit like any other.
    #[test]
    fn even_an_unchanged_commit_persists() {
        let (mut store, path, _) = store("noop-persists");
        let same = store.running().clone();

        store
            .commit(same, &mut FakeApply::scripted(vec![]))
            .unwrap();

        assert_eq!(&Config::load(&path).unwrap().unwrap(), store.running());
        std::fs::remove_file(&path).unwrap();
    }

    /// With management off, a dataplane change is refused — and the
    /// refusal must not itself apply anything, since re-applying
    /// last-known-good is the exact write the flag forbids.
    #[test]
    fn dataplane_change_refused_when_unmanaged() {
        let (mut store, path, published) = store("unmanaged");
        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));

        let mut fake = FakeApply::scripted(vec![]);
        let err = store.commit(new, &mut fake).unwrap_err();

        assert!(matches!(err, CommitError::NotManaged), "got {err}");
        assert!(fake.applied.is_empty());
        assert!(store.running().dataplane.ports.is_empty());
        assert!(published.load().dataplane.ports.is_empty());
        assert!(!path.exists(), "a refused commit should not write the file");
    }

    /// An invalid dataplane edit is rejected before anything is applied,
    /// on the managed store where the apply would otherwise run.
    #[test]
    fn invalid_dataplane_config_is_rejected_before_apply() {
        let (mut store, path, _) = managed_store("invalid-dataplane");
        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));
        new.dataplane.ports.push(PortConfig::new("swp1"));

        let mut fake = FakeApply::scripted(vec![]);
        let err = store.commit(new, &mut fake).unwrap_err();

        assert!(matches!(err, CommitError::Dataplane { .. }), "got {err}");
        assert!(fake.applied.is_empty());
        assert!(store.running().dataplane.ports.is_empty());
        assert!(!path.exists());
    }

    /// An invalid system section is rejected before anything is applied,
    /// so the running config and the file are left alone.
    #[test]
    fn invalid_system_config_is_rejected_before_apply() {
        let (mut store, path, _) = store("invalid");
        let mut new = store.running().clone();
        new.system.hostname = "not_a_label".into();

        let err = store
            .commit(new, &mut FakeApply::scripted(vec![]))
            .unwrap_err();

        assert!(matches!(err, CommitError::System { .. }), "got {err}");
        assert_eq!(store.running().system.hostname, "arete");
        assert!(!path.exists());
    }

    /// A commit whose apply succeeded but whose save failed leaves the
    /// config live in memory; the operator's natural next move is to
    /// retry the identical edit. Since every commit ends in a save,
    /// the retry lands the write with no special routing.
    #[test]
    fn failed_save_is_retried_by_an_identical_commit() {
        let dir = std::env::temp_dir().join(format!("areted-retry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("config.json");
        let config = base_config();
        let (publisher, _reader) = crate::state::config_channel(config.clone());
        let (pending_publisher, _) = crate::state::pending_channel();
        let mut store = ConfigStore::new(config, &path, publisher, pending_publisher);

        // The parent directory doesn't exist, so the save fails after
        // the commit already republished.
        let mut new = store.running().clone();
        new.system.domain = "sw1".into();
        let err = store
            .commit(new.clone(), &mut FakeApply::scripted(vec![]))
            .unwrap_err();
        assert!(matches!(err, CommitError::Persist { .. }), "got {err}");
        assert_eq!(store.running().system.domain, "sw1", "config stays live");

        // Once the underlying problem is fixed, retrying the identical
        // edit must actually write the file.
        std::fs::create_dir_all(&dir).unwrap();
        store.commit(new, &mut FakeApply::scripted(vec![])).unwrap();
        let on_disk = Config::load(&path).unwrap().unwrap();
        assert_eq!(on_disk.system.domain, "sw1");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An invalid dataplane inherited from a hand-edited file must not
    /// hold system edits hostage: the section is only validated when
    /// it's managed — which is also the only time it's applied — so the
    /// bad section sits inert until management is turned on.
    #[test]
    fn system_edit_commits_over_an_invalid_inherited_dataplane() {
        let (mut store, path, _) = store("inherited-bad-dataplane");
        // Simulate the hand-edited file: running holds a duplicate port,
        // which validate() rejects. The store itself never validated it.
        store.running.dataplane.ports.push(PortConfig::new("swp1"));
        store.running.dataplane.ports.push(PortConfig::new("swp1"));

        let mut new = store.running().clone();
        new.system.domain = "sw1".into();
        store.commit(new, &mut FakeApply::scripted(vec![])).unwrap();

        assert_eq!(store.running().system.domain, "sw1");
        std::fs::remove_file(&path).unwrap();
    }

    /// The counterpart with teeth: a managed dataplane is *always*
    /// applied, so it must always be valid — even when the section is
    /// unchanged and the commit is about something else entirely.
    #[test]
    fn managed_commit_validates_an_unchanged_dataplane() {
        let (mut store, path, _) = managed_store("managed-validates");
        store.running.dataplane.ports.push(PortConfig::new("swp1"));
        store.running.dataplane.ports.push(PortConfig::new("swp1"));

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

    /// The OOB port must never be a dataplane object — dhcpcd on a
    /// switch port is the accident the positive allowinterfaces list
    /// exists to prevent — and the refusal happens before anything is
    /// applied or written.
    #[test]
    fn commit_rejects_management_on_dataplane_objects() {
        // swp* is refused on any store. (The bridge and its vlan
        // namespace are already refused by the system section's own
        // validation — the name is a constant, no cross rule needed.)
        let (mut store, path, _) = store("cross-swp1");
        let mut new = store.running().clone();
        new.system.management.oob = oob("swp1");
        let mut fake = FakeApply::scripted(vec![]);
        let err = store.commit(new, &mut fake).unwrap_err();
        assert!(matches!(err, CommitError::Cross { .. }), "got {err}");
        assert!(fake.applied.is_empty());
        assert!(!path.exists());

        // A name that is a configured dataplane port.
        let (mut store, path, _) = managed_store("cross-port");
        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("eth9"));
        new.system.management.oob = oob("eth9");
        let mut fake = FakeApply::scripted(vec![]);
        let err = store.commit(new, &mut fake).unwrap_err();
        assert!(matches!(err, CommitError::Cross { .. }), "got {err}");
        assert!(fake.applied.is_empty());
        assert!(!path.exists());
    }

    /// The in-band cross rule: the box must manage the dataplane, or
    /// the bridge in-band hangs off never exists. Whether a port
    /// carries the traffic yet is deliberately NOT a rule — an
    /// incomplete deployment converges as far as it can and finishes
    /// when a port joins, so a fresh box with an empty ports list is
    /// accepted.
    #[test]
    fn inband_cross_rules() {
        let mut config = base_config();
        config.bootstrap.manage_dataplane = true;

        // Tagged and native are both fine with no ports configured at
        // all — the fresh-box case.
        config.system.management.inband = inband(40);
        assert!(config.validate_cross().is_ok());
        config.system.management.inband = Some(Inband::Native(Addressing::default()));
        assert!(config.validate_cross().is_ok());

        // Without manage_dataplane the bridge will never exist.
        config.bootstrap.manage_dataplane = false;
        assert!(matches!(
            config.validate_cross(),
            Err(CrossError::InBandNeedsDataplane)
        ));
        config.system.management.inband = inband(40);
        assert!(matches!(
            config.validate_cross(),
            Err(CrossError::InBandNeedsDataplane)
        ));
    }

    /// A hand-edited collision in the running config is caught by the
    /// managed reapply before anything reaches the box.
    #[test]
    fn reapply_rejects_a_cross_section_collision() {
        let (mut store, _path, _) = system_managed_store("reapply-cross");
        store.running.system.management.oob = oob("swp1");

        let mut fake = FakeApply::scripted(vec![]);
        let err = store.reapply(&mut fake).unwrap_err();

        assert!(matches!(err, ApplyError::Cross { .. }), "got {err}");
        assert!(fake.applied.is_empty());
    }

    /// A system edit on an unmanaged store persists without touching
    /// the box — manage_system off is the dev-machine case, where
    /// "saved but not applied to /etc" is the point.
    #[test]
    fn system_edit_persists_without_apply_when_unmanaged() {
        let (mut store, path, _) = store("sys-unmanaged");
        let mut new = store.running().clone();
        new.system.root_password_hash = Some("$6$new$hash".into());

        store.commit(new, &mut FakeApply::scripted(vec![])).unwrap();

        assert!(
            Config::load(&path)
                .unwrap()
                .unwrap()
                .system
                .root_password_hash
                .is_some()
        );
        std::fs::remove_file(&path).unwrap();
    }

    /// With manage_system on, the same edit drives the system apply.
    #[test]
    fn root_password_edit_applies_when_system_managed() {
        let (mut store, path, _) = system_managed_store("sys-root");
        let mut new = store.running().clone();
        new.system.root_password_hash = Some("$6$new$hash".into());

        let mut fake = FakeApply::scripted_both(vec![], vec![Ok(())]);
        store.commit(new.clone(), &mut fake).unwrap();

        assert_eq!(fake.applied, vec![Applied::System(new.system)]);
        std::fs::remove_file(&path).unwrap();
    }

    /// A commit republishes the read snapshot as-is: the snapshot is the
    /// config and nothing else, so there is no adjacent state (like a
    /// session key) that a republish could accidentally reset.
    #[test]
    fn commit_republishes_the_snapshot() {
        let (mut store, path, published) = store("republish");

        let mut new = store.running().clone();
        new.system.domain = "sw1".into();
        store.commit(new, &mut FakeApply::scripted(vec![])).unwrap();

        assert_eq!(published.load().system.domain, "sw1");
        std::fs::remove_file(&path).unwrap();
    }

    const WINDOW: Duration = Duration::from_secs(120);

    /// Seed the store's file with its current running config via a
    /// plain commit, then arm a confirmation window over a one-port
    /// dataplane change. Returns the (old, candidate, id) triple the
    /// assertions need.
    fn armed_store(
        tag: &str,
    ) -> (
        ConfigStore,
        PathBuf,
        crate::state::ConfigReader,
        Config,
        Config,
        CommitId,
    ) {
        let (mut store, path, published) = managed_store(tag);
        let old = store.running().clone();
        store
            .commit(old.clone(), &mut FakeApply::scripted(vec![Ok(())]))
            .unwrap();

        let mut new = old.clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));
        let id = store
            .commit_confirmed(
                new.clone(),
                WINDOW,
                None,
                &mut FakeApply::scripted(vec![Ok(())]),
            )
            .unwrap()
            .id()
            .clone();
        (store, path, published, old, new, id)
    }

    /// The deferred-save contract: a confirmed commit is live and
    /// published like any commit, but disk still holds the old config —
    /// a reboot mid-window reverts with no recovery logic. `unsaved`
    /// stays false: no save failed, one just hasn't been attempted.
    #[test]
    fn commit_confirmed_applies_publishes_but_defers_save() {
        let (store, path, published, old, new, _id) = armed_store("cc-defers-save");

        assert_eq!(store.running(), &new);
        assert_eq!(published.load().dataplane, new.dataplane);
        assert_eq!(Config::load(&path).unwrap().unwrap(), old);
        assert!(store.pending().is_some());
        assert!(!store.unsaved());

        std::fs::remove_file(&path).unwrap();
    }

    /// Confirm is the deferred save half: disk catches up to running
    /// and the window closes.
    #[test]
    fn confirm_persists_and_clears_pending() {
        let (mut store, path, _, _old, new, id) = armed_store("cc-confirm");

        store.confirm(&id).unwrap();

        assert_eq!(Config::load(&path).unwrap().unwrap(), new);
        assert!(store.pending().is_none());
        assert!(!store.unsaved());

        std::fs::remove_file(&path).unwrap();
    }

    /// A confirm that doesn't name the pending window touches nothing —
    /// this id check is also what makes a stale expiry timer harmless.
    #[test]
    fn confirm_rejects_wrong_id_and_no_pending() {
        let (mut store, path, _, old, _new, id) = armed_store("cc-wrong-id");

        let err = store.confirm(&CommitId("web-999".into())).unwrap_err();
        assert!(matches!(err, ConfirmError::WrongId { .. }), "got {err}");
        assert!(
            store.pending().is_some(),
            "wrong id must not consume the window"
        );
        assert_eq!(Config::load(&path).unwrap().unwrap(), old);

        store.confirm(&id).unwrap();
        let err = store.confirm(&id).unwrap_err();
        assert!(matches!(err, ConfirmError::NoPending), "got {err}");

        std::fs::remove_file(&path).unwrap();
    }

    /// Confirm's twin on the revert side: a revert that doesn't name
    /// the pending window touches nothing — not the window, not
    /// running, and nothing is driven at the box — and once the window
    /// is gone it reports NoPending.
    #[test]
    fn revert_rejects_wrong_id_and_no_pending() {
        let (mut store, path, _, old, new, id) = armed_store("cc-revert-wrong-id");

        let mut fake = FakeApply::scripted(vec![]);
        let err = store
            .revert(&CommitId("web-999".into()), &mut fake)
            .unwrap_err();
        assert!(matches!(err, RevertError::WrongId { .. }), "got {err}");
        assert!(
            store.pending().is_some(),
            "wrong id must not consume the window"
        );
        assert_eq!(store.running(), &new, "running must stay at the candidate");
        assert!(fake.applied.is_empty(), "nothing may be driven");
        assert_eq!(Config::load(&path).unwrap().unwrap(), old);

        store.confirm(&id).unwrap();
        let err = store
            .revert(&id, &mut FakeApply::scripted(vec![]))
            .unwrap_err();
        assert!(matches!(err, RevertError::NoPending), "got {err}");

        std::fs::remove_file(&path).unwrap();
    }

    /// Revert re-applies the saved config in the same order as a commit
    /// (dataplane before system) and restores running/published to it.
    /// Disk never moved.
    #[test]
    fn revert_drives_saved_config_and_restores_running() {
        let (mut store, path, published) = both_managed_store("cc-revert");
        let old = store.running().clone();
        store
            .commit(
                old.clone(),
                &mut FakeApply::scripted_both(vec![Ok(())], vec![Ok(())]),
            )
            .unwrap();

        let mut new = old.clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));
        new.system.hostname = "leaf-01".into();
        let id = store
            .commit_confirmed(
                new,
                WINDOW,
                None,
                &mut FakeApply::scripted_both(vec![Ok(())], vec![Ok(())]),
            )
            .unwrap()
            .id()
            .clone();

        let mut fake = FakeApply::scripted_both(vec![Ok(())], vec![Ok(())]);
        store.revert(&id, &mut fake).unwrap();

        assert_eq!(
            fake.applied,
            vec![
                Applied::Dataplane(old.dataplane.clone()),
                Applied::System(old.system.clone()),
            ],
            "revert must converge the saved config in forward order"
        );
        assert_eq!(store.running(), &old);
        assert_eq!(*published.load().clone(), old);
        assert!(store.pending().is_none());
        assert_eq!(Config::load(&path).unwrap().unwrap(), old);

        std::fs::remove_file(&path).unwrap();
    }

    /// A failed revert still abandons the candidate: running returns to
    /// the confirmed config (what disk holds), and needs_reapply
    /// remembers that the box may not match it.
    #[test]
    fn revert_failure_sets_needs_reapply_but_still_restores_running() {
        let (mut store, path, _, old, _new, id) = armed_store("cc-revert-fail");

        let mut fake = FakeApply::scripted(vec![FakeApply::failure()]);
        let err = store.revert(&id, &mut fake).unwrap_err();

        assert!(matches!(err, RevertError::Apply { .. }), "got {err}");
        assert_eq!(store.running(), &old);
        assert!(store.pending().is_none());
        assert!(store.needs_reapply());

        std::fs::remove_file(&path).unwrap();
    }

    /// Exactly one delta may be in flight: while a window is pending,
    /// plain and confirmed commits are both refused before validation
    /// or apply — the empty scripts are the proof nothing ran.
    #[test]
    fn commits_rejected_while_pending() {
        let (mut store, path, _, _old, new, id) = armed_store("cc-serialized");

        let mut another = new.clone();
        another.dataplane.ports.push(PortConfig::new("swp2"));

        let mut fake = FakeApply::scripted(vec![]);
        let err = store.commit(another.clone(), &mut fake).unwrap_err();
        assert!(
            matches!(err, CommitError::ConfirmPending { .. }),
            "got {err}"
        );

        let mut fake = FakeApply::scripted(vec![]);
        let err = store
            .commit_confirmed(another, WINDOW, None, &mut fake)
            .unwrap_err();
        assert!(
            matches!(err, CommitError::ConfirmPending { .. }),
            "got {err}"
        );

        assert_eq!(
            store.pending().unwrap().id(),
            &id,
            "the window must survive"
        );
        assert_eq!(store.running(), &new);

        std::fs::remove_file(&path).unwrap();
    }

    /// A confirmed commit whose apply fails is an ordinary rolled-back
    /// commit: no window is armed, nothing to confirm or revert later.
    #[test]
    fn commit_confirmed_apply_failure_rolls_back_and_arms_nothing() {
        let (mut store, path, _) = managed_store("cc-apply-fail");
        let before = store.running().clone();
        let mut new = before.clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));

        let mut fake = FakeApply::scripted(vec![FakeApply::failure(), Ok(())]);
        let err = store
            .commit_confirmed(new, WINDOW, None, &mut fake)
            .unwrap_err();

        assert!(matches!(err, CommitError::RolledBack { .. }), "got {err}");
        assert!(store.pending().is_none());
        assert_eq!(store.running(), &before);
        assert!(!path.exists());
    }

    /// A confirm whose save fails must not resurrect the window — the
    /// operator has decided — and lands in the same bannered unsaved
    /// state as a plain commit whose save failed.
    #[test]
    fn confirm_save_failure_clears_pending_and_sets_unsaved() {
        let dir = std::env::temp_dir().join(format!("areted-cc-nosave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("config.json");
        let mut config = base_config();
        config.bootstrap.manage_dataplane = true;
        let (publisher, _reader) = crate::state::config_channel(config.clone());
        let (pending_publisher, _) = crate::state::pending_channel();
        let mut store = ConfigStore::new(config, &path, publisher, pending_publisher);

        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));
        let id = store
            .commit_confirmed(
                new.clone(),
                WINDOW,
                None,
                &mut FakeApply::scripted(vec![Ok(())]),
            )
            .unwrap()
            .id()
            .clone();

        let err = store.confirm(&id).unwrap_err();

        assert!(matches!(err, ConfirmError::Persist { .. }), "got {err}");
        assert!(store.pending().is_none());
        assert!(store.unsaved());
        assert_eq!(store.running(), &new, "the confirmed config stays live");
    }

    /// The candidate is the desired state until the window resolves:
    /// a reconcile during the window converges it and leaves the
    /// window alone.
    #[test]
    fn reapply_during_window_converges_candidate_and_keeps_pending() {
        let (mut store, path, _, _old, new, id) = armed_store("cc-reapply");

        let mut fake = FakeApply::scripted(vec![Ok(())]);
        store.reapply(&mut fake).unwrap();

        assert_eq!(
            fake.applied,
            vec![Applied::Dataplane(new.dataplane.clone())]
        );
        assert_eq!(store.pending().unwrap().id(), &id);

        std::fs::remove_file(&path).unwrap();
    }

    /// The lock-free banner snapshot follows every pending transition:
    /// arm publishes it, confirm and revert clear it.
    #[test]
    fn published_pending_view_tracks_the_store() {
        let path = temp_path("cc-published-view");
        let _ = std::fs::remove_file(&path);
        let mut config = base_config();
        config.bootstrap.manage_dataplane = true;
        let (publisher, _reader) = crate::state::config_channel(config.clone());
        let (pending_publisher, view) = crate::state::pending_channel();
        let mut store = ConfigStore::new(config, &path, publisher, pending_publisher);

        assert!(view.load().is_none());

        let mut new = store.running().clone();
        new.dataplane.ports.push(PortConfig::new("swp1"));
        let id = store
            .commit_confirmed(
                new.clone(),
                WINDOW,
                None,
                &mut FakeApply::scripted(vec![Ok(())]),
            )
            .unwrap()
            .id()
            .clone();
        assert_eq!(view.load().as_ref().as_ref().unwrap().id, id);

        store.confirm(&id).unwrap();
        assert!(view.load().is_none(), "confirm must clear the view");

        let mut newer = new.clone();
        newer.dataplane.ports.push(PortConfig::new("swp2"));
        let id = store
            .commit_confirmed(newer, WINDOW, None, &mut FakeApply::scripted(vec![Ok(())]))
            .unwrap()
            .id()
            .clone();
        assert!(view.load().is_some());
        store
            .revert(&id, &mut FakeApply::scripted(vec![Ok(())]))
            .unwrap();
        assert!(view.load().is_none(), "revert must clear the view");

        std::fs::remove_file(&path).unwrap();
    }

    /// gNMI callers bring their own commit id; it must round-trip.
    #[test]
    fn commit_confirmed_passes_a_caller_id_through() {
        let (mut store, path, _) = managed_store("cc-caller-id");
        let old = store.running().clone();
        store
            .commit(old.clone(), &mut FakeApply::scripted(vec![Ok(())]))
            .unwrap();

        let mut new = old;
        new.dataplane.ports.push(PortConfig::new("swp1"));
        let pending = store
            .commit_confirmed(
                new,
                WINDOW,
                Some(CommitId("gnmi-abc123".into())),
                &mut FakeApply::scripted(vec![Ok(())]),
            )
            .unwrap();

        assert_eq!(pending.id(), &CommitId("gnmi-abc123".into()));
        std::fs::remove_file(&path).unwrap();
    }
}
