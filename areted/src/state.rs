//! Shared runtime state: writes go through [`SharedSwitch`] (mutex held across
//! reconciles), while reads use lock-free `ArcSwap` snapshots ([`ConfigReader`],
//! [`PendingReader`]) so page renders never block behind an apply.

use std::sync::Arc;

use arc_swap::ArcSwap;
use salvo::prelude::*;

use crate::auth::{HmacKey, LoginLimiter};
use crate::config::dataplane::{DataplaneConfig, DataplaneError};
use crate::config::device_map::SwitchModel;
use crate::config::system::SystemConfig;
use crate::config::{CommitId, Config, ConfigStore, SwitchApply};
use crate::converge::system::SystemApplyError;
use crate::facts::Facts;

#[derive(Clone)]
pub struct ConfigReader(Arc<ArcSwap<Config>>);

impl ConfigReader {
    pub fn load(&self) -> arc_swap::Guard<Arc<Config>> {
        self.0.load()
    }
}

/// Sole write half, owned by [`ConfigStore`].
pub struct ConfigPublisher(Arc<ArcSwap<Config>>);

impl ConfigPublisher {
    pub(crate) fn store(&self, config: Arc<Config>) {
        self.0.store(config);
    }
}

pub fn config_channel(initial: Config) -> (ConfigPublisher, ConfigReader) {
    let inner = Arc::new(ArcSwap::from_pointee(initial));
    (ConfigPublisher(inner.clone()), ConfigReader(inner))
}

#[derive(Debug, Clone)]
pub struct PendingView {
    pub id: CommitId,
    pub deadline: std::time::Instant,
}

#[derive(Clone)]
pub struct PendingReader(Arc<ArcSwap<Option<PendingView>>>);

impl PendingReader {
    pub fn load(&self) -> arc_swap::Guard<Arc<Option<PendingView>>> {
        self.0.load()
    }
}

/// Sole write half, owned by [`ConfigStore`].
pub struct PendingPublisher(Arc<ArcSwap<Option<PendingView>>>);

impl PendingPublisher {
    pub(crate) fn store(&self, pending: Option<PendingView>) {
        self.0.store(Arc::new(pending));
    }
}

pub fn pending_channel() -> (PendingPublisher, PendingReader) {
    let inner = Arc::new(ArcSwap::from_pointee(None));
    (PendingPublisher(inner.clone()), PendingReader(inner))
}

/// Cookie-signing key generated once at startup.
pub type SessionKey = Arc<HmacKey>;

/// Production [`SwitchApply`] (separate from [`Switch`] so commit can borrow
/// `kernel` and `store` mutably at the same time).
pub struct KernelApply {
    pub netlink: netlink_arena::Netlink,
    files: crate::converge::system::SystemFiles,
    facts: Facts,
}

impl KernelApply {
    pub fn new(netlink: netlink_arena::Netlink) -> Self {
        let facts = Facts::read();
        Self {
            netlink,
            files: crate::converge::system::SystemFiles::live(),
            facts,
        }
    }
}

impl SwitchApply for KernelApply {
    fn apply_dataplane(&mut self, dataplane: &DataplaneConfig) -> Result<(), DataplaneError> {
        dataplane.apply(&mut self.netlink, &self.facts)
    }

    fn apply_system(&mut self, system: &SystemConfig) -> Result<(), SystemApplyError> {
        system.apply(&self.files, Some(&mut self.netlink))
    }
}

/// Mutex-guarded switch state shared across handlers.
pub struct Switch {
    pub kernel: KernelApply,
    pub store: ConfigStore,
    pub model: SwitchModel,
}

pub type SharedSwitch = Arc<tokio::sync::Mutex<Switch>>;

pub struct InjectState {
    pub state: ConfigReader,
    pub session_key: SessionKey,
    pub login_limiter: Arc<LoginLimiter>,
    pub switch: SharedSwitch,
    pub telemetry: crate::telemetry::Telemetry,
    pub pending: PendingReader,
}

#[handler]
impl InjectState {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        depot.inject(self.state.clone());
        depot.inject(self.session_key.clone());
        depot.inject(self.login_limiter.clone());
        depot.inject(self.switch.clone());
        depot.inject(self.telemetry.clone());
        depot.inject(self.pending.clone());
        ctrl.call_next(req, depot, res).await;
    }
}
