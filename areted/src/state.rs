//! Shared runtime state and its two access paths.
//!
//! Writes go through [`SharedSwitch`], a mutex that is held across
//! netlink reconciles. Reads go through [`ConfigReader`], a lock-free
//! snapshot the [`ConfigStore`] republishes after every commit — so
//! rendering a page or checking a session cookie never queues behind an
//! in-flight apply.
//!
//! The session key is deliberately *not* part of the snapshot: it is
//! process-lifetime and immutable, so bundling it would force every
//! republish to carry it forward — a load-then-store that is only
//! race-free while the store is the sole writer. Kept separate, the
//! publish is a single unconditional store and there is nothing to race.

use std::sync::Arc;

use arc_swap::ArcSwap;
use salvo::prelude::*;

use crate::api::system::SystemApplyError;
use crate::auth::HmacKey;
use crate::config::dataplane::{DataplaneConfig, DataplaneError};
use crate::config::device_map::SwitchModel;
use crate::config::system::SystemConfig;
use crate::config::{Config, ConfigStore, SwitchApply};

/// Read half of the config snapshot. Freely cloneable; can only load.
#[derive(Clone)]
pub struct ConfigReader(Arc<ArcSwap<Config>>);

impl ConfigReader {
    /// One atomic load, no refcount bump. Cheap enough for every request.
    pub fn load(&self) -> arc_swap::Guard<Arc<Config>> {
        self.0.load()
    }
}

/// Write half. Not `Clone` — there is exactly one, and
/// [`ConfigStore::new`] consumes it, so "the store is the sole writer"
/// is checked by the compiler rather than upheld by convention.
pub struct ConfigPublisher(Arc<ArcSwap<Config>>);

impl ConfigPublisher {
    pub(crate) fn store(&self, config: Arc<Config>) {
        self.0.store(config);
    }
}

/// The only way to make either half, and they're born joined.
pub fn config_channel(initial: Config) -> (ConfigPublisher, ConfigReader) {
    let inner = Arc::new(ArcSwap::from_pointee(initial));
    (ConfigPublisher(inner.clone()), ConfigReader(inner))
}

/// The cookie-signing key, generated once at startup. Immutable for the
/// life of the process; rotating it would log every operator out.
pub type SessionKey = Arc<HmacKey>;

/// The production [`SwitchApply`]: the real kernel over netlink, the
/// real `/etc` under `/`. A separate struct from [`Switch`] so a
/// handler can borrow it and the store mutably at the same time —
/// commit takes both.
pub struct KernelApply {
    pub manager: netlink_arena::SwitchManager,
    files: crate::api::system::SystemFiles,
}

impl KernelApply {
    pub fn new(manager: netlink_arena::SwitchManager) -> Self {
        Self {
            manager,
            files: crate::api::system::SystemFiles::live(),
        }
    }
}

impl SwitchApply for KernelApply {
    fn apply_dataplane(&mut self, dataplane: &DataplaneConfig) -> Result<(), DataplaneError> {
        dataplane.apply_all(&mut self.manager)
    }

    fn apply_system(&mut self, system: &SystemConfig) -> Result<(), SystemApplyError> {
        crate::api::system::apply_all(&self.files, system)
    }
}

/// Switch state shared across handlers: the kernel-facing half (netlink
/// connection plus system-file access) and the config store. One lock
/// guards both so a reconcile can't race a config edit.
pub struct Switch {
    pub kernel: KernelApply,
    pub store: ConfigStore,
    /// Hardware model, detected from DMI once at startup.
    pub model: SwitchModel,
}

pub type SharedSwitch = Arc<tokio::sync::Mutex<Switch>>;

pub struct InjectState {
    pub state: ConfigReader,
    pub session_key: SessionKey,
    pub switch: SharedSwitch,
    pub sample: crate::stats::SampleSubscriber,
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
        depot.inject(self.switch.clone());
        depot.inject(self.sample.clone());
        ctrl.call_next(req, depot, res).await;
    }
}
