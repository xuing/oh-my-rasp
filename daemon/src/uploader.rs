//! Cloud forwarder: decoupled HTTP Shipper (Task 2), Control/Heartbeat manager
//! (Task 3), and Rule-Overhead Telemetry Flusher (Task 4) backed by the
//! crash-safe segmented WAL [`Outbox`].
//!
//! Task topology (see `main.rs` for Task 1, the Tailer + WAL Writer):
//! - **Task 1 (Tailer + WAL Writer)**: zero network I/O; appends detections to
//!   [`Outbox`], commits `spool.cursor.json`, and signals `wal_notify`.
//! - **Task 2 (HTTP Shipper)** (`uploader::shipper`): wakes on `wal_notify` or
//!   backoff timer, peeks pending records from [`Outbox`], uploads with typed
//!   error handling (dead-lettering `400`/`413`/`422`, retaining on
//!   `401`/`403`/`404`, honoring `429` `Retry-After`, jittered exponential
//!   backoff on `408`/`5xx`/network), and advances `outbox.ack.json`.
//! - **Task 3 (Control / Heartbeat)** (`uploader::heartbeat`): persists
//!   `agent_id` in `<buffer_dir>/agent-identity.json` (`0600`, reuses on
//!   restart, re-registers on `404`), runs heartbeats + policy pulls, writes
//!   `control.json`, and publishes [`CloudIdentity`] via `tokio::sync::watch`.
//! - **Task 4 (Telemetry Flusher)** (`uploader::telemetry`): periodically
//!   flushes per-rule latency rollups decoupled from attack event delivery.

mod heartbeat;
mod shipper;
mod telemetry;
#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{Notify, watch};

use crate::cloud::CloudClient;
use crate::config::CloudConfig;
use crate::control::Controller;
use crate::installed_policy::InstalledPolicy;
use crate::model::CloudIdentity;
use crate::outbox::Outbox;
use crate::store::EventStore;
use crate::util;

use self::heartbeat::ControlHeartbeatTask;
use self::shipper::HttpShipperTask;
use self::telemetry::TelemetryFlusherTask;

/// Compare-and-invalidate signal carrying the specific `agent_id`(s) rejected
/// with `404 agent_not_found` so a stale wake from an in-flight request using an
/// older `agent_id` never invalidates a freshly registered identity.
#[derive(Clone, Default)]
struct ReregisterSignal {
    rejected_agent_ids: Arc<Mutex<Vec<String>>>,
    notify: Arc<Notify>,
}

impl ReregisterSignal {
    fn notify_rejected(&self, agent_id: &str) {
        if agent_id.is_empty() {
            return;
        }
        {
            let mut ids = self.rejected_agent_ids.lock().expect("reregister mutex");
            if !ids.iter().any(|id| id == agent_id) {
                if ids.len() >= 16 {
                    ids.remove(0);
                }
                ids.push(agent_id.to_string());
            }
        }
        self.notify.notify_one();
    }

    fn take_pending(&self) -> Vec<String> {
        let mut ids = self.rejected_agent_ids.lock().expect("reregister mutex");
        std::mem::take(&mut *ids)
    }

    async fn notified(&self) {
        self.notify.notified().await;
    }
}

/// Observable cloud status for the console and Prometheus `/metrics`.
#[derive(Debug, Clone, Serialize, Default)]
pub struct CloudStatus {
    pub enabled: bool,
    pub connected: bool,
    pub registered: bool,
    pub agent_id: String,
    pub policy_id: Option<String>,
    pub policy_version: i64,
    pub pending: usize,
    pub uploaded_total: u64,
    pub failed_total: u64,
    pub dropped_total: u64,
    pub dead_lettered_total: u64,
    pub last_error: Option<String>,
    pub last_upload_at: Option<String>,
    pub last_heartbeat_at: Option<String>,
    /// Events waiting in outboxes this daemon does not upload from, found at start-up.
    pub held_events: Vec<crate::deployment::HeldEvents>,
}

/// Shared, cheaply-cloneable handle to the live cloud status.
///
/// When attached to an [`Outbox`] via [`CloudStatusHandle::with_outbox`],
/// [`snapshot`](Self::snapshot) reads `pending`, `dropped_total`, and
/// `dead_lettered_total` directly from the WAL outbox so concurrent tailer and
/// shipper tasks can never overwrite each other's counters with stale values.
#[derive(Clone)]
pub struct CloudStatusHandle {
    inner: Arc<Mutex<CloudStatus>>,
    outbox: Option<Arc<Outbox>>,
}

impl CloudStatusHandle {
    #[cfg(test)]
    pub fn new(enabled: bool) -> Self {
        let status = CloudStatus {
            enabled,
            ..Default::default()
        };
        Self {
            inner: Arc::new(Mutex::new(status)),
            outbox: None,
        }
    }

    pub fn with_outbox(enabled: bool, outbox: Arc<Outbox>) -> Self {
        let status = CloudStatus {
            enabled,
            ..Default::default()
        };
        Self {
            inner: Arc::new(Mutex::new(status)),
            outbox: Some(outbox),
        }
    }

    pub fn snapshot(&self) -> CloudStatus {
        let mut snap = self.inner.lock().expect("status mutex").clone();
        if let Some(outbox) = &self.outbox {
            let stats = outbox.stats();
            snap.pending = stats.pending;
            snap.dropped_total = stats.dropped_total;
            snap.dead_lettered_total = stats.dead_lettered_total;
        }
        snap
    }

    pub(crate) fn update(&self, f: impl FnOnce(&mut CloudStatus)) {
        f(&mut self.inner.lock().expect("status mutex"));
    }
}

/// Full-jitter exponential backoff (`base ..= max`, default `1s..60s`).
#[derive(Debug, Clone)]
pub struct BackoffPolicy {
    pub base: Duration,
    pub max: Duration,
    attempts: u32,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base: Duration::from_secs(1),
            max: Duration::from_secs(60),
            attempts: 0,
        }
    }
}

impl BackoffPolicy {
    #[cfg(test)]
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            attempts: 0,
        }
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
    }

    /// Compute the next full-jitter delay in `[1ms, min(max, base * 2^attempt)]`.
    pub fn next_delay(&mut self) -> Duration {
        let shift = self.attempts.min(10);
        let mult = 1u32 << shift;
        let cap = self.base.saturating_mul(mult).min(self.max);
        self.attempts = self.attempts.saturating_add(1);
        jittered_duration(cap)
    }
}

fn jittered_duration(cap: Duration) -> Duration {
    let cap_ms = cap.as_millis().min(u128::from(u64::MAX)) as u64;
    if cap_ms <= 1 {
        return cap;
    }
    let mut raw = [0u8; 8];
    let rand_u64 = if util::random_bytes(&mut raw).is_ok() {
        u64::from_le_bytes(raw)
    } else {
        cap_ms / 2
    };
    let chosen_ms = (rand_u64 % cap_ms).saturating_add(1);
    Duration::from_millis(chosen_ms)
}

/// Spawn Task 2 (HTTP Shipper) and Task 3 (Control / Heartbeat) when a cloud
/// client is active. Returns join handles for both tasks (empty when standalone).
#[allow(clippy::too_many_arguments)]
pub fn spawn_cloud_tasks(
    cloud_cfg: CloudConfig,
    identity_path: PathBuf,
    client: Option<Arc<CloudClient>>,
    installed: Arc<InstalledPolicy>,
    controller: Option<Arc<Controller>>,
    store: Option<Arc<EventStore>>,
    outbox: Arc<Outbox>,
    wal_notify: Arc<Notify>,
    status: CloudStatusHandle,
    shutdown: watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let Some(client) = client else {
        return Vec::new();
    };

    let (identity_tx, identity_rx) = watch::channel::<Option<CloudIdentity>>(None);
    let reregister_signal = ReregisterSignal::default();

    let control_task = ControlHeartbeatTask::new(
        cloud_cfg.clone(),
        identity_path,
        client.clone(),
        installed,
        controller,
        store.clone(),
        identity_tx,
        reregister_signal.clone(),
        status.clone(),
        shutdown.clone(),
    );

    let shipper_task = HttpShipperTask::new(
        cloud_cfg,
        client.clone(),
        outbox,
        wal_notify,
        identity_rx.clone(),
        reregister_signal.clone(),
        status,
        shutdown.clone(),
    );

    let mut handles = vec![
        tokio::spawn(control_task.run()),
        tokio::spawn(shipper_task.run()),
    ];

    // Independent Task 4: periodic (60s) per-rule timing telemetry rollup flusher.
    // Runs decoupled from HttpShipperTask so telemetry errors never block attack
    // uploads and rollups never enter the WAL / PG outbox.
    if let Some(store) = store {
        let telemetry_task =
            TelemetryFlusherTask::new(client, store, identity_rx, reregister_signal, shutdown);
        handles.push(tokio::spawn(telemetry_task.run()));
    }

    handles
}

enum FlushOutcome {
    Empty,
    More,
    Backoff(Duration),
}
