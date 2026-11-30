//! Cloud forwarder: decoupled HTTP Shipper (Task 2) and Control/Heartbeat
//! manager (Task 3) backed by the crash-safe segmented WAL [`Outbox`].
//!
//! Task topology (see `main.rs` for Task 1, the Tailer + WAL Writer):
//! - **Task 1 (Tailer + WAL Writer)**: zero network I/O; appends detections to
//!   [`Outbox`], commits `spool.cursor.json`, and signals `wal_notify`.
//! - **Task 2 (HTTP Shipper)**: wakes on `wal_notify` or backoff timer, peeks
//!   pending records from [`Outbox`], uploads with typed error handling (dead-
//!   lettering `400`/`413`/`422`, retaining on `401`/`403`/`404`, honoring `429`
//!   `Retry-After`, jittered exponential backoff on `408`/`5xx`/network), and
//!   advances `outbox.ack.json`.
//! - **Task 3 (Control / Heartbeat)**: persists `agent_id` in
//!   `<buffer_dir>/agent-identity.json` (`0600`, reuses on restart, re-registers
//!   on `404`), runs heartbeats + policy pulls, writes `control.json`, and
//!   publishes [`CloudIdentity`] via `tokio::sync::watch`.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tokio::time::{MissedTickBehavior, interval, sleep};

use crate::cloud::{
    AgentRuntimeState, BatchUploadResponse, CloudClient, RuleOverheadSamplePayload, UploadError,
    clamp_nonneg_i64,
};
use crate::config::CloudConfig;
use crate::control::Controller;
use crate::model::{AgentEvent, BatchEventItem, CloudIdentity};
use crate::outbox::{AckItemMeta, Outbox, OutboxAck, PendingItem};
use crate::store::EventStore;
use crate::util::{self, now_rfc3339};

/// Maximum overall time spent draining pending WAL events during graceful shutdown.
const DEFAULT_FINAL_FLUSH_DEADLINE: Duration = Duration::from_secs(5);
/// Maximum time spent flushing pending rule-overhead telemetry on graceful shutdown.
const DEFAULT_TELEMETRY_FINAL_FLUSH_DEADLINE: Duration = Duration::from_secs(2);
/// Maximum failed telemetry rollup buckets retained in memory across retries.
const MAX_PENDING_TELEMETRY_BUCKETS: usize = 8;
/// Maximum events per `POST /api/v1/events/batch` request (matching API limit).
pub const MAX_BATCH_EVENTS: usize = 200;
/// Maximum serialized JSON payload bytes per batch request (strictly `< 2 MiB`).
pub const MAX_BATCH_PAYLOAD_BYTES: usize = (2 * 1024 * 1024) - 4096;
/// Periodic interval for flushing aggregated per-rule timing rollups to
/// `POST /api/v1/telemetry/rule-overhead`.
pub const DEFAULT_TELEMETRY_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
/// Maximum samples per `POST /api/v1/telemetry/rule-overhead` request (matching API limit).
pub const MAX_RULE_OVERHEAD_SAMPLES_PER_REQUEST: usize = 500;
const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");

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

/// Persisted agent identity + installed policy metadata written atomically
/// (`0600`) to `<buffer_dir>/agent-identity.json` so restarts reuse the existing
/// `agent_id` and know which policy version is installed in `control.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedIdentity {
    pub agent_id: String,
    pub backend_url: String,
    pub app_id: String,
    pub environment_id: String,
    #[serde(default)]
    pub installed_policy_id: Option<String>,
    #[serde(default)]
    pub installed_policy_version: i64,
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

    fn update(&self, f: impl FnOnce(&mut CloudStatus)) {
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
    buffer_dir: PathBuf,
    client: Option<Arc<CloudClient>>,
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
        buffer_dir.join("agent-identity.json"),
        client.clone(),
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

/// A policy assignment as the cloud reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PolicyRef {
    id: Option<String>,
    version: i64,
}

/// The policy to report upstream. With a control file to write, that is the one last written to
/// it successfully (`installed`, nothing when none is known), whatever the cloud assigns: an
/// assignment the daemon refused, or could not pull, is not applied, and whether a refusal is
/// outstanding at this moment does not change what the file holds. Without a control file the
/// daemon applies nothing and reports the assignment.
fn reported_policy(
    assigned: PolicyRef,
    installed: Option<&PolicyRef>,
    has_control_file: bool,
) -> PolicyRef {
    if has_control_file {
        installed.cloned().unwrap_or_default()
    } else {
        assigned
    }
}

// ---------------------------------------------------------------------------
// Task 3: Control / Heartbeat + Persisted agent_id
// ---------------------------------------------------------------------------

struct ControlHeartbeatTask {
    cfg: CloudConfig,
    identity_path: PathBuf,
    client: Arc<CloudClient>,
    controller: Option<Arc<Controller>>,
    store: Option<Arc<EventStore>>,
    identity_tx: watch::Sender<Option<CloudIdentity>>,
    reregister_signal: ReregisterSignal,
    status: CloudStatusHandle,
    identity: CloudIdentity,
    installed_policy: Option<PolicyRef>,
    backoff: BackoffPolicy,
    shutdown: watch::Receiver<bool>,
}

impl ControlHeartbeatTask {
    #[allow(clippy::too_many_arguments)]
    fn new(
        cfg: CloudConfig,
        identity_path: PathBuf,
        client: Arc<CloudClient>,
        controller: Option<Arc<Controller>>,
        store: Option<Arc<EventStore>>,
        identity_tx: watch::Sender<Option<CloudIdentity>>,
        reregister_signal: ReregisterSignal,
        status: CloudStatusHandle,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        let identity = CloudIdentity {
            app_id: cfg.app_id.clone(),
            environment_id: cfg.environment_id.clone(),
            ..Default::default()
        };
        Self {
            cfg,
            identity_path,
            client,
            controller,
            store,
            identity_tx,
            reregister_signal,
            status,
            identity,
            installed_policy: None,
            backoff: BackoffPolicy::default(),
            shutdown,
        }
    }

    async fn run(mut self) {
        // Attempt to reuse persisted agent_id + installed policy metadata across
        // restarts. Reconcile policy via startup heartbeat BEFORE publishing the
        // identity to the shipper so uploads carry the true installed policy.
        if let Some(saved) = load_persisted_identity(
            &self.identity_path,
            self.client.base_url(),
            &self.cfg.app_id,
            &self.cfg.environment_id,
        ) {
            tracing::info!(
                agent_id = %saved.agent_id,
                path = %self.identity_path.display(),
                "reusing persisted agent identity"
            );
            self.identity.agent_id = saved.agent_id.clone();
            let control_has_policy = self
                .controller
                .as_ref()
                .is_none_or(|c| c.snapshot().policy.is_some());
            if control_has_policy
                && (saved.installed_policy_id.is_some() || saved.installed_policy_version > 0)
            {
                self.installed_policy = Some(PolicyRef {
                    id: saved.installed_policy_id.clone(),
                    version: saved.installed_policy_version,
                });
                self.identity.policy_id = saved.installed_policy_id.clone();
                self.identity.policy_version = saved.installed_policy_version;
            }
            self.status.update(|s| {
                s.registered = true;
                s.agent_id = self.identity.agent_id.clone();
                s.policy_id = self.identity.policy_id.clone();
                s.policy_version = self.identity.policy_version;
            });
            // Reconcile policy with the control plane first; if startup heartbeat
            // fails transiently (offline), publish the restored identity anyway.
            self.heartbeat().await;
            if !self.identity.agent_id.is_empty() && self.identity_tx.borrow().is_none() {
                self.publish_identity();
            }
        }

        if self.identity.agent_id.is_empty() && !*self.shutdown.borrow() {
            self.ensure_registered().await;
        }

        let mut hb_tick = interval(Duration::from_secs(self.cfg.heartbeat_interval_s.max(5)));
        hb_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        hb_tick.tick().await; // consume immediate first tick (handled above)

        loop {
            if *self.shutdown.borrow() {
                break;
            }
            if self.identity.agent_id.is_empty() {
                let delay = self.backoff.next_delay();
                tokio::select! {
                    _ = sleep(delay) => {
                        self.ensure_registered().await;
                    }
                    _ = self.reregister_signal.notified() => {
                        let _ = self.reregister_signal.take_pending();
                        self.ensure_registered().await;
                    }
                    _ = self.shutdown.changed() => {
                        if *self.shutdown.borrow() { break; }
                    }
                }
                continue;
            }

            tokio::select! {
                _ = hb_tick.tick() => {
                    self.heartbeat().await;
                }
                _ = self.reregister_signal.notified() => {
                    let rejected = self.reregister_signal.take_pending();
                    self.handle_reregister_signal(&rejected).await;
                }
                _ = self.shutdown.changed() => {
                    if *self.shutdown.borrow() { break; }
                }
            }
        }
        tracing::info!("cloud control/heartbeat task stopped");
    }

    async fn handle_reregister_signal(&mut self, rejected_ids: &[String]) {
        if self.identity.agent_id.is_empty() {
            self.ensure_registered().await;
            return;
        }
        if !rejected_ids.iter().any(|id| id == &self.identity.agent_id) {
            tracing::debug!(
                active_agent_id = %self.identity.agent_id,
                ?rejected_ids,
                "ignoring stale 404 agent_not_found signal for superseded agent_id"
            );
            return;
        }
        tracing::warn!(
            agent_id = %self.identity.agent_id,
            "re-registering agent identity after 404 agent_not_found from control plane"
        );
        self.invalidate_identity();
        self.ensure_registered().await;
    }

    fn publish_identity(&self) {
        let value = if self.identity.agent_id.is_empty() {
            None
        } else {
            Some(self.identity.clone())
        };
        let _ = self.identity_tx.send(value);
    }

    fn invalidate_identity(&mut self) {
        self.identity.agent_id.clear();
        clear_persisted_identity(&self.identity_path);
        self.status.update(|s| {
            s.registered = false;
            s.connected = false;
            s.agent_id.clear();
        });
        self.publish_identity();
    }

    fn persist_identity(&self) {
        if self.identity.agent_id.is_empty() {
            return;
        }
        let persisted = PersistedIdentity {
            agent_id: self.identity.agent_id.clone(),
            backend_url: self.client.base_url().to_string(),
            app_id: self.cfg.app_id.clone(),
            environment_id: self.cfg.environment_id.clone(),
            installed_policy_id: self.identity.policy_id.clone(),
            installed_policy_version: self.identity.policy_version,
        };
        if let Err(err) = save_persisted_identity(&self.identity_path, &persisted) {
            tracing::warn!(
                %err,
                path = %self.identity_path.display(),
                "failed to persist agent identity"
            );
        }
    }

    fn build_runtime_state(&self) -> AgentRuntimeState {
        let mut state = AgentRuntimeState {
            daemon_version: Some(DAEMON_VERSION.to_string()),
            ..Default::default()
        };
        if let Some(controller) = &self.controller {
            let (doc, ctrl_status) = controller.view();
            state.mode = Some(doc.mode.as_str().to_string());
            state.outside_request = Some(doc.outside_request_view().effective.to_string());
            state.control_write_refused = Some(ctrl_status.write_refused.is_some());
        }
        if let Some(policy_id) = &self.identity.policy_id
            && !policy_id.is_empty()
        {
            state.installed_policy_id = Some(policy_id.clone());
        }
        if self.identity.policy_version > 0 {
            state.installed_policy_version = Some(self.identity.policy_version);
        }
        if let Some(store) = &self.store {
            let summary = store.runtime_state_summary();
            state.hook_misses_count = Some(summary.hook_misses_count);
            state.hook_misses_suppressed = Some(summary.hook_misses_suppressed);
            if !summary.agent_line.is_empty() {
                state.agent_line = Some(summary.agent_line);
            }
            if !summary.java_version.is_empty() {
                state.java_version = Some(summary.java_version);
            }
        }
        state
    }

    async fn ensure_registered(&mut self) {
        if !self.identity.agent_id.is_empty() {
            return;
        }
        match self.client.register().await {
            Ok(assignment) => {
                if let Some(id) = assignment.agent_id {
                    self.identity.agent_id = id;
                }
                self.backoff.reset();

                let assigned = PolicyRef {
                    id: assignment.policy_id,
                    version: assignment.policy_version,
                };
                let (reported, _) = self.settle_policy(assigned).await;
                self.identity.policy_id = reported.id.clone();
                self.identity.policy_version = reported.version;
                self.persist_identity();
                self.status.update(|s| {
                    s.registered = true;
                    s.connected = true;
                    s.agent_id = self.identity.agent_id.clone();
                    s.policy_id = reported.id;
                    s.policy_version = reported.version;
                    s.last_error = None;
                });
                self.publish_identity();
                tracing::info!(
                    agent_id = %self.identity.agent_id,
                    "registered with control plane"
                );
            }
            Err(err) => {
                self.status.update(|s| {
                    s.connected = false;
                    s.last_error = Some(format!("register: {err}"));
                });
                tracing::warn!(%err, "control-plane registration failed; buffering events");
            }
        }
    }

    async fn heartbeat(&mut self) {
        if self.identity.agent_id.is_empty() {
            return;
        }
        let runtime_state = self.build_runtime_state();
        match self
            .client
            .heartbeat(&self.identity.agent_id, Some(&runtime_state))
            .await
        {
            Ok(assignment) => {
                self.backoff.reset();
                let assigned = PolicyRef {
                    id: assignment.policy_id,
                    version: assignment.policy_version,
                };
                let (reported, agent_not_found) = self.settle_policy(assigned).await;
                if agent_not_found {
                    tracing::warn!(
                        agent_id = %self.identity.agent_id,
                        "policy pull returned 404 agent_not_found; clearing persisted identity and re-registering"
                    );
                    self.invalidate_identity();
                    self.ensure_registered().await;
                    return;
                }
                let prev_policy = (
                    self.identity.policy_id.clone(),
                    self.identity.policy_version,
                );
                if self.controller.is_some() || reported.id.is_some() {
                    self.identity.policy_id = reported.id.clone();
                    self.identity.policy_version = reported.version;
                }
                if prev_policy
                    != (
                        self.identity.policy_id.clone(),
                        self.identity.policy_version,
                    )
                {
                    self.persist_identity();
                }
                self.status.update(|s| {
                    s.connected = true;
                    s.registered = true;
                    s.policy_id = reported.id;
                    if self.controller.is_some() || reported.version > 0 {
                        s.policy_version = reported.version;
                    }
                    s.last_heartbeat_at = Some(now_rfc3339());
                    s.last_error = None;
                });
                self.publish_identity();
            }
            Err(err) if err.is_agent_not_found() => {
                tracing::warn!(
                    agent_id = %self.identity.agent_id,
                    "heartbeat returned 404 agent_not_found; clearing persisted identity and re-registering"
                );
                self.invalidate_identity();
                self.ensure_registered().await;
            }
            Err(UploadError::AuthRejected { status, body }) => {
                tracing::warn!(
                    status,
                    "heartbeat authentication rejected; keeping persisted agent_id and backing off"
                );
                self.status.update(|s| {
                    s.connected = false;
                    s.last_error = Some(format!("heartbeat auth HTTP {status}: {body}"));
                });
            }
            Err(err) => {
                self.status.update(|s| {
                    s.connected = false;
                    s.last_error = Some(format!("heartbeat: {err}"));
                });
            }
        }
    }

    async fn settle_policy(&mut self, assigned: PolicyRef) -> (PolicyRef, bool) {
        let agent_not_found = self.refresh_policy(&assigned).await;
        (
            reported_policy(
                assigned,
                self.installed_policy.as_ref(),
                self.controller.is_some(),
            ),
            agent_not_found,
        )
    }

    /// Pull policy and apply it to `control.json`. Returns `true` when the control
    /// plane rejected the request with `404 agent_not_found`.
    async fn refresh_policy(&mut self, assigned: &PolicyRef) -> bool {
        let Some(controller) = &self.controller else {
            return false;
        };
        if self.identity.agent_id.is_empty() {
            return false;
        }
        match self.client.pull_policy(&self.identity.agent_id).await {
            Ok(policy) => {
                let has_policy = policy.is_some();
                let assignment = assigned
                    .id
                    .as_ref()
                    .map(|id| format!("{id}@{}", assigned.version));
                match controller.set_policy_assigned(policy, assignment.as_deref()) {
                    Ok(changed) => {
                        if changed {
                            tracing::info!("distributed updated policy to the control file");
                        }
                        self.installed_policy = has_policy.then(|| assigned.clone());
                    }
                    Err(err)
                        if err
                            .downcast_ref::<crate::control::ControlTooLarge>()
                            .is_some() => {}
                    Err(err) => tracing::warn!(%err, "failed to write policy to control file"),
                }
                false
            }
            Err(UploadError::AgentNotFound { .. }) => true,
            Err(UploadError::AuthRejected { status, body }) => {
                tracing::warn!(
                    status,
                    %body,
                    "policy pull authentication rejected; keeping last policy"
                );
                false
            }
            Err(err) => {
                tracing::debug!(%err, "policy pull failed; keeping last policy");
                false
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Task 2: HTTP Shipper
// ---------------------------------------------------------------------------

enum FlushOutcome {
    Empty,
    More,
    Backoff(Duration),
}

struct HttpShipperTask {
    cfg: CloudConfig,
    client: Arc<CloudClient>,
    outbox: Arc<Outbox>,
    wal_notify: Arc<Notify>,
    identity_rx: watch::Receiver<Option<CloudIdentity>>,
    reregister_signal: ReregisterSignal,
    status: CloudStatusHandle,
    backoff: BackoffPolicy,
    /// Whether `/api/v1/events/batch` is supported by the control plane.
    /// Automatically flips to `false` on HTTP `404` (non-`agent_not_found`) or `405`
    /// so legacy servers fall back to single-event `POST /api/v1/events/{type}`.
    batch_supported: bool,
    /// Maximum serialized JSON payload bytes per batch request (default `< 2 MiB`).
    max_batch_payload_bytes: usize,
    /// Deadline until which uploads are paused (from 429 Retry-After, 5xx, or
    /// auth errors). Maintained independently of routine heartbeat identity
    /// updates and respected during graceful shutdown.
    retry_until: Option<Instant>,
    final_flush_deadline: Duration,
    shutdown: watch::Receiver<bool>,
}

impl HttpShipperTask {
    #[allow(clippy::too_many_arguments)]
    fn new(
        cfg: CloudConfig,
        client: Arc<CloudClient>,
        outbox: Arc<Outbox>,
        wal_notify: Arc<Notify>,
        identity_rx: watch::Receiver<Option<CloudIdentity>>,
        reregister_signal: ReregisterSignal,
        status: CloudStatusHandle,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            cfg,
            client,
            outbox,
            wal_notify,
            identity_rx,
            reregister_signal,
            status,
            backoff: BackoffPolicy::default(),
            batch_supported: true,
            max_batch_payload_bytes: MAX_BATCH_PAYLOAD_BYTES,
            retry_until: None,
            final_flush_deadline: DEFAULT_FINAL_FLUSH_DEADLINE,
            shutdown,
        }
    }

    async fn run(mut self) {
        let poll_interval = Duration::from_millis(self.cfg.upload_interval_ms.max(100));
        let mut tick = interval(poll_interval);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            if *self.shutdown.borrow() {
                break;
            }

            // Honor any active retry deadline independently of routine heartbeat
            // identity refreshes; wake early only on shutdown or when a genuine
            // 404 re-registration assigns a different non-empty agent_id.
            if let Some(until) = self.retry_until {
                if Instant::now() < until {
                    let prev_agent_id = self
                        .identity_rx
                        .borrow()
                        .as_ref()
                        .map(|i| i.agent_id.clone());
                    tokio::select! {
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(until)) => {
                            self.retry_until = None;
                        }
                        changed = self.identity_rx.changed() => {
                            if changed.is_ok() {
                                let new_agent_id = self
                                    .identity_rx
                                    .borrow()
                                    .as_ref()
                                    .filter(|i| !i.agent_id.is_empty())
                                    .map(|i| i.agent_id.clone());
                                if new_agent_id.is_some() && new_agent_id != prev_agent_id {
                                    self.retry_until = None;
                                    self.backoff.reset();
                                    self.batch_supported = true;
                                }
                            }
                        }
                        _ = self.shutdown.changed() => {
                            if *self.shutdown.borrow() { break; }
                        }
                    }
                    continue;
                }
                self.retry_until = None;
            }

            let ident = self.identity_rx.borrow().clone();
            if let Some(ident) = ident
                && !ident.agent_id.is_empty()
                && self.outbox.stats().pending > 0
            {
                match self.flush_once(&ident).await {
                    FlushOutcome::More => {
                        self.retry_until = None;
                        tokio::task::yield_now().await;
                        continue;
                    }
                    FlushOutcome::Backoff(delay) => {
                        self.retry_until = Some(Instant::now() + delay);
                        continue;
                    }
                    FlushOutcome::Empty => {
                        self.retry_until = None;
                    }
                }
            }

            tokio::select! {
                _ = self.wal_notify.notified() => {}
                _ = self.identity_rx.changed() => {}
                _ = tick.tick() => {}
                _ = self.shutdown.changed() => {
                    if *self.shutdown.borrow() { break; }
                }
            }
        }

        // Bounded final flush on graceful shutdown (only after Task 1 has
        // finished committing its final WAL batch in main.rs). Respects any
        // active retry_until deadline and caps total drain time to one overall
        // deadline (default 5s). Remaining events stay durably in the WAL.
        let backed_off = self.retry_until.is_some_and(|until| Instant::now() < until);
        let final_ident = self.identity_rx.borrow().clone();
        if !backed_off
            && let Some(ident) = final_ident
            && !ident.agent_id.is_empty()
            && self.outbox.stats().pending > 0
        {
            let deadline = self.final_flush_deadline;
            let _ = tokio::time::timeout(deadline, async {
                while self.outbox.stats().pending > 0 {
                    match self.flush_once(&ident).await {
                        FlushOutcome::More => continue,
                        FlushOutcome::Empty | FlushOutcome::Backoff(_) => break,
                    }
                }
            })
            .await;
        }
        tracing::info!("cloud HTTP shipper task stopped");
    }

    async fn flush_once(&mut self, ident: &CloudIdentity) -> FlushOutcome {
        let batch_max = self.cfg.upload_batch_max.clamp(1, MAX_BATCH_EVENTS);
        let items = match self.outbox.peek_batch(batch_max) {
            Ok(items) => items,
            Err(err) => {
                tracing::warn!(%err, "failed to read batch from WAL outbox");
                return FlushOutcome::Backoff(self.backoff.next_delay());
            }
        };
        if items.is_empty() {
            return FlushOutcome::Empty;
        }

        let envelope_overhead = batch_envelope_overhead(ident);
        let mut payload_bytes = envelope_overhead;
        let mut prepared: Vec<(PendingItem, BatchEventItem)> = Vec::with_capacity(items.len());

        for item in items {
            let line = match serde_json::to_string(&item.record.raw) {
                Ok(s) => s,
                Err(err) => {
                    if !prepared.is_empty() {
                        break;
                    }
                    let _ = self
                        .outbox
                        .dead_letter_and_ack(&item, &format!("serialize error: {err}"));
                    continue;
                }
            };
            let Some(event) = AgentEvent::parse_line(0, item.record.received_at.clone(), &line)
            else {
                if !prepared.is_empty() {
                    break;
                }
                let _ = self
                    .outbox
                    .dead_letter_and_ack(&item, "unparseable event JSON in WAL");
                continue;
            };
            let Some(batch_item) = event.to_cloud_batch_item(ident, &item.record.client_event_id)
            else {
                if !prepared.is_empty() {
                    break;
                }
                let _ = self.outbox.advance_ack(item.next_ack, 1, item.record_bytes);
                continue;
            };
            let item_bytes = match serde_json::to_vec(&batch_item) {
                Ok(v) => v.len(),
                Err(err) => {
                    if !prepared.is_empty() {
                        break;
                    }
                    let _ = self
                        .outbox
                        .dead_letter_and_ack(&item, &format!("batch serialize error: {err}"));
                    continue;
                }
            };
            let single_total = envelope_overhead.saturating_add(item_bytes);
            if single_total > self.max_batch_payload_bytes {
                if !prepared.is_empty() {
                    break;
                }
                let reason = format!(
                    "batch item serialized size ({single_total} bytes) exceeds max payload ({} bytes)",
                    self.max_batch_payload_bytes
                );
                tracing::warn!(
                    client_event_id = %item.record.client_event_id,
                    single_total,
                    max_bytes = self.max_batch_payload_bytes,
                    "single event exceeds maximum batch payload size; moving to deadletter without posting"
                );
                match self.outbox.dead_letter_and_ack(&item, &reason) {
                    Ok(_) => {
                        self.status.update(|s| {
                            s.last_error = Some(format!("dead-lettered {reason}"));
                        });
                        continue;
                    }
                    Err(err) => {
                        tracing::error!(%err, "failed to write deadletter entry for oversized event");
                        return FlushOutcome::Backoff(self.backoff.next_delay());
                    }
                }
            }
            let sep = usize::from(!prepared.is_empty());
            if !prepared.is_empty()
                && payload_bytes.saturating_add(sep).saturating_add(item_bytes)
                    > self.max_batch_payload_bytes
            {
                break;
            }
            payload_bytes = payload_bytes.saturating_add(sep).saturating_add(item_bytes);
            prepared.push((item, batch_item));
        }

        if prepared.is_empty() {
            return if self.outbox.stats().pending > 0 {
                FlushOutcome::More
            } else {
                FlushOutcome::Empty
            };
        }

        if self.batch_supported {
            self.flush_batch(ident, prepared).await
        } else {
            self.flush_single_events(ident, prepared).await
        }
    }

    async fn flush_batch(
        &mut self,
        ident: &CloudIdentity,
        prepared: Vec<(PendingItem, BatchEventItem)>,
    ) -> FlushOutcome {
        let batch_items: Vec<BatchEventItem> =
            prepared.iter().map(|(_, item)| item.clone()).collect();
        match self.client.upload_batch(ident, &batch_items).await {
            Ok(resp) => self.commit_batch_response(&prepared, resp),
            Err(UploadError::EndpointUnsupported { status, .. }) => {
                tracing::info!(
                    status,
                    "control plane does not support /api/v1/events/batch; falling back to single-event upload"
                );
                self.batch_supported = false;
                self.flush_single_events(ident, prepared).await
            }
            Err(UploadError::PermanentReject { status, body }) => {
                if prepared.len() == 1 {
                    let (pending, _) = &prepared[0];
                    let reason = format!("HTTP {status}: {body}");
                    tracing::warn!(
                        status,
                        client_event_id = %pending.record.client_event_id,
                        "control plane permanently rejected event; moving to deadletter"
                    );
                    match self.outbox.dead_letter_and_ack(pending, &reason) {
                        Ok(_) => {
                            self.status.update(|s| {
                                s.connected = true;
                                s.last_error = Some(format!("dead-lettered {reason}"));
                            });
                            if self.outbox.stats().pending > 0 {
                                FlushOutcome::More
                            } else {
                                FlushOutcome::Empty
                            }
                        }
                        Err(err) => {
                            tracing::error!(%err, "failed to write deadletter entry");
                            FlushOutcome::Backoff(self.backoff.next_delay())
                        }
                    }
                } else {
                    tracing::warn!(
                        status,
                        batch_len = prepared.len(),
                        "batch rejected at envelope level; isolating items individually"
                    );
                    self.flush_batch_individually(ident, prepared).await
                }
            }
            Err(UploadError::AgentNotFound { body }) => {
                tracing::warn!(
                    agent_id = %ident.agent_id,
                    "batch upload returned 404 agent_not_found; triggering identity re-registration"
                );
                self.status.update(|s| {
                    s.connected = false;
                    s.failed_total += 1;
                    s.last_error = Some(format!("upload HTTP 404 agent_not_found: {body}"));
                });
                self.reregister_signal.notify_rejected(&ident.agent_id);
                FlushOutcome::Backoff(self.backoff.next_delay())
            }
            Err(UploadError::AuthRejected { status, body }) => {
                tracing::warn!(
                    status,
                    "batch upload authentication rejected; retaining events in outbox and backing off"
                );
                self.status.update(|s| {
                    s.connected = false;
                    s.failed_total += 1;
                    s.last_error = Some(format!("upload auth HTTP {status}: {body}"));
                });
                FlushOutcome::Backoff(self.backoff.next_delay())
            }
            Err(UploadError::RateLimited { retry_after, body }) => {
                let delay = retry_after.unwrap_or_else(|| self.backoff.next_delay());
                tracing::warn!(
                    retry_after_s = delay.as_secs(),
                    "control plane rate limited batch upload (HTTP 429); backing off"
                );
                self.status.update(|s| {
                    s.connected = false;
                    s.failed_total += 1;
                    s.last_error = Some(format!("upload HTTP 429: {body}"));
                });
                FlushOutcome::Backoff(delay)
            }
            Err(UploadError::Transient { status, message }) => {
                let delay = self.backoff.next_delay();
                tracing::debug!(
                    ?status,
                    %message,
                    backoff_ms = delay.as_millis(),
                    "transient batch upload error; will retry"
                );
                self.status.update(|s| {
                    s.connected = false;
                    s.failed_total += 1;
                    s.last_error = Some(format!("upload transient: {message}"));
                });
                FlushOutcome::Backoff(delay)
            }
        }
    }

    async fn flush_batch_individually(
        &mut self,
        ident: &CloudIdentity,
        prepared: Vec<(PendingItem, BatchEventItem)>,
    ) -> FlushOutcome {
        let mut iter = prepared.into_iter();
        while let Some((pending, item)) = iter.next() {
            match self
                .client
                .upload_batch(ident, std::slice::from_ref(&item))
                .await
            {
                Ok(resp) => {
                    let single = [(pending, item)];
                    if let FlushOutcome::Backoff(d) = self.commit_batch_response(&single, resp) {
                        return FlushOutcome::Backoff(d);
                    }
                }
                Err(UploadError::EndpointUnsupported { status, .. }) => {
                    tracing::info!(
                        status,
                        "control plane does not support /api/v1/events/batch; falling back to single-event upload"
                    );
                    self.batch_supported = false;
                    let mut rest = vec![(pending, item)];
                    rest.extend(iter);
                    return self.flush_single_events(ident, rest).await;
                }
                Err(UploadError::PermanentReject { status, body }) => {
                    let reason = format!("HTTP {status}: {body}");
                    tracing::warn!(
                        status,
                        client_event_id = %pending.record.client_event_id,
                        "control plane permanently rejected event; moving to deadletter"
                    );
                    match self.outbox.dead_letter_and_ack(&pending, &reason) {
                        Ok(_) => {
                            self.status.update(|s| {
                                s.connected = true;
                                s.last_error = Some(format!("dead-lettered {reason}"));
                            });
                        }
                        Err(err) => {
                            tracing::error!(%err, "failed to write deadletter entry");
                            return FlushOutcome::Backoff(self.backoff.next_delay());
                        }
                    }
                }
                Err(UploadError::AgentNotFound { body }) => {
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP 404 agent_not_found: {body}"));
                    });
                    self.reregister_signal.notify_rejected(&ident.agent_id);
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::AuthRejected { status, body }) => {
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload auth HTTP {status}: {body}"));
                    });
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::RateLimited { retry_after, body }) => {
                    let delay = retry_after.unwrap_or_else(|| self.backoff.next_delay());
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP 429: {body}"));
                    });
                    return FlushOutcome::Backoff(delay);
                }
                Err(UploadError::Transient { message, .. }) => {
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload transient: {message}"));
                    });
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
            }
        }
        if self.outbox.stats().pending > 0 {
            FlushOutcome::More
        } else {
            FlushOutcome::Empty
        }
    }

    fn commit_batch_response(
        &mut self,
        prepared: &[(PendingItem, BatchEventItem)],
        resp: BatchUploadResponse,
    ) -> FlushOutcome {
        self.backoff.reset();
        let mut seen_idx = HashSet::new();
        let mut dead_letters: Vec<(&crate::outbox::WalRecord, OutboxAck, String)> = Vec::new();
        for rej in &resp.rejected {
            if rej.index >= prepared.len() || !seen_idx.insert(rej.index) {
                continue;
            }
            let pending = &prepared[rej.index].0;
            let code = if rej.code.is_empty() {
                "rejected"
            } else {
                rej.code.as_str()
            };
            let reason = if rej.message.is_empty() {
                format!("batch reject {code}")
            } else {
                format!("batch reject {code}: {}", rej.message)
            };
            tracing::warn!(
                index = rej.index,
                client_event_id = %pending.record.client_event_id,
                code,
                message = %rej.message,
                "batch item rejected by control plane; moving only rejected item to deadletter"
            );
            dead_letters.push((&pending.record, pending.next_ack, reason));
        }

        let item_metas: Vec<AckItemMeta> = prepared
            .iter()
            .map(|(p, _)| AckItemMeta {
                next_ack: p.next_ack,
                record_bytes: p.record_bytes,
            })
            .collect();
        match self
            .outbox
            .ack_batch_with_deadletters(&item_metas, &dead_letters)
        {
            Ok(_) => {
                let delivered = prepared.len().saturating_sub(dead_letters.len()) as u64;
                let rejected_count = dead_letters.len();
                self.status.update(|s| {
                    s.connected = true;
                    s.uploaded_total += delivered;
                    if delivered > 0 {
                        s.last_upload_at = Some(now_rfc3339());
                    }
                    if rejected_count == 0 {
                        s.last_error = None;
                    } else {
                        s.last_error = Some(format!(
                            "batch rejected {rejected_count} event(s) -> deadletter"
                        ));
                    }
                });
                if self.outbox.stats().pending > 0 {
                    FlushOutcome::More
                } else {
                    FlushOutcome::Empty
                }
            }
            Err(err) => {
                tracing::error!(%err, "failed to persist batch deadletters / advance outbox.ack.json");
                FlushOutcome::Backoff(self.backoff.next_delay())
            }
        }
    }

    async fn flush_single_events(
        &mut self,
        ident: &CloudIdentity,
        prepared: Vec<(PendingItem, BatchEventItem)>,
    ) -> FlushOutcome {
        for (pending, item) in prepared {
            let body = item.to_single_event_body(ident);
            match self
                .client
                .upload_event(&item.event_type, &body, item.client_event_id.as_deref())
                .await
            {
                Ok(()) => {
                    self.backoff.reset();
                    match self
                        .outbox
                        .advance_ack(pending.next_ack, 1, pending.record_bytes)
                    {
                        Ok(_) => {
                            self.status.update(|s| {
                                s.connected = true;
                                s.uploaded_total += 1;
                                s.last_upload_at = Some(now_rfc3339());
                                s.last_error = None;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(%err, "failed to advance outbox.ack.json");
                            return FlushOutcome::Backoff(self.backoff.next_delay());
                        }
                    }
                }
                Err(UploadError::PermanentReject { status, body }) => {
                    let reason = format!("HTTP {status}: {body}");
                    tracing::warn!(
                        status,
                        client_event_id = %pending.record.client_event_id,
                        "control plane permanently rejected event; moving to deadletter"
                    );
                    match self.outbox.dead_letter_and_ack(&pending, &reason) {
                        Ok(_) => {
                            self.status.update(|s| {
                                s.connected = true;
                                s.last_error = Some(format!("dead-lettered {reason}"));
                            });
                        }
                        Err(err) => {
                            tracing::error!(%err, "failed to write deadletter entry");
                            return FlushOutcome::Backoff(self.backoff.next_delay());
                        }
                    }
                    // Never head-of-line stall: keep draining subsequent items!
                }
                Err(UploadError::AgentNotFound { body }) => {
                    tracing::warn!(
                        agent_id = %ident.agent_id,
                        "upload returned 404 agent_not_found; triggering identity re-registration"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP 404 agent_not_found: {body}"));
                    });
                    self.reregister_signal.notify_rejected(&ident.agent_id);
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::AuthRejected { status, body }) => {
                    tracing::warn!(
                        status,
                        "upload authentication rejected; retaining event in outbox and backing off"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload auth HTTP {status}: {body}"));
                    });
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::EndpointUnsupported { status, body }) => {
                    tracing::warn!(
                        status,
                        event_type = %item.event_type,
                        "single-event upload endpoint unsupported; retaining event and backing off"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP {status}: {body}"));
                    });
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::RateLimited { retry_after, body }) => {
                    let delay = retry_after.unwrap_or_else(|| self.backoff.next_delay());
                    tracing::warn!(
                        retry_after_s = delay.as_secs(),
                        "control plane rate limited upload (HTTP 429); backing off"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP 429: {body}"));
                    });
                    return FlushOutcome::Backoff(delay);
                }
                Err(UploadError::Transient { status, message }) => {
                    let delay = self.backoff.next_delay();
                    tracing::debug!(
                        ?status,
                        %message,
                        backoff_ms = delay.as_millis(),
                        "transient upload error; will retry"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload transient: {message}"));
                    });
                    return FlushOutcome::Backoff(delay);
                }
            }
        }

        if self.outbox.stats().pending > 0 {
            FlushOutcome::More
        } else {
            FlushOutcome::Empty
        }
    }
}

fn batch_envelope_overhead(ident: &CloudIdentity) -> usize {
    serde_json::json!({
        "application_id": ident.app_id,
        "environment_id": ident.environment_id,
        "agent_id": ident.agent_id,
        "events": []
    })
    .to_string()
    .len()
}

// ---------------------------------------------------------------------------
// Task 4: Periodic (60s) Rule-Overhead Telemetry Rollup Flusher
// ---------------------------------------------------------------------------

/// Sealed telemetry rollup bucket preserving its original `bucket_start` minute
/// and policy attribution across retries without folding back into newer windows.
struct PendingTelemetryBucket {
    remaining_chunks: VecDeque<Vec<RuleOverheadSamplePayload>>,
}

struct TelemetryFlusherTask {
    client: Arc<CloudClient>,
    store: Arc<EventStore>,
    identity_rx: watch::Receiver<Option<CloudIdentity>>,
    reregister_signal: ReregisterSignal,
    flush_interval: Duration,
    final_flush_deadline: Duration,
    backoff: BackoffPolicy,
    retry_until: Option<Instant>,
    endpoint_supported: bool,
    pending_buckets: VecDeque<PendingTelemetryBucket>,
    shutdown: watch::Receiver<bool>,
}

impl TelemetryFlusherTask {
    fn new(
        client: Arc<CloudClient>,
        store: Arc<EventStore>,
        identity_rx: watch::Receiver<Option<CloudIdentity>>,
        reregister_signal: ReregisterSignal,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            client,
            store,
            identity_rx,
            reregister_signal,
            flush_interval: DEFAULT_TELEMETRY_FLUSH_INTERVAL,
            final_flush_deadline: DEFAULT_TELEMETRY_FINAL_FLUSH_DEADLINE,
            backoff: BackoffPolicy::default(),
            retry_until: None,
            endpoint_supported: true,
            pending_buckets: VecDeque::new(),
            shutdown,
        }
    }

    async fn run(mut self) {
        let mut tick = interval(self.flush_interval.max(Duration::from_millis(50)));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tick.tick().await; // wait one full window before first periodic flush

        let mut last_agent_id = self
            .identity_rx
            .borrow()
            .as_ref()
            .map(|i| i.agent_id.clone());

        loop {
            if *self.shutdown.borrow() {
                break;
            }

            if let Some(until) = self.retry_until {
                if Instant::now() < until {
                    tokio::select! {
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(until)) => {
                            self.retry_until = None;
                        }
                        changed = self.identity_rx.changed() => {
                            if changed.is_ok() {
                                let new_agent_id = self
                                    .identity_rx
                                    .borrow()
                                    .as_ref()
                                    .filter(|i| !i.agent_id.is_empty())
                                    .map(|i| i.agent_id.clone());
                                if new_agent_id.is_some() && new_agent_id != last_agent_id {
                                    last_agent_id = new_agent_id;
                                    self.retry_until = None;
                                    self.backoff.reset();
                                    self.endpoint_supported = true;
                                }
                            }
                        }
                        _ = self.shutdown.changed() => {
                            if *self.shutdown.borrow() { break; }
                        }
                    }
                    continue;
                }
                self.retry_until = None;
            }

            // Retry any sealed pending buckets immediately once backoff elapses
            // or a freshly re-registered agent_id becomes active.
            if !self.pending_buckets.is_empty() {
                let ident = self.identity_rx.borrow().clone();
                if let Some(ident) = ident
                    && !ident.agent_id.is_empty()
                {
                    last_agent_id = Some(ident.agent_id.clone());
                    if let FlushOutcome::Backoff(delay) = self.flush_once(&ident).await {
                        self.retry_until = Some(Instant::now() + delay);
                        continue;
                    }
                }
            }

            tokio::select! {
                _ = tick.tick() => {
                    let ident = self.identity_rx.borrow().clone();
                    if let Some(ident) = ident
                        && !ident.agent_id.is_empty()
                    {
                        last_agent_id = Some(ident.agent_id.clone());
                        if let FlushOutcome::Backoff(delay) = self.flush_once(&ident).await {
                            self.retry_until = Some(Instant::now() + delay);
                        }
                    }
                }
                changed = self.identity_rx.changed() => {
                    if changed.is_ok() {
                        let new_agent_id = self
                            .identity_rx
                            .borrow()
                            .as_ref()
                            .filter(|i| !i.agent_id.is_empty())
                            .map(|i| i.agent_id.clone());
                        if new_agent_id.is_some() && new_agent_id != last_agent_id {
                            last_agent_id = new_agent_id;
                            self.endpoint_supported = true;
                        }
                    }
                }
                _ = self.shutdown.changed() => {
                    if *self.shutdown.borrow() { break; }
                }
            }
        }

        // Bounded final telemetry flush on graceful shutdown (runs in phase 2
        // after Task 1 tailer stops in main.rs). Respects any active backoff.
        let backed_off = self.retry_until.is_some_and(|until| Instant::now() < until);
        let final_ident = self.identity_rx.borrow().clone();
        if !backed_off
            && self.endpoint_supported
            && let Some(ident) = final_ident
            && !ident.agent_id.is_empty()
        {
            let deadline = self.final_flush_deadline;
            let _ = tokio::time::timeout(deadline, self.flush_once(&ident)).await;
        }
        tracing::info!("rule-overhead telemetry flusher task stopped");
    }

    async fn flush_once(&mut self, ident: &CloudIdentity) -> FlushOutcome {
        let drained = self.store.take_pending_rule_rollups();
        if !self.endpoint_supported {
            // Legacy control plane without /api/v1/telemetry/rule-overhead: clean no-op.
            self.pending_buckets.clear();
            return FlushOutcome::Empty;
        }

        if !drained.is_empty() {
            // Preserve the JVM's source minute bucket and omit policy_id/policy_version because
            // RuleTimer samples do not carry per-sample policy attribution (never stamp a newer
            // active policy onto older timing windows).
            let payloads: Vec<RuleOverheadSamplePayload> = drained
                .iter()
                .map(|item| RuleOverheadSamplePayload {
                    bucket_start: Some(item.bucket_start.clone()),
                    policy_id: None,
                    policy_version: None,
                    rule_id: item.sample.algorithm.clone(),
                    hook: item.sample.hook.clone(),
                    executions: clamp_nonneg_i64(item.sample.executions),
                    blocked: clamp_nonneg_i64(item.sample.blocked),
                    total_ns: clamp_nonneg_i64(item.sample.total_ns),
                    max_ns: clamp_nonneg_i64(item.sample.max_ns),
                })
                .collect();

            let remaining_chunks: VecDeque<Vec<RuleOverheadSamplePayload>> = payloads
                .chunks(MAX_RULE_OVERHEAD_SAMPLES_PER_REQUEST)
                .map(|c| c.to_vec())
                .collect();
            self.pending_buckets
                .push_back(PendingTelemetryBucket { remaining_chunks });
            while self.pending_buckets.len() > MAX_PENDING_TELEMETRY_BUCKETS {
                self.pending_buckets.pop_front();
            }
        }

        while let Some(front) = self.pending_buckets.front_mut() {
            let Some(chunk) = front.remaining_chunks.front() else {
                self.pending_buckets.pop_front();
                continue;
            };
            match self.client.upload_rule_overhead(ident, chunk).await {
                Ok(_) => {
                    self.backoff.reset();
                    front.remaining_chunks.pop_front();
                    if front.remaining_chunks.is_empty() {
                        self.pending_buckets.pop_front();
                    }
                }
                Err(UploadError::EndpointUnsupported { status, .. }) => {
                    tracing::debug!(
                        status,
                        "control plane does not support /api/v1/telemetry/rule-overhead; skipping rule overhead rollups"
                    );
                    self.endpoint_supported = false;
                    self.pending_buckets.clear();
                    return FlushOutcome::Empty;
                }
                Err(UploadError::PermanentReject { status, body }) => {
                    tracing::warn!(
                        status,
                        %body,
                        "rule-overhead telemetry chunk permanently rejected; dropping rejected chunk and continuing"
                    );
                    front.remaining_chunks.pop_front();
                    if front.remaining_chunks.is_empty() {
                        self.pending_buckets.pop_front();
                    }
                }
                Err(UploadError::AgentNotFound { .. }) => {
                    tracing::warn!(
                        agent_id = %ident.agent_id,
                        "rule-overhead telemetry returned 404 agent_not_found; triggering identity re-registration"
                    );
                    self.reregister_signal.notify_rejected(&ident.agent_id);
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::AuthRejected { status, body }) => {
                    tracing::warn!(
                        status,
                        %body,
                        "rule-overhead telemetry authentication rejected; backing off"
                    );
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::RateLimited { retry_after, body }) => {
                    let delay = retry_after.unwrap_or_else(|| self.backoff.next_delay());
                    tracing::debug!(
                        retry_after_s = delay.as_secs(),
                        %body,
                        "rule-overhead telemetry rate limited (HTTP 429); backing off"
                    );
                    return FlushOutcome::Backoff(delay);
                }
                Err(UploadError::Transient { status, message }) => {
                    let delay = self.backoff.next_delay();
                    tracing::debug!(
                        ?status,
                        %message,
                        backoff_ms = delay.as_millis(),
                        "transient rule-overhead telemetry error; backing off"
                    );
                    return FlushOutcome::Backoff(delay);
                }
            }
        }
        FlushOutcome::Empty
    }
}

pub fn load_persisted_identity(
    path: &Path,
    expected_backend_url: &str,
    expected_app_id: &str,
    expected_env_id: &str,
) -> Option<PersistedIdentity> {
    let text = util::read_to_string_nofollow(path).ok()?;
    let saved: PersistedIdentity = serde_json::from_str(&text).ok()?;
    if saved.agent_id.trim().is_empty() {
        return None;
    }
    if saved.backend_url != expected_backend_url
        || saved.app_id != expected_app_id
        || saved.environment_id != expected_env_id
    {
        tracing::info!(
            path = %path.display(),
            "persisted agent identity belongs to a different target/app/environment; will re-register"
        );
        return None;
    }
    Some(saved)
}

pub fn save_persisted_identity(path: &Path, ident: &PersistedIdentity) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        util::ensure_private_dir(parent, 0o700)?;
    }
    let bytes = serde_json::to_vec_pretty(ident)?;
    util::atomic_write_file(path, &bytes, 0o600)?;
    Ok(())
}

pub fn clear_persisted_identity(path: &Path) {
    let _ = std::fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::CloudClient;
    use crate::config::BufferConfig;
    use crate::outbox::{WalRecord, client_event_id};
    use axum::http::{HeaderMap, StatusCode};
    use serde_json::{Value, json};

    fn assignment(id: &str, version: i64) -> PolicyRef {
        PolicyRef {
            id: Some(id.into()),
            version,
        }
    }

    fn wal_event(seq: u64, tag: &str) -> WalRecord {
        WalRecord {
            client_event_id: client_event_id("host-test", 1, 2, seq * 100),
            received_at: "2026-06-06T00:00:00Z".into(),
            raw: json!({
                "hook": "sql",
                "algorithm": "sqli",
                "action": "block",
                "message": tag,
                "seq": seq,
            }),
        }
    }

    #[test]
    fn the_reported_policy_is_the_installed_one_whatever_is_assigned() {
        let installed = assignment("p1", 1);
        assert_eq!(
            reported_policy(assignment("p2", 2), Some(&installed), true),
            installed
        );
        assert_eq!(
            reported_policy(assignment("p2", 2), None, true),
            PolicyRef::default()
        );
        assert_eq!(
            reported_policy(assignment("p2", 2), None, false),
            assignment("p2", 2)
        );
    }

    #[derive(Clone)]
    enum ScriptedUpload {
        Ok,
        Status(u16, Option<String>),
        DelayMs(u64),
    }

    struct Mock {
        next_agent_seq: u64,
        version: i64,
        policy: String,
        fail_policy: bool,
        heartbeat_404_once: bool,
        heartbeat_500: bool,
        register_calls: usize,
        heartbeat_calls: Vec<String>,
        upload_attempts: usize,
        uploads: Vec<(Option<String>, Value)>,
        upload_script: VecDeque<ScriptedUpload>,
    }

    impl Default for Mock {
        fn default() -> Self {
            Self {
                next_agent_seq: 1,
                version: 1,
                policy: "{\"version\":1}".into(),
                fail_policy: false,
                heartbeat_404_once: false,
                heartbeat_500: false,
                register_calls: 0,
                heartbeat_calls: Vec::new(),
                upload_attempts: 0,
                uploads: Vec::new(),
                upload_script: VecDeque::new(),
            }
        }
    }

    async fn mock_control_plane(mock: Arc<Mutex<Mock>>) -> std::net::SocketAddr {
        use axum::extract::{Path as AxumPath, State};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        type Shared = State<Arc<Mutex<Mock>>>;

        let app = Router::new()
            .route(
                "/api/v1/agents/register",
                post(move |State(state): Shared| async move {
                    let mut m = state.lock().unwrap();
                    m.register_calls += 1;
                    let id = format!("a{}", m.next_agent_seq);
                    m.next_agent_seq += 1;
                    Json(json!({
                        "id": id,
                        "policy_id": format!("p{}", m.version),
                        "policy_version": m.version,
                    }))
                }),
            )
            .route(
                "/api/v1/agents/{id}/heartbeat",
                post(
                    move |State(state): Shared, AxumPath(id): AxumPath<String>| async move {
                        let mut m = state.lock().unwrap();
                        m.heartbeat_calls.push(id.clone());
                        if m.heartbeat_404_once {
                            m.heartbeat_404_once = false;
                            return (
                                StatusCode::NOT_FOUND,
                                Json(json!({ "error": "agent not found" })),
                            );
                        }
                        if m.heartbeat_500 {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({ "error": "offline" })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "id": id,
                                "policy_id": format!("p{}", m.version),
                                "policy_version": m.version,
                            })),
                        )
                    },
                ),
            )
            .route(
                "/api/v1/agents/{id}/policy",
                get(|State(state): Shared| async move {
                    let m = state.lock().unwrap();
                    if m.fail_policy {
                        (StatusCode::INTERNAL_SERVER_ERROR, String::new())
                    } else {
                        (StatusCode::OK, m.policy.clone())
                    }
                }),
            )
            .route(
                "/api/v1/events/attack",
                post(
                    |State(state): Shared, headers: HeaderMap, Json(body): Json<Value>| async move {
                        let idem = headers
                            .get("x-idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let action = {
                            let mut m = state.lock().unwrap();
                            m.upload_attempts += 1;
                            m.upload_script.pop_front().unwrap_or(ScriptedUpload::Ok)
                        };
                        match action {
                            ScriptedUpload::Ok => {
                                state.lock().unwrap().uploads.push((idem, body));
                                (StatusCode::ACCEPTED, HeaderMap::new(), "ok".to_string())
                            }
                            ScriptedUpload::DelayMs(ms) => {
                                tokio::time::sleep(Duration::from_millis(ms)).await;
                                state.lock().unwrap().uploads.push((idem, body));
                                (StatusCode::ACCEPTED, HeaderMap::new(), "ok".to_string())
                            }
                            ScriptedUpload::Status(code, retry_after) => {
                                let mut resp_headers = HeaderMap::new();
                                if let Some(ra) = retry_after {
                                    resp_headers.insert(
                                        axum::http::header::RETRY_AFTER,
                                        ra.parse().unwrap(),
                                    );
                                }
                                (
                                    StatusCode::from_u16(code).unwrap(),
                                    resp_headers,
                                    format!("scripted {code}"),
                                )
                            }
                        }
                    },
                ),
            )
            .with_state(mock);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    fn make_harness(
        dir: &Path,
        addr: std::net::SocketAddr,
        controller: Option<Arc<Controller>>,
    ) -> (
        ControlHeartbeatTask,
        HttpShipperTask,
        Arc<Outbox>,
        CloudStatusHandle,
    ) {
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            ..CloudConfig::default()
        };
        let buf_cfg = BufferConfig {
            dir: dir.to_path_buf(),
            max_pending: 1000,
            max_pending_bytes: 16 * 1024 * 1024,
        };
        let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let status = CloudStatusHandle::with_outbox(true, outbox.clone());
        let (id_tx, id_rx) = watch::channel(None);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let wal_notify = Arc::new(Notify::new());
        let rereg_signal = ReregisterSignal::default();

        let mut control = ControlHeartbeatTask::new(
            cfg.clone(),
            dir.join("agent-identity.json"),
            client.clone(),
            controller,
            None,
            id_tx,
            rereg_signal.clone(),
            status.clone(),
            sd_rx.clone(),
        );
        control.backoff = BackoffPolicy::new(Duration::from_millis(10), Duration::from_millis(50));

        let mut shipper = HttpShipperTask::new(
            cfg,
            client,
            outbox.clone(),
            wal_notify,
            id_rx,
            rereg_signal,
            status.clone(),
            sd_rx,
        );
        shipper.backoff = BackoffPolicy::new(Duration::from_millis(10), Duration::from_millis(50));

        (control, shipper, outbox, status)
    }

    #[tokio::test]
    async fn a_refused_policy_is_not_reported_as_the_active_version() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let controller = Arc::new(
            Controller::load_or_init(
                &dir.path().join("control.json"),
                crate::control::Mode::Monitor,
            )
            .unwrap(),
        );
        let (mut control, mut shipper, outbox, status) =
            make_harness(dir.path(), addr, Some(controller.clone()));

        control.ensure_registered().await;
        assert_eq!(status.snapshot().policy_version, 1);
        assert_eq!(
            controller.snapshot().policy.as_deref(),
            Some("{\"version\":1}")
        );

        {
            let mut m = mock.lock().unwrap();
            m.version = 2;
            m.policy = "a".repeat(crate::control::MAX_CONTROL_BYTES);
        }
        control.heartbeat().await;
        assert_eq!(status.snapshot().policy_version, 1);
        assert_eq!(status.snapshot().policy_id.as_deref(), Some("p1"));
        assert!(controller.policy_refused());

        outbox.append_batch(&[wal_event(1, "ev1")]).unwrap();
        let ident = control.identity.clone();
        let _ = shipper.flush_once(&ident).await;
        let (_, body) = mock.lock().unwrap().uploads.pop().expect("upload");
        assert_eq!(body["policy_version"], json!(1));
        assert_eq!(body["policy_id"], json!("p1"));

        {
            let mut m = mock.lock().unwrap();
            m.version = 1;
            m.policy = "{\"version\":1}".into();
        }
        control.heartbeat().await;
        assert!(!controller.policy_refused());
        assert!(controller.status().write_refused.is_none());
    }

    #[tokio::test]
    async fn a_failed_policy_pull_after_a_new_assignment_still_reports_the_installed_version() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let controller = Arc::new(
            Controller::load_or_init(
                &dir.path().join("control.json"),
                crate::control::Mode::Monitor,
            )
            .unwrap(),
        );
        let (mut control, mut shipper, outbox, status) =
            make_harness(dir.path(), addr, Some(controller.clone()));

        control.ensure_registered().await;
        {
            let mut m = mock.lock().unwrap();
            m.version = 2;
            m.fail_policy = true;
        }
        control.heartbeat().await;
        assert_eq!(status.snapshot().policy_version, 1);
        assert_eq!(status.snapshot().policy_id.as_deref(), Some("p1"));

        outbox.append_batch(&[wal_event(1, "ev1")]).unwrap();
        let ident = control.identity.clone();
        let _ = shipper.flush_once(&ident).await;
        let (_, body) = mock.lock().unwrap().uploads.pop().expect("upload");
        assert_eq!(body["policy_id"], json!("p1"));
        assert_eq!(body["policy_version"], json!(1));
    }

    #[tokio::test]
    async fn a_console_write_clearing_a_refusal_does_not_make_the_refused_version_active() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let controller = Arc::new(
            Controller::load_or_init(
                &dir.path().join("control.json"),
                crate::control::Mode::Monitor,
            )
            .unwrap(),
        );
        let (mut control, mut shipper, outbox, status) =
            make_harness(dir.path(), addr, Some(controller.clone()));

        control.ensure_registered().await;
        {
            let mut m = mock.lock().unwrap();
            m.version = 2;
            m.policy = "a".repeat(crate::control::MAX_CONTROL_BYTES);
        }
        control.heartbeat().await;
        assert!(controller.policy_refused());

        controller
            .update(Some(crate::control::Mode::Block), None)
            .unwrap();
        assert!(!controller.policy_refused());

        mock.lock().unwrap().fail_policy = true;
        control.heartbeat().await;
        assert_eq!(status.snapshot().policy_version, 1);
        outbox.append_batch(&[wal_event(1, "ev1")]).unwrap();
        let ident = control.identity.clone();
        let _ = shipper.flush_once(&ident).await;
        let (_, body) = mock.lock().unwrap().uploads.pop().expect("upload");
        assert_eq!(body["policy_id"], json!("p1"));
        assert_eq!(body["policy_version"], json!(1));
    }

    #[tokio::test]
    async fn wal_crash_recovery_replays_unacked_events_across_restart() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        mock.lock().unwrap().upload_script = VecDeque::from([
            ScriptedUpload::Ok,
            ScriptedUpload::Status(503, None), // fails on #2 before simulated crash
        ]);
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();

        // Run 1: append 3 events, upload #1, fail on #2, then drop abruptly (hard crash).
        let rec1 = wal_event(1, "first");
        let rec2 = wal_event(2, "second");
        let rec3 = wal_event(3, "third");
        {
            let (mut control, mut shipper, outbox, _) = make_harness(dir.path(), addr, None);
            control.ensure_registered().await;
            outbox
                .append_batch(&[rec1.clone(), rec2.clone(), rec3.clone()])
                .unwrap();
            let ident = control.identity.clone();
            assert!(matches!(
                shipper.flush_once(&ident).await,
                FlushOutcome::Backoff(_)
            ));
            assert_eq!(outbox.stats().pending, 2);
        }

        // Run 2 (restart): remaining 2 events recover from WAL without duplicating #1.
        let (mut control2, mut shipper2, outbox2, status2) = make_harness(dir.path(), addr, None);
        assert_eq!(outbox2.stats().pending, 2);
        control2.ensure_registered().await;
        let ident = control2.identity.clone();
        let _ = shipper2.flush_once(&ident).await;
        assert_eq!(outbox2.stats().pending, 0);
        assert_eq!(status2.snapshot().uploaded_total, 2);

        let uploads = mock.lock().unwrap().uploads.clone();
        let msgs: Vec<&str> = uploads
            .iter()
            .map(|(_, b)| b["message"].as_str().unwrap())
            .collect();
        assert_eq!(msgs, vec!["first", "second", "third"]);
        assert_eq!(uploads[0].0.as_deref(), Some(rec1.client_event_id.as_str()));
        assert_eq!(uploads[1].0.as_deref(), Some(rec2.client_event_id.as_str()));
        assert_eq!(uploads[2].0.as_deref(), Some(rec3.client_event_id.as_str()));
    }

    #[tokio::test]
    async fn http_400_poison_pill_is_dead_lettered_while_later_events_succeed() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        mock.lock().unwrap().upload_script = VecDeque::from([
            ScriptedUpload::Status(400, None),
            ScriptedUpload::Ok,
            ScriptedUpload::Status(422, None),
            ScriptedUpload::Ok,
        ]);
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
        control.ensure_registered().await;

        outbox
            .append_batch(&[
                wal_event(1, "poison-400"),
                wal_event(2, "good-1"),
                wal_event(3, "poison-422"),
                wal_event(4, "good-2"),
            ])
            .unwrap();

        let ident = control.identity.clone();
        let outcome = shipper.flush_once(&ident).await;
        assert!(matches!(outcome, FlushOutcome::Empty));
        assert_eq!(outbox.stats().pending, 0);
        assert_eq!(status.snapshot().uploaded_total, 2);
        assert_eq!(status.snapshot().dead_lettered_total, 2);

        let msgs: Vec<String> = mock
            .lock()
            .unwrap()
            .uploads
            .iter()
            .map(|(_, b)| b["message"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(msgs, vec!["good-1", "good-2"]);

        let dl_text = std::fs::read_to_string(dir.path().join("deadletter.ndjson")).unwrap();
        assert!(dl_text.contains("poison-400"));
        assert!(dl_text.contains("poison-422"));
    }

    #[tokio::test]
    async fn http_401_and_403_backoff_without_dead_lettering() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        mock.lock().unwrap().upload_script = VecDeque::from([
            ScriptedUpload::Status(401, None),
            ScriptedUpload::Status(403, None),
            ScriptedUpload::Ok,
        ]);
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
        control.ensure_registered().await;
        outbox.append_batch(&[wal_event(1, "auth-retry")]).unwrap();

        let ident = control.identity.clone();
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Backoff(_)
        ));
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Backoff(_)
        ));
        assert_eq!(status.snapshot().dead_lettered_total, 0);
        assert!(!dir.path().join("deadletter.ndjson").exists());
        assert_eq!(outbox.stats().pending, 1, "event retained in outbox");

        // Credentials fixed -> next upload succeeds.
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Empty
        ));
        assert_eq!(outbox.stats().pending, 0);
        assert_eq!(status.snapshot().uploaded_total, 1);
        assert_eq!(status.snapshot().dead_lettered_total, 0);
    }

    #[tokio::test]
    async fn http_429_retry_after_and_5xx_backoff_then_succeed() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        mock.lock().unwrap().upload_script = VecDeque::from([
            ScriptedUpload::Status(429, Some("7".into())),
            ScriptedUpload::Status(503, None),
            ScriptedUpload::Ok,
        ]);
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
        control.ensure_registered().await;
        outbox.append_batch(&[wal_event(1, "rate-5xx")]).unwrap();

        let ident = control.identity.clone();
        match shipper.flush_once(&ident).await {
            FlushOutcome::Backoff(delay) => assert_eq!(delay, Duration::from_secs(7)),
            _ => panic!("expected Backoff(7s) for HTTP 429 Retry-After: 7"),
        }
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Backoff(_)
        ));
        assert_eq!(outbox.stats().pending, 1);
        assert_eq!(status.snapshot().failed_total, 2);

        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Empty
        ));
        assert_eq!(outbox.stats().pending, 0);
        assert_eq!(status.snapshot().uploaded_total, 1);
        assert_eq!(status.snapshot().dead_lettered_total, 0);
    }

    #[tokio::test]
    async fn slow_http_does_not_block_or_drop_wal_appends() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        // Make the first 5 uploads slow (120ms each).
        for _ in 0..5 {
            mock.lock()
                .unwrap()
                .upload_script
                .push_back(ScriptedUpload::DelayMs(120));
        }
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let buf_cfg = BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 500,
            max_pending_bytes: 16 * 1024 * 1024,
        };
        let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            upload_interval_ms: 50,
            ..CloudConfig::default()
        };
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let wal_notify = Arc::new(Notify::new());
        let status = CloudStatusHandle::with_outbox(true, outbox.clone());
        let (sd_tx, sd_rx) = watch::channel(false);

        let joins = spawn_cloud_tasks(
            cfg,
            dir.path().to_path_buf(),
            Some(client),
            None,
            None,
            outbox.clone(),
            wal_notify.clone(),
            status.clone(),
            sd_rx,
        );

        // Seed 1 event to start slow HTTP, then burst 49 more from the "tailer"
        // while HTTP is stalled — appending must complete quickly with 0 drops.
        outbox.append_batch(&[wal_event(1, "slow-1")]).unwrap();
        wal_notify.notify_one();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let start = std::time::Instant::now();
        for seq in 2..=50u64 {
            outbox
                .append_batch(&[wal_event(seq, &format!("ev-{seq}"))])
                .unwrap();
            wal_notify.notify_one();
        }
        let append_elapsed = start.elapsed();
        assert!(
            append_elapsed < Duration::from_millis(500),
            "WAL appends must not block on slow HTTP (took {append_elapsed:?})"
        );
        assert_eq!(outbox.stats().dropped_total, 0);

        // Wait for shipper to drain all 50 events.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while status.snapshot().uploaded_total < 50 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let _ = sd_tx.send(true);
        for j in joins {
            let _ = j.await;
        }
        assert_eq!(status.snapshot().uploaded_total, 50);
        assert_eq!(status.snapshot().dropped_total, 0);
        assert_eq!(outbox.stats().pending, 0);
    }

    #[tokio::test]
    async fn agent_id_persists_across_restarts_and_reregisters_on_404() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let id_path = dir.path().join("agent-identity.json");

        // Startup 1: registers as "a1" and persists 0600 agent-identity.json.
        {
            let cfg = CloudConfig {
                enabled: true,
                backend_url: format!("http://{addr}"),
                app_id: "app".into(),
                app_secret: "secret".into(),
                environment_id: "env".into(),
                ..CloudConfig::default()
            };
            let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
            let (id_tx, _id_rx) = watch::channel(None);
            let (sd_tx, sd_rx) = watch::channel(false);
            let task = ControlHeartbeatTask::new(
                cfg,
                id_path.clone(),
                client,
                None,
                None,
                id_tx,
                ReregisterSignal::default(),
                CloudStatusHandle::new(true),
                sd_rx,
            );
            let join = tokio::spawn(task.run());
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !id_path.exists() && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            let _ = sd_tx.send(true);
            join.await.unwrap();
        }

        assert!(id_path.exists());
        assert_eq!(mock.lock().unwrap().register_calls, 1);
        let saved: PersistedIdentity =
            serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
        assert_eq!(saved.agent_id, "a1");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&id_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // Startup 2: reuses "a1" without calling /register again!
        {
            let cfg = CloudConfig {
                enabled: true,
                backend_url: format!("http://{addr}"),
                app_id: "app".into(),
                app_secret: "secret".into(),
                environment_id: "env".into(),
                ..CloudConfig::default()
            };
            let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
            let (id_tx, mut id_rx) = watch::channel(None);
            let (sd_tx, sd_rx) = watch::channel(false);
            let task = ControlHeartbeatTask::new(
                cfg,
                id_path.clone(),
                client,
                None,
                None,
                id_tx,
                ReregisterSignal::default(),
                CloudStatusHandle::new(true),
                sd_rx,
            );
            let join = tokio::spawn(task.run());
            let _ = tokio::time::timeout(Duration::from_secs(2), id_rx.changed()).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = sd_tx.send(true);
            join.await.unwrap();
        }
        assert_eq!(
            mock.lock().unwrap().register_calls,
            1,
            "reused persisted agent_id without re-registering"
        );
        assert_eq!(mock.lock().unwrap().heartbeat_calls, vec!["a1"]);

        // Startup 3: server returns 404 for stale "a1" -> clears and re-registers as "a2".
        mock.lock().unwrap().heartbeat_404_once = true;
        {
            let cfg = CloudConfig {
                enabled: true,
                backend_url: format!("http://{addr}"),
                app_id: "app".into(),
                app_secret: "secret".into(),
                environment_id: "env".into(),
                ..CloudConfig::default()
            };
            let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
            let (id_tx, id_rx) = watch::channel(None);
            let (sd_tx, sd_rx) = watch::channel(false);
            let task = ControlHeartbeatTask::new(
                cfg,
                id_path.clone(),
                client,
                None,
                None,
                id_tx,
                ReregisterSignal::default(),
                CloudStatusHandle::new(true),
                sd_rx,
            );
            let join = tokio::spawn(task.run());
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                if id_rx.borrow().as_ref().is_some_and(|i| i.agent_id == "a2") {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            let _ = sd_tx.send(true);
            join.await.unwrap();
        }
        assert_eq!(mock.lock().unwrap().register_calls, 2);
        let saved2: PersistedIdentity =
            serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
        assert_eq!(saved2.agent_id, "a2");
    }

    #[tokio::test]
    async fn retry_deadline_survives_same_agent_heartbeat_and_is_respected_on_shutdown() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        // First upload returns HTTP 429 with Retry-After: 30s.
        mock.lock()
            .unwrap()
            .upload_script
            .push_back(ScriptedUpload::Status(429, Some("30".into())));
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();

        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            upload_interval_ms: 100,
            ..CloudConfig::default()
        };
        let buf_cfg = BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
        };
        let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
        outbox
            .append_batch(&[wal_event(1, "rate-limited")])
            .unwrap();
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let status = CloudStatusHandle::with_outbox(true, outbox.clone());
        let ident = CloudIdentity {
            app_id: "app".into(),
            environment_id: "env".into(),
            agent_id: "a1".into(),
            policy_id: Some("p1".into()),
            policy_version: 1,
        };
        let (id_tx, id_rx) = watch::channel(Some(ident.clone()));
        let (sd_tx, sd_rx) = watch::channel(false);
        let wal_notify = Arc::new(Notify::new());
        let shipper = HttpShipperTask::new(
            cfg,
            client,
            outbox.clone(),
            wal_notify.clone(),
            id_rx,
            ReregisterSignal::default(),
            status,
            sd_rx,
        );
        let join = tokio::spawn(shipper.run());

        // Wait for first upload attempt to hit HTTP 429 and set retry_until.
        let deadline = Instant::now() + Duration::from_secs(2);
        while mock.lock().unwrap().upload_attempts < 1 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(mock.lock().unwrap().upload_attempts, 1);

        // Simulate routine heartbeat publishing the SAME agent_id: must NOT
        // cancel the 30s retry_until deadline!
        let _ = id_tx.send(Some(CloudIdentity {
            policy_version: 2,
            ..ident
        }));
        wal_notify.notify_one();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            mock.lock().unwrap().upload_attempts,
            1,
            "routine heartbeat with same agent_id must not cancel active retry_until"
        );

        // Shutdown while still within retry_until must NOT send an extra attempt.
        let _ = sd_tx.send(true);
        join.await.unwrap();
        assert_eq!(
            mock.lock().unwrap().upload_attempts,
            1,
            "graceful shutdown must respect active retry_until backoff"
        );
        assert_eq!(outbox.stats().pending, 1);
    }

    #[tokio::test]
    async fn shutdown_final_flush_respects_overall_deadline() {
        let mock = Arc::new(Mutex::new(Mock::default()));
        for _ in 0..5 {
            mock.lock()
                .unwrap()
                .upload_script
                .push_back(ScriptedUpload::DelayMs(400));
        }
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            ..CloudConfig::default()
        };
        let buf_cfg = BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
        };
        let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
        outbox
            .append_batch(&[wal_event(1, "s1"), wal_event(2, "s2"), wal_event(3, "s3")])
            .unwrap();
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let status = CloudStatusHandle::with_outbox(true, outbox.clone());
        let (_id_tx, id_rx) = watch::channel(Some(CloudIdentity {
            app_id: "app".into(),
            environment_id: "env".into(),
            agent_id: "a1".into(),
            ..Default::default()
        }));
        let (_sd_tx, sd_rx) = watch::channel(true); // immediately enter shutdown final flush
        let mut shipper = HttpShipperTask::new(
            cfg,
            client,
            outbox,
            Arc::new(Notify::new()),
            id_rx,
            ReregisterSignal::default(),
            status,
            sd_rx,
        );
        shipper.final_flush_deadline = Duration::from_millis(80);

        let start = Instant::now();
        shipper.run().await;
        assert!(
            start.elapsed() < Duration::from_millis(350),
            "final shutdown flush must respect overall deadline (took {:?})",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn reused_identity_reconciles_installed_policy_before_publishing() {
        let mock = Arc::new(Mutex::new(Mock {
            version: 3,
            policy: "{\"version\":3}".into(),
            ..Mock::default()
        }));
        let addr = mock_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let id_path = dir.path().join("agent-identity.json");
        let controller = Arc::new(
            Controller::load_or_init(
                &dir.path().join("control.json"),
                crate::control::Mode::Monitor,
            )
            .unwrap(),
        );
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            ..CloudConfig::default()
        };

        // Startup 1: registers as "a1" and installs policy p3@3 (persisted in agent-identity.json).
        {
            let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
            let (id_tx, mut id_rx) = watch::channel(None);
            let (sd_tx, sd_rx) = watch::channel(false);
            let task = ControlHeartbeatTask::new(
                cfg.clone(),
                id_path.clone(),
                client,
                Some(controller.clone()),
                None,
                id_tx,
                ReregisterSignal::default(),
                CloudStatusHandle::new(true),
                sd_rx,
            );
            let join = tokio::spawn(task.run());
            let _ = tokio::time::timeout(Duration::from_secs(2), id_rx.changed()).await;
            let _ = sd_tx.send(true);
            join.await.unwrap();
        }
        let saved: PersistedIdentity =
            serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
        assert_eq!(saved.installed_policy_id.as_deref(), Some("p3"));
        assert_eq!(saved.installed_policy_version, 3);

        // Startup 2 while offline (heartbeat returns 500): reused identity still
        // publishes restored installed policy p3@3 rather than version 0.
        mock.lock().unwrap().heartbeat_500 = true;
        {
            let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
            let (id_tx, mut id_rx) = watch::channel(None);
            let (sd_tx, sd_rx) = watch::channel(false);
            let task = ControlHeartbeatTask::new(
                cfg.clone(),
                id_path.clone(),
                client,
                Some(controller.clone()),
                None,
                id_tx,
                ReregisterSignal::default(),
                CloudStatusHandle::new(true),
                sd_rx,
            );
            let join = tokio::spawn(task.run());
            let _ = tokio::time::timeout(Duration::from_secs(2), id_rx.changed()).await;
            let published = id_rx.borrow().clone().expect("identity published");
            assert_eq!(published.agent_id, "a1");
            assert_eq!(published.policy_id.as_deref(), Some("p3"));
            assert_eq!(published.policy_version, 3);
            let _ = sd_tx.send(true);
            join.await.unwrap();
        }

        // Startup 3 while online with upgraded policy p4@4: reconciles to p4@4
        // BEFORE publishing identity to the shipper!
        {
            let mut m = mock.lock().unwrap();
            m.heartbeat_500 = false;
            m.version = 4;
            m.policy = "{\"version\":4}".into();
        }
        {
            let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
            let (id_tx, mut id_rx) = watch::channel(None);
            let (sd_tx, sd_rx) = watch::channel(false);
            let task = ControlHeartbeatTask::new(
                cfg,
                id_path,
                client,
                Some(controller),
                None,
                id_tx,
                ReregisterSignal::default(),
                CloudStatusHandle::new(true),
                sd_rx,
            );
            let join = tokio::spawn(task.run());
            let _ = tokio::time::timeout(Duration::from_secs(2), id_rx.changed()).await;
            let first_published = id_rx
                .borrow()
                .clone()
                .expect("reconciled identity published");
            assert_eq!(first_published.agent_id, "a1");
            assert_eq!(first_published.policy_id.as_deref(), Some("p4"));
            assert_eq!(first_published.policy_version, 4);
            let _ = sd_tx.send(true);
            join.await.unwrap();
        }
    }

    #[test]
    fn status_handle_reads_pending_directly_from_outbox() {
        let dir = tempfile::tempdir().unwrap();
        let buf_cfg = BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
        };
        let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
        let status = CloudStatusHandle::with_outbox(true, outbox.clone());
        assert_eq!(status.snapshot().pending, 0);

        outbox
            .append_batch(&[wal_event(1, "a"), wal_event(2, "b")])
            .unwrap();
        assert_eq!(status.snapshot().pending, 2);

        let items = outbox.peek_batch(2).unwrap();
        for item in &items {
            outbox
                .advance_ack(item.next_ack, 1, item.record_bytes)
                .unwrap();
        }
        assert_eq!(status.snapshot().pending, 0);
    }

    /// Extract the `(properties, required)` sets of a named schema in `api/api/openapi.yaml`.
    fn openapi_schema_fields(
        schema_name: &str,
    ) -> (
        std::collections::BTreeSet<String>,
        std::collections::BTreeSet<String>,
    ) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../api/api/openapi.yaml");
        let text = std::fs::read_to_string(&path).unwrap();
        let header = format!("    {schema_name}:");
        let mut lines = text.lines().skip_while(|l| *l != header);
        lines
            .next()
            .unwrap_or_else(|| panic!("{schema_name} missing from openapi.yaml"));
        let (mut properties, mut required) = (
            std::collections::BTreeSet::new(),
            std::collections::BTreeSet::new(),
        );
        for line in lines.take_while(|l| l.starts_with("      ")) {
            if let Some(list) = line.trim().strip_prefix("required: [") {
                required.extend(
                    list.trim_end_matches(']')
                        .split(',')
                        .map(|s| s.trim().to_string()),
                );
            } else if line.starts_with("        ")
                && !line.starts_with("         ")
                && let Some((name, _)) = line.trim().split_once(':')
            {
                properties.insert(name.to_string());
            }
        }
        assert!(
            !properties.is_empty(),
            "parsed empty properties for {schema_name}"
        );
        (properties, required)
    }

    #[derive(Clone)]
    enum ScriptedBatch {
        Respond(StatusCode, Value),
        RawStatus(StatusCode, String),
        DelayMs(u64),
    }

    struct BatchMock {
        next_agent_seq: u64,
        register_calls: usize,
        heartbeat_bodies: Vec<(String, Value)>,
        heartbeat_script: VecDeque<(StatusCode, Value)>,
        policy_script: VecDeque<(StatusCode, String)>,
        batch_requests: Vec<Value>,
        batch_script: VecDeque<ScriptedBatch>,
        telemetry_requests: Vec<Value>,
        telemetry_script: VecDeque<ScriptedBatch>,
        single_attacks: Vec<(Option<String>, Value)>,
        single_errors: Vec<(Option<String>, Value)>,
        single_script: VecDeque<StatusCode>,
    }

    impl Default for BatchMock {
        fn default() -> Self {
            Self {
                next_agent_seq: 1,
                register_calls: 0,
                heartbeat_bodies: Vec::new(),
                heartbeat_script: VecDeque::new(),
                policy_script: VecDeque::new(),
                batch_requests: Vec::new(),
                batch_script: VecDeque::new(),
                telemetry_requests: Vec::new(),
                telemetry_script: VecDeque::new(),
                single_attacks: Vec::new(),
                single_errors: Vec::new(),
                single_script: VecDeque::new(),
            }
        }
    }

    async fn mock_batch_control_plane(mock: Arc<Mutex<BatchMock>>) -> std::net::SocketAddr {
        use axum::extract::{Path as AxumPath, State};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        type Shared = State<Arc<Mutex<BatchMock>>>;

        let app = Router::new()
            .route(
                "/api/v1/agents/register",
                post(|State(state): Shared| async move {
                    let mut m = state.lock().unwrap();
                    m.register_calls += 1;
                    let id = format!("ag_{}", m.next_agent_seq);
                    m.next_agent_seq += 1;
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": id,
                            "policy_id": "pol_1",
                            "policy_version": 1,
                        })),
                    )
                }),
            )
            .route(
                "/api/v1/agents/{id}/heartbeat",
                post(
                    |State(state): Shared,
                     AxumPath(id): AxumPath<String>,
                     Json(body): Json<Value>| async move {
                        let mut m = state.lock().unwrap();
                        m.heartbeat_bodies.push((id.clone(), body));
                        if let Some((status, resp)) = m.heartbeat_script.pop_front() {
                            return (status, Json(resp));
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "id": id,
                                "policy_id": "pol_1",
                                "policy_version": 1,
                            })),
                        )
                    },
                ),
            )
            .route(
                "/api/v1/agents/{id}/policy",
                get(|State(state): Shared| async move {
                    let mut m = state.lock().unwrap();
                    if let Some((status, text)) = m.policy_script.pop_front() {
                        return (status, text);
                    }
                    (StatusCode::OK, "{\"version\":1}".to_string())
                }),
            )
            .route(
                "/api/v1/events/batch",
                post(|State(state): Shared, Json(body): Json<Value>| async move {
                    let mut m = state.lock().unwrap();
                    m.batch_requests.push(body.clone());
                    let count = body["events"].as_array().map_or(0, Vec::len);
                    match m.batch_script.pop_front() {
                        Some(ScriptedBatch::Respond(status, payload)) => {
                            (status, payload.to_string())
                        }
                        Some(ScriptedBatch::RawStatus(status, text)) => (status, text),
                        Some(ScriptedBatch::DelayMs(_)) | None => (
                            StatusCode::ACCEPTED,
                            json!({
                                "accepted": count,
                                "deduplicated": 0,
                                "rejected": [],
                            })
                            .to_string(),
                        ),
                    }
                }),
            )
            .route(
                "/api/v1/telemetry/rule-overhead",
                post(|State(state): Shared, Json(body): Json<Value>| async move {
                    let count = body["samples"].as_array().map_or(0, Vec::len);
                    let action = {
                        let mut m = state.lock().unwrap();
                        m.telemetry_requests.push(body);
                        m.telemetry_script.pop_front()
                    };
                    match action {
                        Some(ScriptedBatch::Respond(status, payload)) => {
                            (status, payload.to_string())
                        }
                        Some(ScriptedBatch::RawStatus(status, text)) => (status, text),
                        Some(ScriptedBatch::DelayMs(ms)) => {
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                            (
                                StatusCode::ACCEPTED,
                                json!({ "accepted": count }).to_string(),
                            )
                        }
                        None => (
                            StatusCode::ACCEPTED,
                            json!({ "accepted": count }).to_string(),
                        ),
                    }
                }),
            )
            .route(
                "/api/v1/events/attack",
                post(
                    |State(state): Shared, headers: HeaderMap, Json(body): Json<Value>| async move {
                        let idem = headers
                            .get("x-idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let mut m = state.lock().unwrap();
                        let status = m.single_script.pop_front().unwrap_or(StatusCode::ACCEPTED);
                        if status.is_success() {
                            m.single_attacks.push((idem, body));
                        }
                        (status, "attack-resp".to_string())
                    },
                ),
            )
            .route(
                "/api/v1/events/error",
                post(
                    |State(state): Shared, headers: HeaderMap, Json(body): Json<Value>| async move {
                        let idem = headers
                            .get("x-idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let mut m = state.lock().unwrap();
                        let status = m.single_script.pop_front().unwrap_or(StatusCode::ACCEPTED);
                        if status.is_success() {
                            m.single_errors.push((idem, body));
                        }
                        (status, "error-resp".to_string())
                    },
                ),
            )
            .with_state(mock);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    #[tokio::test]
    async fn batch_upload_partial_reject_dead_letters_only_rejected_and_handles_deduplicated() {
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        let rec0 = wal_event(1, "ev-accepted-1");
        let rec1 = wal_event(2, "ev-rejected-poison");
        let rec2 = wal_event(3, "ev-deduplicated");
        let rec3 = wal_event(4, "ev-accepted-2");
        mock.lock()
            .unwrap()
            .batch_script
            .push_back(ScriptedBatch::Respond(
                StatusCode::ACCEPTED,
                json!({
                    "accepted": 2,
                    "deduplicated": 1,
                    "rejected": [
                        {
                            "index": 1,
                            "client_event_id": rec1.client_event_id,
                            "code": "invalid_type",
                            "message": "rejected poison item"
                        }
                    ]
                }),
            ));

        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
        control.ensure_registered().await;
        outbox
            .append_batch(&[rec0.clone(), rec1.clone(), rec2.clone(), rec3.clone()])
            .unwrap();

        let ident = control.identity.clone();
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Empty
        ));
        assert_eq!(outbox.stats().pending, 0, "whole batch acked in WAL");
        assert_eq!(status.snapshot().uploaded_total, 3, "2 accepted + 1 dedup");
        assert_eq!(
            status.snapshot().dead_lettered_total,
            1,
            "only rejected item dead-lettered"
        );

        let dl_text = std::fs::read_to_string(dir.path().join("deadletter.ndjson")).unwrap();
        let dl_lines: Vec<&str> = dl_text.lines().collect();
        assert_eq!(dl_lines.len(), 1);
        assert!(dl_lines[0].contains("ev-rejected-poison"));
        assert!(dl_lines[0].contains("invalid_type"));
        assert!(!dl_text.contains("ev-accepted-1"));
        assert!(!dl_text.contains("ev-deduplicated"));
        assert!(!dl_text.contains("ev-accepted-2"));

        // Verify the posted batch envelope matches OpenAPI schemas strictly.
        let reqs = mock.lock().unwrap().batch_requests.clone();
        assert_eq!(reqs.len(), 1);
        let env = &reqs[0];
        let (env_props, env_req) = openapi_schema_fields("SecurityEventBatchRequest");
        let env_keys: std::collections::BTreeSet<String> =
            env.as_object().unwrap().keys().cloned().collect();
        assert!(
            env_keys.is_subset(&env_props),
            "{env_keys:?} vs {env_props:?}"
        );
        assert!(env_req.is_subset(&env_keys), "{env_req:?} vs {env_keys:?}");

        let (item_props, _) = openapi_schema_fields("SecurityEventBatchItem");
        let events = env["events"].as_array().unwrap();
        assert_eq!(events.len(), 4);
        for ev in events {
            let keys: std::collections::BTreeSet<String> =
                ev.as_object().unwrap().keys().cloned().collect();
            assert!(keys.is_subset(&item_props), "{keys:?} vs {item_props:?}");
            assert_eq!(ev["type"], json!("attack"));
            assert!(ev["client_event_id"].as_str().is_some());
        }
    }

    #[tokio::test]
    async fn batch_upload_caps_at_200_events_and_under_2mib_payload() {
        const {
            assert!(MAX_BATCH_PAYLOAD_BYTES < 2 * 1024 * 1024);
        }
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
        // Even if configured above 200, shipper must clamp to 200 per batch.
        shipper.cfg.upload_batch_max = 500;
        control.ensure_registered().await;

        let recs: Vec<WalRecord> = (1..=205u64)
            .map(|i| wal_event(i, &format!("ev-{i}")))
            .collect();
        outbox.append_batch(&recs).unwrap();

        let ident = control.identity.clone();
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::More
        ));
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Empty
        ));
        assert_eq!(status.snapshot().uploaded_total, 205);
        assert_eq!(outbox.stats().pending, 0);
        {
            let m = mock.lock().unwrap();
            assert_eq!(m.batch_requests.len(), 2);
            assert_eq!(m.batch_requests[0]["events"].as_array().unwrap().len(), 200);
            assert_eq!(m.batch_requests[1]["events"].as_array().unwrap().len(), 5);
        }

        // Byte-budget splitting: 3 events whose combined JSON exceeds max_batch_payload_bytes.
        mock.lock().unwrap().batch_requests.clear();
        shipper.max_batch_payload_bytes = 1200;
        let big_msg = "X".repeat(450);
        outbox
            .append_batch(&[
                wal_event(301, &big_msg),
                wal_event(302, &big_msg),
                wal_event(303, &big_msg),
            ])
            .unwrap();
        let mut rounds = 0;
        loop {
            rounds += 1;
            match shipper.flush_once(&ident).await {
                FlushOutcome::More => assert!(rounds < 10),
                FlushOutcome::Empty => break,
                FlushOutcome::Backoff(d) => panic!("unexpected backoff {d:?}"),
            }
        }
        assert_eq!(outbox.stats().pending, 0);
        let reqs = mock.lock().unwrap().batch_requests.clone();
        assert!(
            reqs.len() >= 2,
            "expected byte budget to split into multiple batches, got {}",
            reqs.len()
        );
        for req in &reqs {
            let raw_bytes = serde_json::to_vec(req).unwrap().len();
            assert!(
                raw_bytes <= 1200,
                "batch JSON exceeded cap: {raw_bytes} > 1200"
            );
        }
    }

    #[tokio::test]
    async fn batch_fallback_on_404_and_405_routes_to_single_event_and_preserves_dead_letter() {
        for (status_code, body) in [
            (StatusCode::NOT_FOUND, "404 page not found"),
            (StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        ] {
            let mock = Arc::new(Mutex::new(BatchMock::default()));
            {
                let mut m = mock.lock().unwrap();
                m.batch_script
                    .push_back(ScriptedBatch::RawStatus(status_code, body.into()));
                m.single_script.push_back(StatusCode::ACCEPTED);
                m.single_script.push_back(StatusCode::UNPROCESSABLE_ENTITY);
                m.single_script.push_back(StatusCode::ACCEPTED);
            }
            let addr = mock_batch_control_plane(mock.clone()).await;
            let dir = tempfile::tempdir().unwrap();
            let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
            control.ensure_registered().await;

            let hm = WalRecord {
                client_event_id: client_event_id("host-test", 1, 2, 999),
                received_at: "2026-06-06T00:00:00Z".into(),
                raw: json!({
                    "kind": "diagnostic",
                    "diagnostic": "hook_miss",
                    "unit": "SqlHookModule",
                    "class": "org.example.Jdbc",
                    "reason": "no_agent_call",
                }),
            };
            outbox
                .append_batch(&[wal_event(1, "ok-attack"), wal_event(2, "bad-422"), hm])
                .unwrap();

            let ident = control.identity.clone();
            assert!(matches!(
                shipper.flush_once(&ident).await,
                FlushOutcome::Empty
            ));
            assert!(
                !shipper.batch_supported,
                "flipped to fallback for {status_code}"
            );
            assert_eq!(outbox.stats().pending, 0);
            assert_eq!(status.snapshot().uploaded_total, 2);
            assert_eq!(status.snapshot().dead_lettered_total, 1);

            let m = mock.lock().unwrap();
            assert_eq!(
                m.register_calls, 1,
                "legacy {status_code} must not re-register"
            );
            assert_eq!(m.batch_requests.len(), 1);
            assert_eq!(m.single_attacks.len(), 1);
            assert_eq!(m.single_attacks[0].1["message"], json!("ok-attack"));
            assert!(m.single_attacks[0].0.is_some(), "X-Idempotency-Key sent");
            assert_eq!(
                m.single_errors.len(),
                1,
                "HookMiss fell back to /events/error"
            );
            assert_eq!(m.single_errors[0].1["hook"], json!("diagnostic"));
            assert_eq!(m.single_errors[0].1["algorithm"], json!("hook_miss"));
        }
    }

    #[tokio::test]
    async fn agent_not_found_404_reregisters_on_batch_and_policy_while_401_retains() {
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        {
            let mut m = mock.lock().unwrap();
            // 1. Batch upload gets 404 agent_not_found -> triggers re-registration (NOT legacy fallback!).
            m.batch_script.push_back(ScriptedBatch::Respond(
                StatusCode::NOT_FOUND,
                json!({ "error": "agent_not_found", "message": "agent not found", "status": "404" }),
            ));
            // 2. Batch upload gets 401 unauthorized -> retains event without dead-lettering or re-registering.
            m.batch_script.push_back(ScriptedBatch::Respond(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "unauthorized", "message": "invalid secret", "status": "401" }),
            ));
        }

        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let buf_cfg = BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 1000,
            max_pending_bytes: 16 * 1024 * 1024,
        };
        let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
        let controller = Arc::new(
            Controller::load_or_init(
                &dir.path().join("control.json"),
                crate::control::Mode::Monitor,
            )
            .unwrap(),
        );
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            upload_interval_ms: 100,
            heartbeat_interval_s: 60,
            ..CloudConfig::default()
        };
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let status = CloudStatusHandle::with_outbox(true, outbox.clone());
        let id_path = dir.path().join("agent-identity.json");
        let (id_tx, id_rx) = watch::channel(None);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let rereg = ReregisterSignal::default();

        let mut control = ControlHeartbeatTask::new(
            cfg.clone(),
            id_path.clone(),
            client.clone(),
            Some(controller.clone()),
            None,
            id_tx,
            rereg.clone(),
            status.clone(),
            sd_rx.clone(),
        );
        let mut shipper = HttpShipperTask::new(
            cfg,
            client,
            outbox.clone(),
            Arc::new(Notify::new()),
            id_rx,
            rereg.clone(),
            status.clone(),
            sd_rx,
        );
        shipper.backoff = BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20));

        // Initial register -> ag_1.
        control.ensure_registered().await;
        assert_eq!(control.identity.agent_id, "ag_1");

        outbox.append_batch(&[wal_event(1, "needs-rereg")]).unwrap();
        let ident1 = control.identity.clone();

        // Hit 404 agent_not_found on /events/batch -> retains event, keeps batch_supported=true, notifies rereg!
        assert!(matches!(
            shipper.flush_once(&ident1).await,
            FlushOutcome::Backoff(_)
        ));
        assert!(
            shipper.batch_supported,
            "agent_not_found 404 must NOT disable /events/batch"
        );
        assert_eq!(outbox.stats().pending, 1);
        assert_eq!(status.snapshot().dead_lettered_total, 0);

        // Control task receives rereg notify, invalidates ag_1, re-registers as ag_2, persists ag_2.
        rereg.notified().await;
        control.invalidate_identity();
        control.ensure_registered().await;
        assert_eq!(control.identity.agent_id, "ag_2");
        let persisted: PersistedIdentity =
            serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
        assert_eq!(persisted.agent_id, "ag_2");

        // Next batch upload hits 401 unauthorized -> retains event, zero dead-letter, NO reregister!
        let ident2 = control.identity.clone();
        assert!(matches!(
            shipper.flush_once(&ident2).await,
            FlushOutcome::Backoff(_)
        ));
        assert_eq!(outbox.stats().pending, 1);
        assert_eq!(status.snapshot().dead_lettered_total, 0);
        assert_eq!(mock.lock().unwrap().register_calls, 2);

        // Credentials fixed -> batch upload succeeds under ag_2!
        assert!(matches!(
            shipper.flush_once(&ident2).await,
            FlushOutcome::Empty
        ));
        assert_eq!(outbox.stats().pending, 0);
        assert_eq!(status.snapshot().uploaded_total, 1);
        assert_eq!(
            mock.lock().unwrap().batch_requests.last().unwrap()["agent_id"],
            json!("ag_2")
        );

        // Policy pull 404 with plain not_found withdraws policy WITHOUT re-registering.
        mock.lock().unwrap().policy_script.push_back((
            StatusCode::NOT_FOUND,
            r#"{"error":"not_found","message":"no policy"}"#.into(),
        ));
        control.heartbeat().await;
        assert_eq!(control.identity.agent_id, "ag_2");
        assert_eq!(mock.lock().unwrap().register_calls, 2);
        assert!(controller.snapshot().policy.is_none());

        // Policy pull 404 with agent_not_found triggers re-registration -> ag_3!
        mock.lock().unwrap().policy_script.push_back((
            StatusCode::NOT_FOUND,
            r#"{"error":"agent_not_found","message":"agent not found"}"#.into(),
        ));
        control.heartbeat().await;
        assert_eq!(control.identity.agent_id, "ag_3");
        assert_eq!(mock.lock().unwrap().register_calls, 3);
        let persisted3: PersistedIdentity =
            serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
        assert_eq!(persisted3.agent_id, "ag_3");

        // Heartbeat 401 keeps persisted ag_3 without re-registering.
        mock.lock().unwrap().heartbeat_script.push_back((
            StatusCode::UNAUTHORIZED,
            json!({ "error": "unauthorized", "message": "bad secret" }),
        ));
        control.heartbeat().await;
        assert_eq!(control.identity.agent_id, "ag_3");
        assert_eq!(mock.lock().unwrap().register_calls, 3);
    }

    #[tokio::test]
    async fn hook_miss_uploads_via_batch_as_error_diagnostic_never_attack() {
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
        control.ensure_registered().await;

        let primary_hm = WalRecord {
            client_event_id: client_event_id("host-1", 1, 2, 10),
            received_at: "2026-06-06T12:00:00Z".into(),
            raw: json!({
                "timestamp": "2026-06-06T12:00:00Z",
                "kind": "diagnostic",
                "diagnostic": "hook_miss",
                "unit": "SqlHookModule",
                "class": "org.apache.ibatis.executor.statement.BaseStatementHandler",
                "reason": "no_agent_call",
                "code_source": "mybatis-9.9.9.jar",
                "implementation_version": "9.9.9",
                "looked_for": ["prepare(Ljava/sql/Connection;Ljava/lang/Integer;)Ljava/sql/Statement;"],
                "found": ["prepare(Ljava/sql/Connection;Ljava/time/Duration;)Ljava/sql/Statement;"]
            }),
        };
        let backport_hm = WalRecord {
            client_event_id: client_event_id("host-1", 1, 2, 20),
            received_at: "2026-06-06T12:00:01Z".into(),
            raw: json!({
                "timestamp": 1767225600000i64,
                "event": "ohmyrasp-hook-miss",
                "unit": "JavaNJdbcTransformer",
                "class": "org.example.Driver",
                "reason": "transform_failed",
                "exception": "IllegalStateException"
            }),
        };
        outbox.append_batch(&[primary_hm, backport_hm]).unwrap();

        let ident = control.identity.clone();
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Empty
        ));
        assert_eq!(status.snapshot().uploaded_total, 2);

        let m = mock.lock().unwrap();
        assert_eq!(m.batch_requests.len(), 1);
        assert!(m.single_attacks.is_empty());
        let events = m.batch_requests[0]["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        for ev in events {
            assert_eq!(ev["type"], json!("error"));
            assert_ne!(ev["type"], json!("attack"));
            assert_eq!(ev["hook"], json!("diagnostic"));
            assert_eq!(ev["algorithm"], json!("hook_miss"));
            assert_eq!(ev["severity"], json!("medium"));
            assert_eq!(ev["attributes"]["diagnostic"], json!("hook_miss"));
        }
        assert_eq!(events[0]["attributes"]["unit"], json!("SqlHookModule"));
        assert_eq!(
            events[0]["attributes"]["code_source"],
            json!("mybatis-9.9.9.jar")
        );
        assert_eq!(
            events[1]["attributes"]["unit"],
            json!("JavaNJdbcTransformer")
        );
        assert_eq!(
            events[1]["attributes"]["exception"],
            json!("IllegalStateException")
        );
    }

    #[tokio::test]
    async fn heartbeat_populates_runtime_state_matching_openapi_and_omits_agent_args() {
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let controller = Arc::new(
            Controller::load_or_init(
                &dir.path().join("control.json"),
                crate::control::Mode::Block,
            )
            .unwrap(),
        );
        controller
            .update_with(
                Some(crate::control::Mode::Block),
                Some(Some(crate::control::OutsideRequest::Log)),
                None,
            )
            .unwrap();

        let store = Arc::new(EventStore::new(50));
        // Lifecycle event carrying sensitive agent_args that MUST NOT leak.
        let start_ev = AgentEvent::parse_line(
            1,
            "2026-06-06T12:00:00Z".into(),
            r#"{"event":"ohmyrasp-java17-agent-start","java_version":"17.0.10","java_vendor":"Temurin","agent_args":"app_secret=hunter2"}"#,
        )
        .unwrap();
        store.record_lifecycle(&start_ev);

        // Two distinct hook misses + one suppression line.
        for (seq, cls) in [(2, "a.One"), (3, "a.Two")] {
            let ev = AgentEvent::parse_line(
                seq,
                "2026-06-06T12:00:01Z".into(),
                &format!(
                    r#"{{"kind":"diagnostic","diagnostic":"hook_miss","unit":"U","class":"{cls}","reason":"no_agent_call"}}"#
                ),
            )
            .unwrap();
            store.record_diagnostic(&ev);
        }
        let sup = AgentEvent::parse_line(
            4,
            "2026-06-06T12:00:02Z".into(),
            r#"{"kind":"diagnostic","diagnostic":"hook_miss_suppressed","limit":32}"#,
        )
        .unwrap();
        store.record_diagnostic(&sup);

        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            ..CloudConfig::default()
        };
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let (id_tx, _id_rx) = watch::channel(None);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let mut control = ControlHeartbeatTask::new(
            cfg,
            dir.path().join("agent-identity.json"),
            client,
            Some(controller.clone()),
            Some(store),
            id_tx,
            ReregisterSignal::default(),
            CloudStatusHandle::new(true),
            sd_rx,
        );

        control.ensure_registered().await;
        // Refuse an oversized policy write so control_write_refused == true on heartbeat.
        let _ = controller.set_policy(Some("a".repeat(crate::control::MAX_CONTROL_BYTES)));
        assert!(controller.status().write_refused.is_some());

        control.heartbeat().await;

        let bodies = mock.lock().unwrap().heartbeat_bodies.clone();
        assert_eq!(bodies.len(), 1);
        let hb = &bodies[0].1;
        assert_eq!(hb["status"], json!("online"));
        let rs = hb["runtime_state"]
            .as_object()
            .expect("runtime_state object");

        // Validate runtime_state keys strictly against AgentRuntimeState in openapi.yaml.
        let (rs_props, _) = openapi_schema_fields("AgentRuntimeState");
        let rs_keys: std::collections::BTreeSet<String> = rs.keys().cloned().collect();
        assert!(
            rs_keys.is_subset(&rs_props),
            "runtime_state keys {rs_keys:?} must match OpenAPI AgentRuntimeState {rs_props:?}"
        );

        assert_eq!(rs["mode"], json!("block"));
        assert_eq!(rs["outside_request"], json!("log"));
        assert_eq!(rs["installed_policy_id"], json!("pol_1"));
        assert_eq!(rs["installed_policy_version"], json!(1));
        assert_eq!(rs["control_write_refused"], json!(true));
        assert_eq!(rs["hook_misses_count"], json!(2));
        assert_eq!(rs["hook_misses_suppressed"], json!(1));
        assert_eq!(rs["agent_line"], json!("java17"));
        assert_eq!(rs["java_version"], json!("17.0.10"));
        assert_eq!(rs["daemon_version"], json!(DAEMON_VERSION));

        let hb_text = hb.to_string();
        assert!(!hb_text.contains("agent_args"));
        assert!(!hb_text.contains("hunter2"));
    }

    #[tokio::test]
    async fn rule_overhead_telemetry_flushes_matching_openapi_chunks_and_handles_errors() {
        use crate::model::{RuleTimingBatch, RuleTimingSample};

        let mock = Arc::new(Mutex::new(BatchMock::default()));
        let addr = mock_batch_control_plane(mock.clone()).await;
        let store = Arc::new(EventStore::new(50));

        // Record two windows for sql_regex + one for cmd_exec -> additive rollup.
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:00:00Z".into()),
            rules: vec![
                RuleTimingSample {
                    hook: "sql".into(),
                    algorithm: "sql_regex".into(),
                    executions: 1000,
                    blocked: 3,
                    total_ns: 40_000_000,
                    max_ns: 500_000,
                },
                RuleTimingSample {
                    hook: "command".into(),
                    algorithm: "cmd_exec".into(),
                    executions: 200,
                    blocked: 0,
                    total_ns: 4_000_000,
                    max_ns: 120_000,
                },
            ],
        });
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:00:00Z".into()),
            rules: vec![RuleTimingSample {
                hook: "sql".into(),
                algorithm: "sql_regex".into(),
                executions: 500,
                blocked: 1,
                total_ns: 35_000_000,
                max_ns: 850_000,
            }],
        });

        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app_1".into(),
            app_secret: "secret".into(),
            environment_id: "env_1".into(),
            ..CloudConfig::default()
        };
        let client = Arc::new(CloudClient::new(cfg).unwrap());
        let ident = CloudIdentity {
            app_id: "app_1".into(),
            environment_id: "env_1".into(),
            agent_id: "ag_1".into(),
            policy_id: Some("pol_1".into()),
            policy_version: 2,
        };
        let (_id_tx, id_rx) = watch::channel(Some(ident.clone()));
        let (_sd_tx, sd_rx) = watch::channel(false);
        let rereg = ReregisterSignal::default();
        let mut flusher =
            TelemetryFlusherTask::new(client, store.clone(), id_rx, rereg.clone(), sd_rx);
        flusher.backoff = BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20));

        // 1. Transient 503 requeues rollups and backs off; retry succeeds cleanly.
        mock.lock()
            .unwrap()
            .telemetry_script
            .push_back(ScriptedBatch::RawStatus(
                StatusCode::SERVICE_UNAVAILABLE,
                "ch down".into(),
            ));
        assert!(matches!(
            flusher.flush_once(&ident).await,
            FlushOutcome::Backoff(_)
        ));
        assert!(matches!(
            flusher.flush_once(&ident).await,
            FlushOutcome::Empty
        ));

        let reqs = mock.lock().unwrap().telemetry_requests.clone();
        assert_eq!(reqs.len(), 2);
        assert!(
            mock.lock().unwrap().batch_requests.is_empty(),
            "rule-overhead rollups must never go through /events/batch or PG outbox"
        );
        let payload = &reqs[1];

        // Validate request envelope & sample fields strictly against api/api/openapi.yaml!
        let (req_props, req_req) = openapi_schema_fields("RuleOverheadTelemetryRequest");
        let req_keys: std::collections::BTreeSet<String> =
            payload.as_object().unwrap().keys().cloned().collect();
        assert!(
            req_keys.is_subset(&req_props),
            "{req_keys:?} vs {req_props:?}"
        );
        assert!(req_req.is_subset(&req_keys), "{req_req:?} vs {req_keys:?}");

        let (sample_props, sample_req) = openapi_schema_fields("RuleOverheadTelemetrySample");
        let samples = payload["samples"].as_array().unwrap();
        assert_eq!(samples.len(), 2);
        for s in samples {
            let keys: std::collections::BTreeSet<String> =
                s.as_object().unwrap().keys().cloned().collect();
            assert!(
                keys.is_subset(&sample_props),
                "{keys:?} vs {sample_props:?}"
            );
            assert!(sample_req.is_subset(&keys), "{sample_req:?} vs {keys:?}");
            assert!(
                s.get("policy_id").is_none(),
                "policy_id must be omitted when JVM does not attribute timing samples"
            );
            assert!(
                s.get("policy_version").is_none(),
                "policy_version must be omitted when JVM does not attribute timing samples"
            );
            assert_eq!(s["bucket_start"], json!("2026-06-06T12:00:00Z"));
        }
        // Sorted by (hook, algorithm): ("command","cmd_exec") then ("sql","sql_regex").
        assert_eq!(samples[0]["hook"], json!("command"));
        assert_eq!(samples[0]["rule_id"], json!("cmd_exec"));
        assert_eq!(samples[0]["executions"], json!(200));
        assert_eq!(samples[1]["hook"], json!("sql"));
        assert_eq!(samples[1]["rule_id"], json!("sql_regex"));
        assert_eq!(samples[1]["executions"], json!(1500));
        assert_eq!(samples[1]["blocked"], json!(4));
        assert_eq!(samples[1]["total_ns"], json!(75_000_000));
        assert_eq!(samples[1]["max_ns"], json!(850_000));

        // 2. Chunking & shared 512-key budget: 2 keys already tracked above, so 512 new
        // rules admit only the remaining 510 keys and split into 500 + 10.
        mock.lock().unwrap().telemetry_requests.clear();
        let all_512: Vec<RuleTimingSample> = (0..512u64)
            .map(|i| RuleTimingSample {
                hook: format!("h{}", i % 8),
                algorithm: format!("rule_{i:03}"),
                executions: 10,
                blocked: 0,
                total_ns: 10_000,
                max_ns: 2_000,
            })
            .collect();
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:01:00Z".into()),
            rules: all_512,
        });
        assert!(matches!(
            flusher.flush_once(&ident).await,
            FlushOutcome::Empty
        ));
        {
            let m = mock.lock().unwrap();
            assert_eq!(m.telemetry_requests.len(), 2);
            assert_eq!(
                m.telemetry_requests[0]["samples"].as_array().unwrap().len(),
                500
            );
            assert_eq!(
                m.telemetry_requests[1]["samples"].as_array().unwrap().len(),
                10
            );
        }

        // 3. 404 agent_not_found notifies reregister with rejected agent_id and retains bucket.
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:02:00Z".into()),
            rules: vec![RuleTimingSample {
                hook: "sql".into(),
                algorithm: "sql_regex".into(),
                executions: 10,
                blocked: 0,
                total_ns: 1_000,
                max_ns: 500,
            }],
        });
        mock.lock()
            .unwrap()
            .telemetry_script
            .push_back(ScriptedBatch::Respond(
                StatusCode::NOT_FOUND,
                json!({ "error": "agent_not_found", "message": "agent not found" }),
            ));
        assert!(matches!(
            flusher.flush_once(&ident).await,
            FlushOutcome::Backoff(_)
        ));
        rereg.notified().await;
        assert_eq!(rereg.take_pending(), vec!["ag_1".to_string()]);
        assert!(flusher.endpoint_supported);

        // 4. Plain 404 (legacy server without /telemetry/rule-overhead) becomes a clean no-op.
        mock.lock()
            .unwrap()
            .telemetry_script
            .push_back(ScriptedBatch::RawStatus(
                StatusCode::NOT_FOUND,
                "404 page not found".into(),
            ));
        assert!(matches!(
            flusher.flush_once(&ident).await,
            FlushOutcome::Empty
        ));
        assert!(!flusher.endpoint_supported);
    }

    #[tokio::test]
    async fn slow_rule_overhead_telemetry_never_blocks_attack_batch_uploads() {
        use crate::model::{RuleTimingBatch, RuleTimingSample};

        let mock = Arc::new(Mutex::new(BatchMock::default()));
        // Stall /telemetry/rule-overhead for 500ms while attack batch runs concurrently.
        mock.lock()
            .unwrap()
            .telemetry_script
            .push_back(ScriptedBatch::DelayMs(500));
        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let outbox = Arc::new(
            Outbox::open(&BufferConfig {
                dir: dir.path().to_path_buf(),
                max_pending: 100,
                max_pending_bytes: 1024 * 1024,
            })
            .unwrap(),
        );
        let store = Arc::new(EventStore::new(50));
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: None,
            rules: vec![RuleTimingSample {
                hook: "sql".into(),
                algorithm: "sql_regex".into(),
                executions: 50,
                blocked: 1,
                total_ns: 2_000_000,
                max_ns: 100_000,
            }],
        });

        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            upload_interval_ms: 50,
            ..CloudConfig::default()
        };
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let wal_notify = Arc::new(Notify::new());
        let status = CloudStatusHandle::with_outbox(true, outbox.clone());
        let (sd_tx, sd_rx) = watch::channel(false);

        let ident = CloudIdentity {
            app_id: "app".into(),
            environment_id: "env".into(),
            agent_id: "ag_1".into(),
            ..Default::default()
        };
        let (_id_tx, id_rx) = watch::channel(Some(ident));
        let rereg = ReregisterSignal::default();

        let mut telemetry = TelemetryFlusherTask::new(
            client.clone(),
            store,
            id_rx.clone(),
            rereg.clone(),
            sd_rx.clone(),
        );
        telemetry.flush_interval = Duration::from_millis(50);
        let shipper = HttpShipperTask::new(
            cfg,
            client,
            outbox.clone(),
            wal_notify.clone(),
            id_rx,
            rereg,
            status.clone(),
            sd_rx,
        );
        let tel_join = tokio::spawn(telemetry.run());
        let ship_join = tokio::spawn(shipper.run());

        // Let telemetry task start its 500ms stalled HTTP call.
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Enqueue an attack detection while telemetry is stalled — must upload quickly (< 250ms)!
        let start = Instant::now();
        outbox
            .append_batch(&[wal_event(1, "urgent-attack")])
            .unwrap();
        wal_notify.notify_one();
        while status.snapshot().uploaded_total < 1 && start.elapsed() < Duration::from_secs(2) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let elapsed = start.elapsed();
        assert_eq!(status.snapshot().uploaded_total, 1);
        assert!(
            elapsed < Duration::from_millis(250),
            "attack upload was blocked by stalled telemetry (took {elapsed:?})"
        );

        let _ = sd_tx.send(true);
        let _ = tokio::join!(tel_join, ship_join);
    }

    #[tokio::test]
    async fn truncated_or_mismatched_202_batch_response_retries_without_advancing_wal() {
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        {
            let mut m = mock.lock().unwrap();
            // 1. Truncated JSON 202 body.
            m.batch_script.push_back(ScriptedBatch::RawStatus(
                StatusCode::ACCEPTED,
                r#"{"accepted":2,"deduplicated":0"#.into(),
            ));
            // 2. Empty 202 body.
            m.batch_script.push_back(ScriptedBatch::RawStatus(
                StatusCode::ACCEPTED,
                String::new(),
            ));
            // 3. Count mismatch (sent 2, only accounted for 1).
            m.batch_script.push_back(ScriptedBatch::Respond(
                StatusCode::ACCEPTED,
                json!({ "accepted": 1, "deduplicated": 0, "rejected": [] }),
            ));
            // 4. Out-of-bounds rejection index.
            m.batch_script.push_back(ScriptedBatch::Respond(
                StatusCode::ACCEPTED,
                json!({
                    "accepted": 1,
                    "deduplicated": 0,
                    "rejected": [{ "index": 5, "code": "invalid", "message": "oob" }]
                }),
            ));
            // 5. Duplicate rejection index.
            m.batch_script.push_back(ScriptedBatch::Respond(
                StatusCode::ACCEPTED,
                json!({
                    "accepted": 0,
                    "deduplicated": 0,
                    "rejected": [
                        { "index": 0, "code": "a", "message": "a" },
                        { "index": 0, "code": "b", "message": "b" }
                    ]
                }),
            ));
            // 6. Default valid 202 follows.
        }
        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
        control.ensure_registered().await;
        let ident = control.identity.clone();

        outbox
            .append_batch(&[wal_event(1, "ev-1"), wal_event(2, "ev-2")])
            .unwrap();

        for attempt in 1..=5 {
            assert!(
                matches!(shipper.flush_once(&ident).await, FlushOutcome::Backoff(_)),
                "malformed 202 attempt {attempt} must return Backoff, not accept"
            );
            assert_eq!(
                outbox.stats().pending,
                2,
                "WAL ack must not advance on malformed 202 attempt {attempt}"
            );
            assert_eq!(status.snapshot().uploaded_total, 0);
            assert_eq!(status.snapshot().dead_lettered_total, 0);
        }

        // Valid 202 retry succeeds and advances the WAL cleanly.
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Empty
        ));
        assert_eq!(outbox.stats().pending, 0);
        assert_eq!(status.snapshot().uploaded_total, 2);
        assert_eq!(mock.lock().unwrap().batch_requests.len(), 6);
    }

    #[tokio::test]
    async fn oversized_single_event_is_dead_lettered_without_posting() {
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
        control.ensure_registered().await;
        let ident = control.identity.clone();

        // Construct a single event whose serialized JSON exceeds MAX_BATCH_PAYLOAD_BYTES (< 2 MiB)
        // sandwiched between two normal valid events.
        let huge_msg = "x".repeat(MAX_BATCH_PAYLOAD_BYTES + 1024);
        outbox
            .append_batch(&[
                wal_event(1, "valid-before"),
                wal_event(2, &huge_msg),
                wal_event(3, "valid-after"),
            ])
            .unwrap();

        // First flush sends ONLY valid-before and stops before the oversized event.
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::More
        ));
        assert_eq!(mock.lock().unwrap().batch_requests.len(), 1);
        assert_eq!(
            mock.lock().unwrap().batch_requests[0]["events"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Second flush sees oversized event at head, dead-letters it immediately WITHOUT
        // sending an HTTP POST, and ships valid-after in the second HTTP request.
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Empty
        ));
        assert_eq!(outbox.stats().pending, 0);
        assert_eq!(status.snapshot().dead_lettered_total, 1);
        assert_eq!(status.snapshot().uploaded_total, 2);
        let reqs = mock.lock().unwrap().batch_requests.clone();
        assert_eq!(
            reqs.len(),
            2,
            "oversized single event must never be sent over HTTP"
        );
        assert_eq!(reqs[0]["events"][0]["message"], json!("valid-before"));
        assert_eq!(reqs[1]["events"][0]["message"], json!("valid-after"));
    }

    #[tokio::test]
    async fn stale_reregister_signal_does_not_invalidate_newer_agent_id() {
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let id_path = dir.path().join("agent-identity.json");
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            heartbeat_interval_s: 60,
            ..CloudConfig::default()
        };
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let (id_tx, id_rx) = watch::channel(None);
        let (sd_tx, sd_rx) = watch::channel(false);
        let rereg = ReregisterSignal::default();

        let task = ControlHeartbeatTask::new(
            cfg,
            id_path.clone(),
            client,
            None,
            None,
            id_tx,
            rereg.clone(),
            CloudStatusHandle::new(true),
            sd_rx,
        );
        let join = tokio::spawn(task.run());

        // Wait for initial registration -> ag_1.
        let deadline = Instant::now() + Duration::from_secs(2);
        while id_rx.borrow().as_ref().map(|i| i.agent_id.as_str()) != Some("ag_1")
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(id_rx.borrow().as_ref().unwrap().agent_id, "ag_1");

        // Matching 404 signal for active ag_1 re-registers as ag_2.
        rereg.notify_rejected("ag_1");
        let deadline = Instant::now() + Duration::from_secs(2);
        while id_rx.borrow().as_ref().map(|i| i.agent_id.as_str()) != Some("ag_2")
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(id_rx.borrow().as_ref().unwrap().agent_id, "ag_2");
        assert_eq!(mock.lock().unwrap().register_calls, 2);

        // Stale delayed 404 signal for superseded ag_1 MUST NOT invalidate ag_2!
        rereg.notify_rejected("ag_1");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(id_rx.borrow().as_ref().unwrap().agent_id, "ag_2");
        assert_eq!(
            mock.lock().unwrap().register_calls,
            2,
            "stale ag_1 rejection must not trigger re-registration"
        );
        let persisted: PersistedIdentity =
            serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
        assert_eq!(persisted.agent_id, "ag_2");

        // Matching 404 signal for active ag_2 re-registers as ag_3.
        rereg.notify_rejected("ag_2");
        let deadline = Instant::now() + Duration::from_secs(2);
        while id_rx.borrow().as_ref().map(|i| i.agent_id.as_str()) != Some("ag_3")
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(id_rx.borrow().as_ref().unwrap().agent_id, "ag_3");
        assert_eq!(mock.lock().unwrap().register_calls, 3);

        let _ = sd_tx.send(true);
        join.await.unwrap();
    }

    #[tokio::test]
    async fn rule_overhead_clamps_i64_continues_after_chunk_reject_preserves_bucket_and_flushes_on_shutdown()
     {
        use crate::model::{RuleTimingBatch, RuleTimingSample};

        let mock = Arc::new(Mutex::new(BatchMock::default()));
        let addr = mock_batch_control_plane(mock.clone()).await;
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app_1".into(),
            app_secret: "secret".into(),
            environment_id: "env_1".into(),
            ..CloudConfig::default()
        };
        let client = Arc::new(CloudClient::new(cfg).unwrap());
        let ident_v1 = CloudIdentity {
            app_id: "app_1".into(),
            environment_id: "env_1".into(),
            agent_id: "ag_1".into(),
            policy_id: Some("pol_1".into()),
            policy_version: 1,
        };
        let ident_v2 = CloudIdentity {
            policy_id: Some("pol_2".into()),
            policy_version: 2,
            ..ident_v1.clone()
        };

        // A. Counter clamping to i64::MAX + failed bucket preserves original bucket_start & policy.
        {
            let store = Arc::new(EventStore::new(50));
            let (_id_tx, id_rx) = watch::channel(Some(ident_v1.clone()));
            let (_sd_tx, sd_rx) = watch::channel(false);
            let mut flusher = TelemetryFlusherTask::new(
                client.clone(),
                store.clone(),
                id_rx,
                ReregisterSignal::default(),
                sd_rx,
            );
            flusher.backoff =
                BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20));

            store.record_rule_timing(&RuleTimingBatch {
                window_ms: 30_000,
                bucket_start: Some("2026-06-06T12:05:00Z".into()),
                rules: vec![RuleTimingSample {
                    hook: "sql".into(),
                    algorithm: "rule_old".into(),
                    executions: u64::MAX,
                    blocked: u64::MAX - 1,
                    total_ns: u64::MAX,
                    max_ns: (i64::MAX as u64).saturating_add(100),
                }],
            });

            // First attempt hits 503 -> sealed bucket stays in flusher.pending_buckets with its source minute.
            mock.lock()
                .unwrap()
                .telemetry_script
                .push_back(ScriptedBatch::RawStatus(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporary".into(),
                ));
            assert!(matches!(
                flusher.flush_once(&ident_v1).await,
                FlushOutcome::Backoff(_)
            ));

            // Policy updates to pol_2@2 and a new window arrives for rule_new in a later minute.
            store.record_rule_timing(&RuleTimingBatch {
                window_ms: 30_000,
                bucket_start: Some("2026-06-06T12:06:00Z".into()),
                rules: vec![RuleTimingSample {
                    hook: "cmd".into(),
                    algorithm: "rule_new".into(),
                    executions: 7,
                    blocked: 1,
                    total_ns: 7_000,
                    max_ns: 2_000,
                }],
            });
            mock.lock().unwrap().telemetry_requests.clear();
            assert!(matches!(
                flusher.flush_once(&ident_v2).await,
                FlushOutcome::Empty
            ));

            let reqs = mock.lock().unwrap().telemetry_requests.clone();
            assert_eq!(reqs.len(), 2, "old and new buckets must remain separate");
            let s_old = &reqs[0]["samples"][0];
            assert_eq!(s_old["rule_id"], json!("rule_old"));
            assert!(s_old.get("policy_id").is_none());
            assert!(s_old.get("policy_version").is_none());
            assert_eq!(s_old["bucket_start"], json!("2026-06-06T12:05:00Z"));
            assert_eq!(s_old["executions"], json!(i64::MAX));
            assert_eq!(s_old["blocked"], json!(i64::MAX));
            assert_eq!(s_old["total_ns"], json!(i64::MAX));
            assert_eq!(s_old["max_ns"], json!(i64::MAX));

            let s_new = &reqs[1]["samples"][0];
            assert_eq!(s_new["rule_id"], json!("rule_new"));
            assert!(s_new.get("policy_id").is_none());
            assert!(s_new.get("policy_version").is_none());
            assert_eq!(s_new["bucket_start"], json!("2026-06-06T12:06:00Z"));
        }

        // B. Single chunk PermanentReject (400) drops ONLY that chunk and continues sending chunk 2.
        {
            mock.lock().unwrap().telemetry_requests.clear();
            let store = Arc::new(EventStore::new(50));
            let all_512: Vec<RuleTimingSample> = (0..512u64)
                .map(|i| RuleTimingSample {
                    hook: format!("h{}", i % 8),
                    algorithm: format!("r_{i:03}"),
                    executions: 10,
                    blocked: 0,
                    total_ns: 10_000,
                    max_ns: 2_000,
                })
                .collect();
            store.record_rule_timing(&RuleTimingBatch {
                window_ms: 30_000,
                bucket_start: Some("2026-06-06T12:07:00Z".into()),
                rules: all_512,
            });
            mock.lock()
                .unwrap()
                .telemetry_script
                .push_back(ScriptedBatch::RawStatus(
                    StatusCode::BAD_REQUEST,
                    "bad chunk 0".into(),
                ));
            let (_id_tx, id_rx) = watch::channel(Some(ident_v1.clone()));
            let (_sd_tx, sd_rx) = watch::channel(false);
            let mut flusher = TelemetryFlusherTask::new(
                client.clone(),
                store,
                id_rx,
                ReregisterSignal::default(),
                sd_rx,
            );
            assert!(matches!(
                flusher.flush_once(&ident_v1).await,
                FlushOutcome::Empty
            ));
            let reqs = mock.lock().unwrap().telemetry_requests.clone();
            assert_eq!(
                reqs.len(),
                2,
                "second chunk must still be attempted after first chunk PermanentReject"
            );
            assert_eq!(reqs[0]["samples"].as_array().unwrap().len(), 500);
            assert_eq!(reqs[1]["samples"].as_array().unwrap().len(), 12);
        }

        // C. Graceful shutdown flushes pending telemetry before exiting and respects deadline.
        {
            mock.lock().unwrap().telemetry_requests.clear();
            let store = Arc::new(EventStore::new(50));
            store.record_rule_timing(&RuleTimingBatch {
                window_ms: 30_000,
                bucket_start: None,
                rules: vec![RuleTimingSample {
                    hook: "sql".into(),
                    algorithm: "shutdown_sample".into(),
                    executions: 12,
                    blocked: 0,
                    total_ns: 12_000,
                    max_ns: 3_000,
                }],
            });
            let (_id_tx, id_rx) = watch::channel(Some(ident_v1.clone()));
            let (sd_tx, sd_rx) = watch::channel(false);
            let flusher = TelemetryFlusherTask::new(
                client.clone(),
                store,
                id_rx,
                ReregisterSignal::default(),
                sd_rx,
            );
            let join = tokio::spawn(flusher.run());
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(
                mock.lock().unwrap().telemetry_requests.is_empty(),
                "periodic 60s tick must not have fired yet"
            );
            let _ = sd_tx.send(true);
            join.await.unwrap();
            let reqs = mock.lock().unwrap().telemetry_requests.clone();
            assert_eq!(
                reqs.len(),
                1,
                "shutdown must run bounded final telemetry flush"
            );
            assert_eq!(reqs[0]["samples"][0]["rule_id"], json!("shutdown_sample"));
        }

        // D. Shutdown final telemetry flush respects final_flush_deadline against stalled server.
        {
            mock.lock()
                .unwrap()
                .telemetry_script
                .push_back(ScriptedBatch::DelayMs(500));
            let store = Arc::new(EventStore::new(50));
            store.record_rule_timing(&RuleTimingBatch {
                window_ms: 30_000,
                bucket_start: None,
                rules: vec![RuleTimingSample {
                    hook: "sql".into(),
                    algorithm: "stalled_sample".into(),
                    executions: 1,
                    blocked: 0,
                    total_ns: 1_000,
                    max_ns: 1_000,
                }],
            });
            let (_id_tx, id_rx) = watch::channel(Some(ident_v1));
            let (_sd_tx, sd_rx) = watch::channel(true);
            let mut flusher =
                TelemetryFlusherTask::new(client, store, id_rx, ReregisterSignal::default(), sd_rx);
            flusher.final_flush_deadline = Duration::from_millis(80);
            let start = Instant::now();
            flusher.run().await;
            assert!(
                start.elapsed() < Duration::from_millis(350),
                "shutdown telemetry flush must respect final_flush_deadline (took {:?})",
                start.elapsed()
            );
        }
    }
}
