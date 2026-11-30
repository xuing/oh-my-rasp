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

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tokio::time::{MissedTickBehavior, interval, sleep};

use crate::cloud::{CloudClient, UploadError};
use crate::config::CloudConfig;
use crate::control::Controller;
use crate::model::{AgentEvent, CloudIdentity};
use crate::outbox::Outbox;
use crate::util::{self, now_rfc3339};

/// Maximum overall time spent draining pending WAL events during graceful shutdown.
const DEFAULT_FINAL_FLUSH_DEADLINE: Duration = Duration::from_secs(5);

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
    outbox: Arc<Outbox>,
    wal_notify: Arc<Notify>,
    status: CloudStatusHandle,
    shutdown: watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let Some(client) = client else {
        return Vec::new();
    };

    let (identity_tx, identity_rx) = watch::channel::<Option<CloudIdentity>>(None);
    let reregister_notify = Arc::new(Notify::new());

    let control_task = ControlHeartbeatTask::new(
        cloud_cfg.clone(),
        buffer_dir.join("agent-identity.json"),
        client.clone(),
        controller,
        identity_tx,
        reregister_notify.clone(),
        status.clone(),
        shutdown.clone(),
    );

    let shipper_task = HttpShipperTask::new(
        cloud_cfg,
        client,
        outbox,
        wal_notify,
        identity_rx,
        reregister_notify,
        status,
        shutdown,
    );

    vec![
        tokio::spawn(control_task.run()),
        tokio::spawn(shipper_task.run()),
    ]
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
    identity_tx: watch::Sender<Option<CloudIdentity>>,
    reregister_notify: Arc<Notify>,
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
        identity_tx: watch::Sender<Option<CloudIdentity>>,
        reregister_notify: Arc<Notify>,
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
            identity_tx,
            reregister_notify,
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
                    _ = self.reregister_notify.notified() => {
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
                _ = self.reregister_notify.notified() => {
                    tracing::warn!(
                        agent_id = %self.identity.agent_id,
                        "re-registering agent identity after 404 from control plane"
                    );
                    self.invalidate_identity();
                    self.ensure_registered().await;
                }
                _ = self.shutdown.changed() => {
                    if *self.shutdown.borrow() { break; }
                }
            }
        }
        tracing::info!("cloud control/heartbeat task stopped");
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
                let reported = self.settle_policy(assigned).await;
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
        match self.client.heartbeat(&self.identity.agent_id).await {
            Ok(assignment) => {
                self.backoff.reset();
                let assigned = PolicyRef {
                    id: assignment.policy_id,
                    version: assignment.policy_version,
                };
                let reported = self.settle_policy(assigned).await;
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
            Err(err) if err.is_not_found() => {
                tracing::warn!(
                    agent_id = %self.identity.agent_id,
                    "heartbeat returned 404; clearing persisted identity and re-registering"
                );
                self.invalidate_identity();
                self.ensure_registered().await;
            }
            Err(err) => {
                self.status.update(|s| {
                    s.connected = false;
                    s.last_error = Some(format!("heartbeat: {err}"));
                });
            }
        }
    }

    async fn settle_policy(&mut self, assigned: PolicyRef) -> PolicyRef {
        self.refresh_policy(&assigned).await;
        reported_policy(
            assigned,
            self.installed_policy.as_ref(),
            self.controller.is_some(),
        )
    }

    async fn refresh_policy(&mut self, assigned: &PolicyRef) {
        let Some(controller) = &self.controller else {
            return;
        };
        if self.identity.agent_id.is_empty() {
            return;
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
            }
            Err(err) => tracing::debug!(%err, "policy pull failed; keeping last policy"),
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
    reregister_notify: Arc<Notify>,
    status: CloudStatusHandle,
    backoff: BackoffPolicy,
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
        reregister_notify: Arc<Notify>,
        status: CloudStatusHandle,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            cfg,
            client,
            outbox,
            wal_notify,
            identity_rx,
            reregister_notify,
            status,
            backoff: BackoffPolicy::default(),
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
        let batch_max = self.cfg.upload_batch_max.max(1);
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

        for item in items {
            let line = match serde_json::to_string(&item.record.raw) {
                Ok(s) => s,
                Err(err) => {
                    let _ = self
                        .outbox
                        .dead_letter_and_ack(&item, &format!("serialize error: {err}"));
                    continue;
                }
            };
            let Some(event) = AgentEvent::parse_line(0, item.record.received_at.clone(), &line)
            else {
                let _ = self
                    .outbox
                    .dead_letter_and_ack(&item, "unparseable event JSON in WAL");
                continue;
            };
            if !event.is_detection() {
                let _ = self.outbox.advance_ack(item.next_ack, 1, item.record_bytes);
                continue;
            }

            let body = event.to_cloud_attack_with_id(ident, &item.record.client_event_id);
            match self
                .client
                .upload_attack(&body, Some(&item.record.client_event_id))
                .await
            {
                Ok(()) => {
                    self.backoff.reset();
                    match self.outbox.advance_ack(item.next_ack, 1, item.record_bytes) {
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
                        client_event_id = %item.record.client_event_id,
                        "control plane permanently rejected event; moving to deadletter"
                    );
                    match self.outbox.dead_letter_and_ack(&item, &reason) {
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
                Err(UploadError::AuthOrIdentity { status: 404, body }) => {
                    tracing::warn!(
                        agent_id = %ident.agent_id,
                        "upload returned 404; triggering identity re-registration"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP 404: {body}"));
                    });
                    self.reregister_notify.notify_one();
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::AuthOrIdentity { status, body }) => {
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
    use std::collections::VecDeque;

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
        let rereg_notify = Arc::new(Notify::new());

        let mut control = ControlHeartbeatTask::new(
            cfg.clone(),
            dir.join("agent-identity.json"),
            client.clone(),
            controller,
            id_tx,
            rereg_notify.clone(),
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
            rereg_notify,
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
                id_tx,
                Arc::new(Notify::new()),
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
                id_tx,
                Arc::new(Notify::new()),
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
                id_tx,
                Arc::new(Notify::new()),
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
            Arc::new(Notify::new()),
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
            Arc::new(Notify::new()),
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
                id_tx,
                Arc::new(Notify::new()),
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
                id_tx,
                Arc::new(Notify::new()),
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
                id_tx,
                Arc::new(Notify::new()),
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
}
