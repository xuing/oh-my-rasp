//! Task 4: Periodic per-rule timing telemetry rollup flusher.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};

use crate::cloud::{CloudClient, RuleOverheadSamplePayload, UploadError, clamp_nonneg_i64};
use crate::model::CloudIdentity;
use crate::store::EventStore;

use super::{BackoffPolicy, FlushOutcome, ReregisterSignal};

/// Maximum time spent flushing pending rule-overhead telemetry on graceful shutdown.
const DEFAULT_TELEMETRY_FINAL_FLUSH_DEADLINE: Duration = Duration::from_secs(2);
/// Maximum failed telemetry rollup buckets retained in memory across retries.
const MAX_PENDING_TELEMETRY_BUCKETS: usize = 8;
/// Periodic interval for flushing aggregated per-rule timing rollups to
/// `POST /api/v1/telemetry/rule-overhead`.
const DEFAULT_TELEMETRY_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
/// Maximum samples per `POST /api/v1/telemetry/rule-overhead` request (matching API limit).
pub(crate) const MAX_RULE_OVERHEAD_SAMPLES_PER_REQUEST: usize = 500;

/// Sealed telemetry rollup bucket preserving its original `bucket_start` minute
/// and policy attribution across retries without folding back into newer windows.
struct PendingTelemetryBucket {
    remaining_chunks: VecDeque<Vec<RuleOverheadSamplePayload>>,
}

pub(super) struct TelemetryFlusherTask {
    client: Arc<CloudClient>,
    store: Arc<EventStore>,
    identity_rx: watch::Receiver<Option<CloudIdentity>>,
    reregister_signal: ReregisterSignal,
    pub(super) flush_interval: Duration,
    pub(super) final_flush_deadline: Duration,
    pub(super) backoff: BackoffPolicy,
    pub(super) retry_until: Option<Instant>,
    pub(super) endpoint_supported: bool,
    pending_buckets: VecDeque<PendingTelemetryBucket>,
    shutdown: watch::Receiver<bool>,
}

impl TelemetryFlusherTask {
    pub(super) fn new(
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

    pub(super) async fn run(mut self) {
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

    pub(super) async fn flush_once(&mut self, ident: &CloudIdentity) -> FlushOutcome {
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
