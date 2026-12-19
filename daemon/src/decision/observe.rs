//! Async non-blocking semantic observation queue, background workers, and WAL event publication.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::identity_store::PolicyRef;
use crate::installed_policy::InstalledPolicy;
use crate::model::AgentEvent;
use crate::outbox::{Outbox, WalRecord};
use crate::store::EventStore;
use crate::util::{now_rfc3339, secure_random_hex, sha256_hex};

use super::config::uri_permitted;
use super::protocol::{
    DecisionEvaluateResponse, DecisionObserveAck, DecisionObserveRequest, is_valid_observation_id,
};
use super::{DECISION_SCHEMA_VERSION, DecisionBroker, MAX_BREADCRUMBS};

pub const MAX_OBSERVE_QUEUE_DEPTH: usize = 256;
pub const OBSERVE_WORKERS: usize = 4;
const OBSERVE_JOB_MAX_AGE: Duration = Duration::from_secs(15);
const OBSERVE_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Daemon event publication sink used by completed async observations (WAL-before-store-before-notify).
#[derive(Clone)]
pub struct ObserveEventSink {
    pub hostname: String,
    pub outbox: Arc<Outbox>,
    pub store: Arc<EventStore>,
    pub wal_notify: Arc<tokio::sync::Notify>,
    pub next_seq: Arc<AtomicU64>,
    /// The policy installed when an observation is admitted is the one it is uploaded under.
    pub installed: Arc<InstalledPolicy>,
}

pub(super) struct ObserveJob {
    pub(super) req: DecisionObserveRequest,
    pub(super) enqueued_at: Instant,
    pub(super) admitted_generation: u64,
    /// The policy installed when the job was admitted.
    pub(super) policy: Option<PolicyRef>,
}

/// Owned queue, concurrency budget, and worker handles for async semantic observations.
pub(super) struct ObserveQueue {
    /// Dedicated race-free semaphore capping concurrent async observations at `max_in_flight / 2`
    /// so synchronous enforcement always retains at least `ceil(max_in_flight / 2)` permits
    /// (at `max_in_flight == 1`, observations get 0 permits and never starve sync enforcement).
    in_flight_limit: RwLock<Arc<Semaphore>>,
    /// Serializes async observation WAL publication + generation check off the Tokio async pool.
    publish_lock: Arc<tokio::sync::Mutex<()>>,
    /// Bounded volatile queue sender for non-blocking `POST /api/decision/observe` jobs, and the
    /// installed policy each job is admitted under.
    pub(super) tx: Mutex<Option<(tokio::sync::mpsc::Sender<ObserveJob>, Arc<InstalledPolicy>)>>,
    /// Fixed background worker tasks draining `tx` into WAL -> EventStore -> `wal_notify`.
    workers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Approximate count of admitted async observations not yet finished (for shutdown drop accounting).
    in_queue: AtomicU64,
}

impl ObserveQueue {
    pub(super) fn new(max_in_flight: usize) -> Self {
        Self {
            in_flight_limit: RwLock::new(Arc::new(Semaphore::new(max_in_flight / 2))),
            publish_lock: Arc::new(tokio::sync::Mutex::new(())),
            tx: Mutex::new(None),
            workers: Mutex::new(Vec::new()),
            in_queue: AtomicU64::new(0),
        }
    }

    pub(super) fn resize_in_flight_limit(&self, max_in_flight: usize) {
        *self
            .in_flight_limit
            .write()
            .expect("observe_in_flight lock") = Arc::new(Semaphore::new(max_in_flight / 2));
    }

    pub(super) fn try_acquire_permit(&self) -> Option<OwnedSemaphorePermit> {
        let sem = self
            .in_flight_limit
            .read()
            .expect("observe_in_flight lock")
            .clone();
        sem.try_acquire_owned().ok()
    }
}

/// Deterministic idempotency key for daemon-originated async semantic observations.
/// Never touches or derives from Java spool offsets/inodes.
pub fn observe_client_event_id(hostname: &str, observation_id: &str) -> String {
    let material = format!("{hostname}\0observe\0{observation_id}");
    let hex = sha256_hex(material.as_bytes());
    format!("evt_obs_{}", &hex[..24])
}

fn semantic_rule_id(hook: &str) -> &'static str {
    match hook.trim().to_ascii_lowercase().as_str() {
        "command" => "command_semantic_decision",
        "deserialization" => "deserialization_semantic_decision",
        "expression" => "expression_semantic_decision",
        "fileupload" => "fileUpload_semantic_decision",
        "jndi" => "jndi_semantic_decision",
        "readfile" => "readFile_semantic_decision",
        "request" => "request_semantic_decision",
        "sql" => "sql_semantic_decision",
        "ssrf" => "ssrf_semantic_decision",
        "writefile" => "writeFile_semantic_decision",
        "xxe" => "xxe_semantic_decision",
        _ => "request_semantic_decision",
    }
}

fn build_async_observe_event(
    req: &DecisionObserveRequest,
    resp: &DecisionEvaluateResponse,
    scored_at: &str,
) -> Value {
    let hook_norm = req.eval.hook.trim().to_ascii_lowercase();
    let algorithm = semantic_rule_id(&hook_norm);
    let confidence = ((resp.probability * 100.0).round() as i64).clamp(50, 100);
    let prob_str = format!("{:.3}", resp.probability);
    let message = if resp.provider.is_empty() {
        format!("Semantic decision model observed {hook_norm} at p={prob_str}")
    } else {
        format!(
            "Semantic decision model observed {hook_norm} at p={prob_str} via {}",
            resp.provider
        )
    };
    let mut details = serde_json::Map::new();
    details.insert("decision_basis".into(), json!("semantic_decision_model"));
    details.insert("evaluation_mode".into(), json!("async_observe"));
    details.insert("observation_id".into(), json!(req.observation_id));
    if !req.observed_at.is_empty() {
        details.insert("observed_at".into(), json!(req.observed_at));
    }
    details.insert("scored_at".into(), json!(scored_at));
    if req.request_seq > 0 {
        details.insert("request_seq".into(), json!(req.request_seq.to_string()));
    }
    details.insert("decision_probability".into(), json!(prob_str));
    if !resp.provider.is_empty() {
        details.insert("decision_provider".into(), json!(resp.provider));
    }
    if !resp.model.is_empty() {
        details.insert("decision_model".into(), json!(resp.model));
    }
    details.insert("decision_cached".into(), json!(resp.cached.to_string()));
    details.insert(
        "scoring_latency_ms".into(),
        json!(resp.latency_ms.to_string()),
    );
    if !req.eval.operation.is_empty() {
        details.insert("operation".into(), json!(req.eval.operation));
    }
    if !req.eval.suspicious_signals.is_empty() {
        details.insert(
            "suspicious_signals".into(),
            json!(req.eval.suspicious_signals.join(",")),
        );
    }
    if !req.eval.request_chain.is_empty() {
        let chain_summary: Vec<String> = req
            .eval
            .request_chain
            .iter()
            .map(|b| {
                if b.repeat_count > 1 {
                    format!("{}({}x{})", b.hook, b.verdict, b.repeat_count)
                } else {
                    format!("{}({})", b.hook, b.verdict)
                }
            })
            .collect();
        details.insert("request_chain".into(), json!(chain_summary.join("->")));
    }
    if let Some(finding) = &req.eval.deterministic_finding
        && !finding.algorithm.is_empty()
    {
        details.insert("adjudicated_algorithm".into(), json!(finding.algorithm));
    }
    let req_obj = if let Some(r) = &req.eval.request {
        // Match the agent-daemon RawEvent contract where request.parameters maps each name
        // to an array of redacted values (e.g. {"target": ["db_audit"]}).
        let params: BTreeMap<&str, [&str; 1]> = r
            .parameters
            .iter()
            .map(|(k, v)| (k.as_str(), [v.as_str()]))
            .collect();
        json!({
            "method": r.method,
            "uri": r.uri,
            "query": r.query,
            "parameters": params,
            "headers": r.headers,
        })
    } else {
        json!({
            "method": "",
            "uri": "",
            "query": "",
            "parameters": {},
            "headers": {},
        })
    };
    // Always record action="log" (the actual action taken on the non-blocking request, even if
    // probability >= block_threshold) and latency_us=0 because remote scoring ran off the business
    // thread (background scoring duration is recorded separately in details.scoring_latency_ms).
    json!({
        "timestamp": scored_at,
        "kind": "detection",
        "hook": hook_norm,
        "algorithm": algorithm,
        "action": "log",
        "confidence": confidence,
        "latency_us": 0,
        "message": message,
        "request": req_obj,
        "details": details,
    })
}

impl DecisionBroker {
    /// Start the fixed pool of background workers draining the bounded volatile observe queue
    /// into WAL -> EventStore -> `wal_notify`. Idempotent if called once at daemon startup.
    pub fn start_observe_workers(self: &Arc<Self>, sink: ObserveEventSink) {
        self.start_observe_workers_with_capacity(sink, MAX_OBSERVE_QUEUE_DEPTH, OBSERVE_WORKERS);
    }

    pub fn start_observe_workers_with_capacity(
        self: &Arc<Self>,
        sink: ObserveEventSink,
        queue_depth: usize,
        worker_count: usize,
    ) {
        let cap = queue_depth.max(1);
        let workers = worker_count.clamp(1, 16);
        let (tx, rx) = tokio::sync::mpsc::channel::<ObserveJob>(cap);
        {
            let mut tx_guard = self.observe.tx.lock().expect("observe tx lock");
            *tx_guard = Some((tx, sink.installed.clone()));
        }
        let shared_rx = Arc::new(tokio::sync::Mutex::new(rx));
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let broker = Arc::clone(self);
            let rx_clone = Arc::clone(&shared_rx);
            let sink_clone = sink.clone();
            handles.push(tokio::spawn(async move {
                loop {
                    let next_job = {
                        let mut guard = rx_clone.lock().await;
                        guard.recv().await
                    };
                    let Some(job) = next_job else {
                        break;
                    };
                    broker.process_observe_job(job, &sink_clone).await;
                }
            }));
        }
        let mut workers_guard = self.observe.workers.lock().expect("observe workers lock");
        *workers_guard = handles;
    }

    /// Stop accepting new async observations and drain queued/in-flight jobs up to
    /// [`OBSERVE_SHUTDOWN_DRAIN_TIMEOUT`] before returning so completed findings reach WAL prior
    /// to shipper shutdown. Any workers still running when the deadline elapses are explicitly
    /// aborted and joined so zero detached tasks can append to WAL after shipper final flush starts.
    pub async fn shutdown_observe_queue(&self) {
        // Drop sender first so workers observe channel closure after draining queued items.
        {
            let mut tx_guard = self.observe.tx.lock().expect("observe tx lock");
            tx_guard.take();
        }
        let mut handles = {
            let mut workers_guard = self.observe.workers.lock().expect("observe workers lock");
            std::mem::take(&mut *workers_guard)
        };
        if handles.is_empty() {
            return;
        }
        let deadline = tokio::time::Instant::now() + OBSERVE_SHUTDOWN_DRAIN_TIMEOUT;
        let mut timed_out = false;
        for handle in &mut handles {
            if timed_out {
                handle.abort();
                continue;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                timed_out = true;
                handle.abort();
                continue;
            }
            if tokio::time::timeout(remaining, &mut *handle).await.is_err() {
                timed_out = true;
                handle.abort();
            }
        }
        if timed_out {
            // Await every aborted handle to guarantee zero background writers outlive shutdown.
            for handle in handles {
                let _ = handle.await;
            }
            let remaining_jobs = self.observe.in_queue.swap(0, Ordering::AcqRel);
            if remaining_jobs > 0 {
                self.metrics
                    .observe_dropped_shutdown_total
                    .fetch_add(remaining_jobs, Ordering::Relaxed);
            }
            tracing::warn!(
                timeout_secs = OBSERVE_SHUTDOWN_DRAIN_TIMEOUT.as_secs(),
                dropped_jobs = remaining_jobs,
                "timed out draining async semantic observe workers on shutdown; remaining workers aborted"
            );
        }
    }

    /// Admit a non-blocking observation into the bounded volatile queue (`202 Accepted`),
    /// skipping ineligible policies (`200 OK`, `accepted: false`) and shedding load (`503`)
    /// without ever blocking the caller on upstream model latency.
    pub fn enqueue_observe(
        &self,
        mut req: DecisionObserveRequest,
    ) -> (StatusCode, DecisionObserveAck) {
        if req.eval.request_chain.len() > MAX_BREADCRUMBS {
            req.eval.request_chain.truncate(MAX_BREADCRUMBS);
        }
        if req.observation_id.is_empty() {
            req.observation_id = format!(
                "obs_{}",
                secure_random_hex(12).unwrap_or_else(|_| "fallback".into())
            );
        } else if !is_valid_observation_id(&req.observation_id) {
            return (
                StatusCode::BAD_REQUEST,
                DecisionObserveAck {
                    schema_version: DECISION_SCHEMA_VERSION,
                    accepted: false,
                    observation_id: String::new(),
                    reason: "invalid_observation_id".into(),
                },
            );
        }
        let obs_id = req.observation_id.clone();

        let (cfg, generation) = {
            let guard = self.config.read().expect("decision config lock");
            let generation = self.config_generation.load(Ordering::Acquire);
            (guard.clone(), generation)
        };
        if !cfg.enabled {
            return (
                StatusCode::OK,
                DecisionObserveAck {
                    schema_version: DECISION_SCHEMA_VERSION,
                    accepted: false,
                    observation_id: obs_id,
                    reason: "disabled".into(),
                },
            );
        }
        let hook_norm = req.eval.hook.trim().to_ascii_lowercase();
        if !cfg.enabled_hooks.contains(&hook_norm) {
            return (
                StatusCode::OK,
                DecisionObserveAck {
                    schema_version: DECISION_SCHEMA_VERSION,
                    accepted: false,
                    observation_id: obs_id,
                    reason: "hook_not_enabled".into(),
                },
            );
        }
        let req_uri = req
            .eval
            .request
            .as_ref()
            .map(|r| r.uri.as_str())
            .unwrap_or_default();
        if !uri_permitted(&cfg, req_uri) {
            return (
                StatusCode::OK,
                DecisionObserveAck {
                    schema_version: DECISION_SCHEMA_VERSION,
                    accepted: false,
                    observation_id: obs_id,
                    reason: "uri_excluded".into(),
                },
            );
        }

        let tx_opt = self.observe.tx.lock().expect("observe tx lock").clone();
        let Some((tx, installed)) = tx_opt else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                DecisionObserveAck {
                    schema_version: DECISION_SCHEMA_VERSION,
                    accepted: false,
                    observation_id: obs_id,
                    reason: "observe_queue_unavailable".into(),
                },
            );
        };
        let job = ObserveJob {
            req,
            enqueued_at: Instant::now(),
            admitted_generation: generation,
            policy: installed.current(),
        };
        match tx.try_send(job) {
            Ok(()) => {
                self.observe.in_queue.fetch_add(1, Ordering::AcqRel);
                self.metrics
                    .observe_admitted_total
                    .fetch_add(1, Ordering::Relaxed);
                (
                    StatusCode::ACCEPTED,
                    DecisionObserveAck {
                        schema_version: DECISION_SCHEMA_VERSION,
                        accepted: true,
                        observation_id: obs_id,
                        reason: "queued".into(),
                    },
                )
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                self.metrics
                    .observe_dropped_full_total
                    .fetch_add(1, Ordering::Relaxed);
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    DecisionObserveAck {
                        schema_version: DECISION_SCHEMA_VERSION,
                        accepted: false,
                        observation_id: obs_id,
                        reason: "queue_full".into(),
                    },
                )
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => (
                StatusCode::SERVICE_UNAVAILABLE,
                DecisionObserveAck {
                    schema_version: DECISION_SCHEMA_VERSION,
                    accepted: false,
                    observation_id: obs_id,
                    reason: "shutting_down".into(),
                },
            ),
        }
    }

    async fn process_observe_job(&self, job: ObserveJob, sink: &ObserveEventSink) {
        struct QueueDecrement<'a>(&'a AtomicU64);
        impl Drop for QueueDecrement<'_> {
            fn drop(&mut self) {
                let _ = self.0.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    Some(n.saturating_sub(1))
                });
            }
        }
        let _dec = QueueDecrement(&self.observe.in_queue);

        if job.enqueued_at.elapsed() > OBSERVE_JOB_MAX_AGE {
            self.metrics
                .observe_expired_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.config_generation.load(Ordering::Acquire) != job.admitted_generation {
            self.metrics
                .observe_stale_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let cfg = self.config.read().expect("decision config lock").clone();
        let resp = self
            .evaluate_with_options(job.req.eval.clone(), Some(job.admitted_generation), true)
            .await;
        if resp.reason.as_deref() == Some("config_changed")
            || self.config_generation.load(Ordering::Acquire) != job.admitted_generation
        {
            self.metrics
                .observe_stale_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if resp.degraded || resp.decision == "skipped" {
            return;
        }
        // Only count actually scored, non-degraded, non-skipped observations as completed.
        self.metrics
            .observe_completed_total
            .fetch_add(1, Ordering::Relaxed);
        if resp.probability < cfg.log_threshold {
            return;
        }
        let scored_at = now_rfc3339();
        let raw_event = build_async_observe_event(&job.req, &resp, &scored_at);
        let client_event_id = observe_client_event_id(&sink.hostname, &job.req.observation_id);
        let wal_record = WalRecord {
            client_event_id,
            received_at: scored_at.clone(),
            raw: raw_event.clone(),
            policy: job.policy.clone(),
            received_to: None,
        };
        // Serialize publication + final generation check, and offload blocking WAL fsync onto
        // Tokio's blocking pool so async broker handlers (/challenge, /evaluate) are never stalled.
        let _pub_guard = self.observe.publish_lock.lock().await;
        if self.config_generation.load(Ordering::Acquire) != job.admitted_generation {
            self.metrics
                .observe_stale_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let outbox = Arc::clone(&sink.outbox);
        let append_res =
            tokio::task::spawn_blocking(move || outbox.append_batch(&[wal_record])).await;
        match append_res {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                self.metrics
                    .observe_persist_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    %err,
                    observation_id = %job.req.observation_id,
                    "failed to append completed async semantic observation to WAL outbox"
                );
                return;
            }
            Err(join_err) => {
                self.metrics
                    .observe_persist_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    %join_err,
                    observation_id = %job.req.observation_id,
                    "blocking WAL append task panicked for async semantic observation"
                );
                return;
            }
        }
        if let Ok(line) = serde_json::to_string(&raw_event) {
            let seq = sink.next_seq.fetch_add(1, Ordering::Relaxed);
            if let Some(event) = AgentEvent::parse_line(seq, scored_at, &line) {
                sink.store.record(&event);
            }
        }
        sink.wal_notify.notify_one();
    }
}
