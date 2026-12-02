//! Semantic decision-model broker (e.g. TypeSafe AI Jev, generic HTTP scorers,
//! or OpenAI-compatible endpoints).
//!
//! Security and compatibility boundary:
//! - The Rust host daemon owns ALL external internet I/O, TLS (`rustls`),
//!   provider adapters, shared TTL caching, circuit breaking, and upstream API
//!   credentials (`OHMYRASP_DECISION_MODEL_API_KEY`).
//! - The Java agent NEVER talks to external LLM/model APIs directly and NEVER
//!   receives the upstream API key or the daemon's admin console Bearer token.
//! - Instead, the daemon exposes a dedicated evaluate-only loopback endpoint
//!   (`POST /api/decision/evaluate`) authenticated with a dedicated 32-byte
//!   CSPRNG `decision_token` that is rejected by all admin routes.

mod circuit;
mod config;
mod endpoint;
mod http;
mod observe;
mod protocol;
mod provider;
#[cfg(test)]
mod tests;

pub use self::config::{
    AgentDecisionControl, BrokerBootstrapDocument, DecisionModelConfig, DecisionModelPatch,
    DecisionModelView, parse_decision_bind, uri_permitted, write_bootstrap_file,
};
#[cfg(unix)]
pub use self::http::PeerCheckedUnixListener;
pub use self::http::{bind_evaluate_listener, evaluate_router};
pub use self::observe::ObserveEventSink;
pub use self::protocol::{
    DecisionEvaluateRequest, DecisionEvaluateResponse, DecisionMetricsSnapshot,
};

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use axum::http::StatusCode;
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::util::{constant_time_eq, secure_random_hex};

use self::circuit::{CircuitAdmission, CircuitBreaker};
use self::config::{BrokerConfigState, apply_patch, derive_effective_config};
use self::endpoint::{PublicIpResolver, parse_endpoint_url, validate_cloud_endpoint_url};
use self::observe::ObserveQueue;
use self::protocol::ChallengeEntry;
use self::provider::{
    build_cache_key, build_generic_payload, build_jev_payload, build_openai_decisions_payload,
    build_openai_payload, classify_probability, parse_generic_probability, parse_jev_probability,
    parse_openai_decisions_probability, parse_openai_probability,
};

/// Frozen local agent <-> daemon decision contract version.
pub const DECISION_SCHEMA_VERSION: u32 = 1;

/// Maximum JSON request body accepted by `POST /api/decision/evaluate` (64 KiB).
pub const MAX_EVALUATE_BODY_BYTES: usize = 64 * 1024;

/// Maximum upstream decision-model HTTP response body buffered by the daemon (128 KiB).
pub const MAX_UPSTREAM_RESPONSE_BYTES: usize = 128 * 1024;

/// Default evaluate-only loopback listener address.
pub const DEFAULT_DECISION_BIND: &str = "127.0.0.1:19801";

/// Default provider and endpoints (TypeSafe AI Jev System One, OpenAI Decisions API).
pub const DEFAULT_PROVIDER: &str = "jev";
pub const DEFAULT_JEV_ENDPOINT: &str = "https://api.typesafe.ai/v1/systemone";
pub const DEFAULT_JEV_MODEL: &str = "jev-latest";
pub const DEFAULT_OPENAI_DECISIONS_ENDPOINT: &str = "https://api.openai.com/v1/decisions";
pub const DEFAULT_OPENAI_DECISIONS_MODEL: &str = "gpt-6-luna";

/// Default calibrated probability gates.
pub const DEFAULT_BLOCK_THRESHOLD: f64 = 0.85;
pub const DEFAULT_LOG_THRESHOLD: f64 = 0.50;

/// Default evaluation timeout bounds (milliseconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 1500;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 15_000;

/// Default and maximum cache, concurrency, and circuit-breaker parameters.
pub const DEFAULT_CACHE_TTL_SECS: u64 = 60;
pub const MAX_CACHE_TTL_SECS: u64 = 3600;
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 256;
pub const MAX_CACHE_MAX_ENTRIES: usize = 4096;
pub const DEFAULT_MAX_IN_FLIGHT: usize = 32;
pub const MAX_MAX_IN_FLIGHT: usize = 128;
const CHALLENGE_TTL: Duration = Duration::from_secs(15);
const MAX_PENDING_CHALLENGES: usize = 2048;
pub const PROTOCOL_ENC_V2: &str = "hmac-ctr-v2";
pub const BROKER_CAPABILITIES: &str = "enc-v2,observe-v1";
pub(super) const MAX_BREADCRUMBS: usize = 8;

/// All 11 hook families suited for semantic decision probing (`base64` excluded).
pub const SEMANTIC_HOOKS: &[&str] = &[
    "command",
    "deserialization",
    "expression",
    "fileupload",
    "jndi",
    "readfile",
    "request",
    "sql",
    "ssrf",
    "writefile",
    "xxe",
];

#[derive(Default)]
pub(super) struct DecisionMetrics {
    requests_total: AtomicU64,
    cache_hits_total: AtomicU64,
    blocks_total: AtomicU64,
    logs_total: AtomicU64,
    allows_total: AtomicU64,
    errors_total: AtomicU64,
    circuit_open_total: AtomicU64,
    overloaded_total: AtomicU64,
    pub(super) observe_admitted_total: AtomicU64,
    pub(super) observe_dropped_full_total: AtomicU64,
    pub(super) observe_expired_total: AtomicU64,
    pub(super) observe_stale_total: AtomicU64,
    pub(super) observe_completed_total: AtomicU64,
    pub(super) observe_persist_errors_total: AtomicU64,
    pub(super) observe_dropped_shutdown_total: AtomicU64,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    probability: f64,
    provider: String,
    model: String,
    expires_at: Instant,
    inserted_at: Instant,
}

/// Prepared local console update holding the broker mutation lock until `control.json` is written.
/// Dropping without calling [`Self::commit`] leaves live broker state completely untouched.
pub struct PendingLocalUpdate<'a> {
    broker: &'a DecisionBroker,
    guard: std::sync::MutexGuard<'a, BrokerConfigState>,
    next_baseline: DecisionModelConfig,
    next_effective: DecisionModelConfig,
    view: DecisionModelView,
    agent_control: Option<AgentDecisionControl>,
}

impl<'a> PendingLocalUpdate<'a> {
    pub fn agent_control(&self) -> Option<AgentDecisionControl> {
        self.agent_control.clone()
    }

    pub fn commit(mut self) -> DecisionModelView {
        self.guard.host_baseline = self.next_baseline;
        self.guard.host_explicit = true;
        self.broker.publish_active_config(self.next_effective);
        self.view
    }
}

/// Prepared cloud policy update holding the broker mutation lock until `control.json` is written.
/// Dropping without calling [`Self::commit`] leaves live broker state completely untouched.
pub struct PendingCloudPolicy<'a> {
    broker: &'a DecisionBroker,
    guard: std::sync::MutexGuard<'a, BrokerConfigState>,
    sanitized_policy: Option<String>,
    next_cloud_overlay: Option<DecisionModelPatch>,
    next_active: Option<DecisionModelConfig>,
    agent_control: Option<AgentDecisionControl>,
    rejection_reason: Option<String>,
}

impl<'a> PendingCloudPolicy<'a> {
    pub fn sanitized_policy(&self) -> Option<String> {
        self.sanitized_policy.clone()
    }

    pub fn agent_control(&self) -> Option<AgentDecisionControl> {
        self.agent_control.clone()
    }

    /// Non-`None` when the cloud policy carried an invalid `config.decision_model` that the
    /// daemon refuses to install (caller must fail installation rather than reporting success).
    pub fn rejection_reason(&self) -> Option<&str> {
        self.rejection_reason.as_deref()
    }

    pub fn commit(mut self) {
        if self.rejection_reason.is_some() {
            return;
        }
        self.guard.cloud_overlay = self.next_cloud_overlay;
        if let Some(cfg) = self.next_active {
            self.broker.publish_active_config(cfg);
        }
    }
}

enum CacheLookup {
    Hit(CacheEntry),
    Miss,
    ConfigChanged,
}

/// Shared semantic decision broker owned by the daemon.
pub struct DecisionBroker {
    /// Serializes all config mutations (local console and cloud policy) and stores explicit layers.
    state_lock: Mutex<BrokerConfigState>,
    /// Live derived effective configuration read by hot-path `evaluate()`.
    config: RwLock<DecisionModelConfig>,
    /// Monotonic generation bumped on every effective config mutation to drop stale async completions.
    config_generation: AtomicU64,
    /// Dedicated evaluate-only 32-byte CSPRNG token (never accepted by admin routes; used for HMAC proofs).
    evaluate_token: String,
    /// Bound local loopback URL (`http://127.0.0.1:<port>/api/decision/evaluate`), once listening.
    evaluate_endpoint: RwLock<Option<String>>,
    /// Bound local Unix Domain Socket path, if configured.
    evaluate_unix_socket: RwLock<Option<String>>,
    /// Pooled HTTP/2 TLS client (`rustls`, redirects disabled) for local daemon-configured endpoints.
    http: reqwest::Client,
    /// Pooled HTTP/2 TLS client (`no_proxy`, `PublicIpResolver`, redirects disabled) for cloud-supplied endpoints.
    http_cloud: reqwest::Client,
    /// Bounded TTL cache shared across all local agent hooks.
    cache: Mutex<HashMap<String, CacheEntry>>,
    /// Upstream error circuit breaker.
    circuit: CircuitBreaker,
    /// Single-use challenge table (`server_nonce -> client_nonce + expiry`) preventing replay.
    challenges: Mutex<HashMap<String, ChallengeEntry>>,
    /// Non-blocking bounded concurrency semaphore capping total concurrent upstream evaluations.
    in_flight_limit: RwLock<Arc<Semaphore>>,
    /// Async non-blocking observation queue, workers, and capacity budget.
    observe: ObserveQueue,
    /// Lock-free counters exported via `/metrics` and `/api/decision/config`.
    metrics: DecisionMetrics,
}

impl DecisionBroker {
    /// Create a new broker from validated daemon startup configuration.
    pub fn new(mut cfg: DecisionModelConfig) -> Result<Self> {
        cfg.validate()?;
        let max_in_flight = cfg.max_in_flight;
        let host_explicit = cfg.host_explicit;
        let evaluate_token =
            secure_random_hex(32).context("generating evaluate-only decision broker token")?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(8)
            .user_agent(concat!("ohmyrasp-daemon/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building decision broker HTTP client")?;
        let http_cloud = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(PublicIpResolver))
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(8)
            .user_agent(concat!("ohmyrasp-daemon/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building cloud decision broker HTTP client")?;
        let state = BrokerConfigState {
            host_baseline: cfg.clone(),
            host_explicit,
            cloud_overlay: None,
        };
        Ok(Self {
            state_lock: Mutex::new(state),
            config: RwLock::new(cfg),
            config_generation: AtomicU64::new(1),
            evaluate_token,
            evaluate_endpoint: RwLock::new(None),
            evaluate_unix_socket: RwLock::new(None),
            http,
            http_cloud,
            cache: Mutex::new(HashMap::new()),
            circuit: CircuitBreaker::new(),
            challenges: Mutex::new(HashMap::new()),
            in_flight_limit: RwLock::new(Arc::new(Semaphore::new(max_in_flight))),
            observe: ObserveQueue::new(max_in_flight),
            metrics: DecisionMetrics::default(),
        })
    }

    /// Create a disabled default broker (used by tests that do not exercise semantic probing).
    #[cfg(test)]
    pub fn disabled() -> Self {
        Self::new(DecisionModelConfig::default()).expect("default decision config is valid")
    }

    /// Record the actual bound local loopback listener address.
    pub fn set_bound_addr(&self, addr: SocketAddr) {
        let url = format!("http://{addr}/api/decision/evaluate");
        *self.evaluate_endpoint.write().expect("endpoint lock") = Some(url);
    }

    /// Record the bound local Unix Domain Socket path.
    pub fn set_bound_unix_socket(&self, path: &Path) {
        *self.evaluate_unix_socket.write().expect("unix socket lock") =
            Some(path.display().to_string());
    }

    /// Current evaluate-only loopback URL, if the TCP listener is active.
    pub fn evaluate_endpoint(&self) -> Option<String> {
        self.evaluate_endpoint
            .read()
            .expect("endpoint lock")
            .clone()
    }

    /// Current evaluate-only Unix Domain Socket path, if the UDS listener is active.
    pub fn evaluate_unix_socket(&self) -> Option<String> {
        self.evaluate_unix_socket
            .read()
            .expect("unix socket lock")
            .clone()
    }

    /// Dedicated bootstrap document describing immutable local broker transport & auth.
    pub fn bootstrap_document(&self) -> BrokerBootstrapDocument {
        #[cfg(unix)]
        let daemon_uid = crate::util::current_euid();
        #[cfg(not(unix))]
        let daemon_uid = 0;
        BrokerBootstrapDocument {
            schema_version: DECISION_SCHEMA_VERSION,
            endpoint: self.evaluate_endpoint(),
            unix_socket: self.evaluate_unix_socket(),
            token: self.evaluate_token.clone(),
            daemon_uid,
            daemon_pid: std::process::id(),
        }
    }

    /// Evaluate-only scoped token (used for pre-transmission mutual HMAC-SHA256 handshake).
    pub fn evaluate_token(&self) -> &str {
        &self.evaluate_token
    }

    /// Snapshot of current effective configuration.
    #[cfg(test)]
    pub fn config_snapshot(&self) -> DecisionModelConfig {
        self.config.read().expect("decision config lock").clone()
    }

    /// Masked effective configuration snapshot for admin API responses.
    pub fn masked_config(&self) -> DecisionModelView {
        self.config
            .read()
            .expect("decision config lock")
            .masked_view()
    }

    fn build_agent_control(
        &self,
        cfg: &DecisionModelConfig,
        has_any_explicit: bool,
    ) -> Option<AgentDecisionControl> {
        if cfg.enabled && !cfg.enabled_hooks.is_empty() {
            let endpoint = self.evaluate_endpoint();
            let unix_socket = self.evaluate_unix_socket();
            if endpoint.is_none() && unix_socket.is_none() {
                // Listener explicitly disabled (e.g. bind=none with no unix_socket):
                // emit explicit disabled projection so agents never fall back to startup overrides.
                return Some(AgentDecisionControl::disabled());
            }
            return Some(AgentDecisionControl {
                enabled: true,
                block_threshold: cfg.block_threshold,
                log_threshold: cfg.log_threshold,
                timeout_ms: cfg.timeout_ms,
                fail_mode: cfg.fail_mode.clone(),
                trigger_mode: cfg.trigger_mode.clone(),
                require_suspicious: cfg.require_suspicious,
                enabled_hooks: cfg.enabled_hooks.clone(),
                uri_allowlist: cfg.uri_allowlist.clone(),
                uri_excludelist: cfg.uri_excludelist.clone(),
            });
        }
        if has_any_explicit || (cfg.enabled && cfg.enabled_hooks.is_empty()) {
            return Some(AgentDecisionControl::disabled());
        }
        None
    }

    /// Non-secret agent projection for `control.json`. Returns `None` when disabled by default
    /// and never configured by host or cloud (unchanged golden format); returns an explicit
    /// disabled projection whenever explicitly disabled, when `enabled_hooks` is empty, or when
    /// no local listener is available so agents never fall back to startup JVM broker overrides.
    pub fn agent_control(&self) -> Option<AgentDecisionControl> {
        let guard = self.state_lock.lock().expect("decision state lock");
        let has_any_explicit = guard.host_explicit || guard.cloud_overlay.is_some();
        let cfg = self.config.read().expect("decision config lock").clone();
        self.build_agent_control(&cfg, has_any_explicit)
    }

    /// Restore a previously saved trusted cloud policy from `control.json` on daemon startup
    /// so an offline control plane never drops an installed cloud enable/disable override.
    pub fn restore_saved_cloud_policy(&self, saved_policy: Option<&str>) {
        let Some(raw) = saved_policy else {
            return;
        };
        let pending = self.prepare_cloud_policy(Some(raw.to_string()));
        if let Some(reason) = pending.rejection_reason() {
            tracing::warn!(
                reason,
                "ignoring invalid saved cloud config.decision_model during startup restore"
            );
            return;
        }
        pending.commit();
    }

    fn publish_active_config(&self, next: DecisionModelConfig) {
        let mut guard = self.config.write().expect("decision config lock");
        if *guard != next {
            let max_in_flight_changed = guard.max_in_flight != next.max_in_flight;
            let next_limit = next.max_in_flight;
            *guard = next;
            if max_in_flight_changed {
                *self.in_flight_limit.write().expect("in_flight lock") =
                    Arc::new(Semaphore::new(next_limit));
                self.observe.resize_in_flight_limit(next_limit);
            }
            self.reset_runtime_caches_locked();
        }
    }

    /// Prepare a validated local console update against `host_baseline` without mutating live
    /// broker state or overwriting any active `cloud_overlay`.
    pub fn prepare_local_update(
        &self,
        patch: DecisionModelPatch,
    ) -> Result<PendingLocalUpdate<'_>> {
        let guard = self.state_lock.lock().expect("decision state lock");
        let mut next_baseline = guard.host_baseline.clone();
        let (base_provider, base_origin) = guard.host_baseline.effective_provider_origin();
        apply_patch(
            &mut next_baseline,
            patch,
            &base_provider,
            base_origin.as_deref(),
            guard.host_baseline.api_key.as_deref(),
            false,
        )?;
        next_baseline.from_cloud_endpoint = false;
        next_baseline.validate()?;
        let next_effective = derive_effective_config(&next_baseline, guard.cloud_overlay.as_ref())?;
        let view = next_effective.masked_view();
        let agent_control = self.build_agent_control(&next_effective, true);
        Ok(PendingLocalUpdate {
            broker: self,
            guard,
            next_baseline,
            next_effective,
            view,
            agent_control,
        })
    }

    /// Apply and immediately commit a validated local console update (used by unit tests).
    #[cfg(test)]
    pub fn update_config(&self, patch: DecisionModelPatch) -> Result<DecisionModelView> {
        let pending = self.prepare_local_update(patch)?;
        Ok(pending.commit())
    }

    /// Inspect a cloud-assigned policy JSON document and prepare an atomic broker update:
    ///
    /// 1. Strips any `api_key` / `clear_api_key` from `config.decision_model` before `control.json`.
    /// 2. If `config.decision_model` is present, validates it as an overlay atop `host_baseline`
    ///    (preserving `host_baseline.api_key` ONLY when provider + normalized origin match,
    ///    enforcing HTTPS + public IP + no query/fragment, and ignoring cloud cache overrides).
    ///    If invalid, sets `rejection_reason` so the controller refuses the policy rather than
    ///    reporting it installed.
    /// 3. If the policy or its `config.decision_model` was withdrawn while a cloud overlay was
    ///    active, clears `cloud_overlay` and derives back to `host_baseline` (restoring the host's
    ///    original explicit/untouched projection state).
    /// 4. Does NOT mutate live broker state until [`PendingCloudPolicy::commit`] is called after
    ///    `control.json` persistence succeeds.
    pub fn prepare_cloud_policy(&self, policy: Option<String>) -> PendingCloudPolicy<'_> {
        let guard = self.state_lock.lock().expect("decision state lock");
        let current = self.config.read().expect("decision config lock").clone();
        let Some(raw) = policy else {
            let reverted = guard.host_baseline.clone();
            let next_active = guard.cloud_overlay.is_some().then(|| reverted.clone());
            let effective_for_ctrl = next_active.as_ref().unwrap_or(&current);
            let agent_control = self.build_agent_control(effective_for_ctrl, guard.host_explicit);
            return PendingCloudPolicy {
                broker: self,
                guard,
                sanitized_policy: None,
                next_cloud_overlay: None,
                next_active,
                agent_control,
                rejection_reason: None,
            };
        };
        let mut doc = match serde_json::from_str::<Value>(&raw) {
            Ok(v) if v.is_object() => v,
            _ => {
                let has_explicit = guard.host_explicit || guard.cloud_overlay.is_some();
                let prev_overlay = guard.cloud_overlay.clone();
                let agent_control = self.build_agent_control(&current, has_explicit);
                return PendingCloudPolicy {
                    broker: self,
                    guard,
                    sanitized_policy: Some(raw),
                    next_cloud_overlay: prev_overlay,
                    next_active: None,
                    agent_control,
                    rejection_reason: Some(
                        "cloud policy document is not a valid JSON object".into(),
                    ),
                };
            }
        };
        let Some(dm_val) = doc
            .get_mut("config")
            .and_then(Value::as_object_mut)
            .and_then(|cfg| cfg.get_mut("decision_model"))
        else {
            let reverted = guard.host_baseline.clone();
            let next_active = guard.cloud_overlay.is_some().then(|| reverted.clone());
            let effective_for_ctrl = next_active.as_ref().unwrap_or(&current);
            let agent_control = self.build_agent_control(effective_for_ctrl, guard.host_explicit);
            return PendingCloudPolicy {
                broker: self,
                guard,
                sanitized_policy: Some(raw),
                next_cloud_overlay: None,
                next_active,
                agent_control,
                rejection_reason: None,
            };
        };

        let mut stripped_secret = false;
        if let Some(obj) = dm_val.as_object_mut() {
            if obj.remove("api_key").is_some() {
                stripped_secret = true;
            }
            if obj.remove("clear_api_key").is_some() {
                stripped_secret = true;
            }
        }
        let parsed_patch = serde_json::from_value::<DecisionModelPatch>(dm_val.clone());
        match parsed_patch {
            Ok(patch) => match derive_effective_config(&guard.host_baseline, Some(&patch)) {
                Ok(effective) => {
                    let sanitized = if stripped_secret {
                        serde_json::to_string(&doc).unwrap_or(raw)
                    } else {
                        raw
                    };
                    let agent_control = self.build_agent_control(&effective, true);
                    PendingCloudPolicy {
                        broker: self,
                        guard,
                        sanitized_policy: Some(sanitized),
                        next_cloud_overlay: Some(patch),
                        next_active: Some(effective),
                        agent_control,
                        rejection_reason: None,
                    }
                }
                Err(err) => {
                    let reason = err.to_string();
                    tracing::warn!(
                        %reason,
                        "refusing invalid cloud config.decision_model; keeping previous daemon decision_model config"
                    );
                    let has_explicit = guard.host_explicit || guard.cloud_overlay.is_some();
                    let prev_overlay = guard.cloud_overlay.clone();
                    let agent_control = self.build_agent_control(&current, has_explicit);
                    PendingCloudPolicy {
                        broker: self,
                        guard,
                        sanitized_policy: None,
                        next_cloud_overlay: prev_overlay,
                        next_active: None,
                        agent_control,
                        rejection_reason: Some(reason),
                    }
                }
            },
            Err(_) => {
                let reason = "invalid config.decision_model JSON shape".to_string();
                tracing::warn!(
                    %reason,
                    "refusing malformed cloud config.decision_model; keeping previous daemon decision_model config"
                );
                let has_explicit = guard.host_explicit || guard.cloud_overlay.is_some();
                let prev_overlay = guard.cloud_overlay.clone();
                let agent_control = self.build_agent_control(&current, has_explicit);
                PendingCloudPolicy {
                    broker: self,
                    guard,
                    sanitized_policy: None,
                    next_cloud_overlay: prev_overlay,
                    next_active: None,
                    agent_control,
                    rejection_reason: Some(reason),
                }
            }
        }
    }

    /// Convenience helper for tests: prepares and commits a cloud policy immediately.
    #[cfg(test)]
    pub fn apply_cloud_policy(
        &self,
        policy: Option<String>,
    ) -> (Option<String>, Option<AgentDecisionControl>) {
        let pending = self.prepare_cloud_policy(policy);
        if pending.rejection_reason().is_some() {
            return (None, pending.agent_control());
        }
        let sanitized = pending.sanitized_policy();
        let ctrl = pending.agent_control();
        pending.commit();
        (sanitized, ctrl)
    }

    /// Snapshot of broker metrics for `/metrics` and `/api/decision/config`.
    pub fn metrics_snapshot(&self) -> DecisionMetricsSnapshot {
        let enabled = self.config.read().expect("decision config lock").enabled;
        DecisionMetricsSnapshot {
            enabled,
            requests_total: self.metrics.requests_total.load(Ordering::Relaxed),
            cache_hits_total: self.metrics.cache_hits_total.load(Ordering::Relaxed),
            blocks_total: self.metrics.blocks_total.load(Ordering::Relaxed),
            logs_total: self.metrics.logs_total.load(Ordering::Relaxed),
            allows_total: self.metrics.allows_total.load(Ordering::Relaxed),
            errors_total: self.metrics.errors_total.load(Ordering::Relaxed),
            circuit_open_total: self.metrics.circuit_open_total.load(Ordering::Relaxed),
            overloaded_total: self.metrics.overloaded_total.load(Ordering::Relaxed),
            observe_admitted_total: self.metrics.observe_admitted_total.load(Ordering::Relaxed),
            observe_dropped_full_total: self
                .metrics
                .observe_dropped_full_total
                .load(Ordering::Relaxed),
            observe_expired_total: self.metrics.observe_expired_total.load(Ordering::Relaxed),
            observe_stale_total: self.metrics.observe_stale_total.load(Ordering::Relaxed),
            observe_completed_total: self.metrics.observe_completed_total.load(Ordering::Relaxed),
            observe_persist_errors_total: self
                .metrics
                .observe_persist_errors_total
                .load(Ordering::Relaxed),
            observe_dropped_shutdown_total: self
                .metrics
                .observe_dropped_shutdown_total
                .load(Ordering::Relaxed),
        }
    }

    /// Append Prometheus text-format metrics for the decision broker.
    pub fn append_prometheus_metrics(&self, out: &mut String) {
        let s = self.metrics_snapshot();
        let _ = writeln!(
            out,
            "# HELP ohmyrasp_daemon_decision_model_enabled Whether semantic decision model probing is enabled (1) or disabled (0)."
        );
        let _ = writeln!(out, "# TYPE ohmyrasp_daemon_decision_model_enabled gauge");
        let _ = writeln!(
            out,
            "ohmyrasp_daemon_decision_model_enabled {}",
            if s.enabled { 1 } else { 0 }
        );
        let counters = [
            (
                "ohmyrasp_daemon_decision_model_requests_total",
                "Semantic decision model evaluation requests received from agents.",
                s.requests_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_cache_hits_total",
                "Semantic decision model evaluations served from the daemon TTL cache.",
                s.cache_hits_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_blocks_total",
                "Semantic decision model evaluations resulting in a block decision.",
                s.blocks_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_logs_total",
                "Semantic decision model evaluations resulting in an advisory log decision.",
                s.logs_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_errors_total",
                "Upstream semantic decision model errors or timeouts.",
                s.errors_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_circuit_open_total",
                "Semantic decision model evaluations short-circuited by the open circuit breaker.",
                s.circuit_open_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_overloaded_total",
                "Semantic decision model evaluations rejected by the bounded in-flight admission limit.",
                s.overloaded_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_observe_admitted_total",
                "Async non-blocking semantic observations admitted to the daemon volatile queue.",
                s.observe_admitted_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_observe_dropped_full_total",
                "Async non-blocking semantic observations dropped because the observe queue was full or sync capacity was reserved.",
                s.observe_dropped_full_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_observe_expired_total",
                "Queued async semantic observations expired before scoring.",
                s.observe_expired_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_observe_stale_total",
                "Queued async semantic observations dropped because policy generation changed before scoring or publication.",
                s.observe_stale_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_observe_completed_total",
                "Async semantic observations scored by background workers.",
                s.observe_completed_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_observe_persist_errors_total",
                "Failed WAL appends for completed async semantic observations.",
                s.observe_persist_errors_total,
            ),
            (
                "ohmyrasp_daemon_decision_model_observe_dropped_shutdown_total",
                "Admitted async semantic observations aborted or dropped when the shutdown drain deadline elapsed.",
                s.observe_dropped_shutdown_total,
            ),
        ];
        for (name, help, val) in counters {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {val}");
        }
    }

    fn reset_runtime_caches_locked(&self) {
        self.config_generation.fetch_add(1, Ordering::AcqRel);
        self.cache.lock().expect("decision cache lock").clear();
        self.circuit.reset();
    }

    /// Evaluate a single runtime hook context against the configured upstream provider.
    pub async fn evaluate(&self, req: DecisionEvaluateRequest) -> DecisionEvaluateResponse {
        self.evaluate_with_options(req, None, false).await
    }

    pub(super) async fn evaluate_with_options(
        &self,
        mut req: DecisionEvaluateRequest,
        required_generation: Option<u64>,
        reserve_sync_capacity: bool,
    ) -> DecisionEvaluateResponse {
        let start = Instant::now();
        if req.request_chain.len() > MAX_BREADCRUMBS {
            req.request_chain.truncate(MAX_BREADCRUMBS);
        }
        self.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
        let (cfg, generation) = {
            let guard = self.config.read().expect("decision config lock");
            let generation = self.config_generation.load(Ordering::Acquire);
            (guard.clone(), generation)
        };
        if let Some(expected_gen) = required_generation
            && generation != expected_gen
        {
            return DecisionEvaluateResponse {
                schema_version: DECISION_SCHEMA_VERSION,
                probability: 0.0,
                decision: "skipped".into(),
                provider: cfg.provider,
                model: cfg.model,
                latency_ms: start.elapsed().as_millis() as u64,
                cached: false,
                degraded: false,
                reason: Some("config_changed".into()),
            };
        }

        if !cfg.enabled {
            return DecisionEvaluateResponse {
                schema_version: DECISION_SCHEMA_VERSION,
                probability: 0.0,
                decision: "skipped".into(),
                provider: cfg.provider,
                model: cfg.model,
                latency_ms: start.elapsed().as_millis() as u64,
                cached: false,
                degraded: false,
                reason: Some("disabled".into()),
            };
        }

        let hook_norm = req.hook.trim().to_ascii_lowercase();
        if !cfg.enabled_hooks.contains(&hook_norm) {
            return DecisionEvaluateResponse {
                schema_version: DECISION_SCHEMA_VERSION,
                probability: 0.0,
                decision: "skipped".into(),
                provider: cfg.provider,
                model: cfg.model,
                latency_ms: start.elapsed().as_millis() as u64,
                cached: false,
                degraded: false,
                reason: Some("hook_not_enabled".into()),
            };
        }

        // Enforce daemon-authoritative URI exclude/allowlists BEFORE cache lookup or upstream egress
        // so a JVM awaiting its next control.json poll cannot send a newly excluded route upstream.
        let req_uri = req
            .request
            .as_ref()
            .map(|r| r.uri.as_str())
            .unwrap_or_default();
        if !uri_permitted(&cfg, req_uri) {
            return DecisionEvaluateResponse {
                schema_version: DECISION_SCHEMA_VERSION,
                probability: 0.0,
                decision: "skipped".into(),
                provider: cfg.provider,
                model: cfg.model,
                latency_ms: start.elapsed().as_millis() as u64,
                cached: false,
                degraded: false,
                reason: Some("uri_excluded".into()),
            };
        }

        let cache_key = build_cache_key(&cfg, &req);
        if cfg.cache_ttl_secs > 0 {
            match self.lookup_cache(generation, &cache_key) {
                CacheLookup::ConfigChanged => {
                    return DecisionEvaluateResponse {
                        schema_version: DECISION_SCHEMA_VERSION,
                        probability: 0.0,
                        decision: "skipped".into(),
                        provider: cfg.provider,
                        model: cfg.model,
                        latency_ms: start.elapsed().as_millis() as u64,
                        cached: false,
                        degraded: false,
                        reason: Some("config_changed".into()),
                    };
                }
                CacheLookup::Hit(hit) => {
                    self.metrics
                        .cache_hits_total
                        .fetch_add(1, Ordering::Relaxed);
                    let decision = classify_probability(hit.probability, &cfg);
                    self.record_decision_metric(&decision);
                    return DecisionEvaluateResponse {
                        schema_version: DECISION_SCHEMA_VERSION,
                        probability: hit.probability,
                        decision,
                        provider: hit.provider,
                        model: hit.model,
                        latency_ms: start.elapsed().as_millis() as u64,
                        cached: true,
                        degraded: false,
                        reason: Some("cached".into()),
                    };
                }
                CacheLookup::Miss => {}
            }
        }

        let mut probe_guard = match self.circuit.try_acquire(
            &self.config_generation,
            generation,
            reserve_sync_capacity,
        ) {
            CircuitAdmission::Admitted(guard) => guard,
            CircuitAdmission::ConfigChanged => {
                return DecisionEvaluateResponse {
                    schema_version: DECISION_SCHEMA_VERSION,
                    probability: 0.0,
                    decision: "skipped".into(),
                    provider: cfg.provider,
                    model: cfg.model,
                    latency_ms: start.elapsed().as_millis() as u64,
                    cached: false,
                    degraded: false,
                    reason: Some("config_changed".into()),
                };
            }
            CircuitAdmission::CircuitOpen => {
                self.metrics
                    .circuit_open_total
                    .fetch_add(1, Ordering::Relaxed);
                return self.degraded_response(&cfg, start, "circuit_open");
            }
        };

        // Dedicated race-free observation semaphore (sized to max_in_flight / 2) acquired BEFORE
        // the total in_flight semaphore so synchronous enforcement ALWAYS keeps >= ceil(limit / 2)
        // permits (and at max_in_flight == 1 observations never take the sole sync slot).
        let _observe_permit = if reserve_sync_capacity {
            match self.observe.try_acquire_permit() {
                Some(permit) => Some(permit),
                None => {
                    self.metrics
                        .observe_dropped_full_total
                        .fetch_add(1, Ordering::Relaxed);
                    return self.degraded_response(&cfg, start, "sync_capacity_reserved");
                }
            }
        } else {
            None
        };

        let total_sem = self.in_flight_limit.read().expect("in_flight lock").clone();
        let Ok(_in_flight_permit) = total_sem.try_acquire_owned() else {
            self.metrics
                .overloaded_total
                .fetch_add(1, Ordering::Relaxed);
            return self.degraded_response(&cfg, start, "overloaded");
        };

        match self.call_upstream(&cfg, &req).await {
            Ok(probability) => {
                let probe_token = probe_guard.probe_token();
                probe_guard.disarm();
                if self.config_generation.load(Ordering::Acquire) != generation {
                    return DecisionEvaluateResponse {
                        schema_version: DECISION_SCHEMA_VERSION,
                        probability: 0.0,
                        decision: "skipped".into(),
                        provider: cfg.provider,
                        model: cfg.model,
                        latency_ms: start.elapsed().as_millis() as u64,
                        cached: false,
                        degraded: false,
                        reason: Some("config_changed".into()),
                    };
                }
                if !reserve_sync_capacity {
                    self.circuit
                        .record_success(&self.config_generation, generation, probe_token);
                }
                if cfg.cache_ttl_secs > 0 {
                    let now = Instant::now();
                    if let Some(expires_at) =
                        now.checked_add(Duration::from_secs(cfg.cache_ttl_secs))
                    {
                        self.store_cache(
                            generation,
                            cache_key,
                            CacheEntry {
                                probability,
                                provider: cfg.provider.clone(),
                                model: cfg.model.clone(),
                                expires_at,
                                inserted_at: now,
                            },
                            cfg.cache_max_entries,
                        );
                    }
                }
                let decision = classify_probability(probability, &cfg);
                self.record_decision_metric(&decision);
                DecisionEvaluateResponse {
                    schema_version: DECISION_SCHEMA_VERSION,
                    probability,
                    decision,
                    provider: cfg.provider,
                    model: cfg.model,
                    latency_ms: start.elapsed().as_millis() as u64,
                    cached: false,
                    degraded: false,
                    reason: Some("evaluated".into()),
                }
            }
            Err(err) => {
                let probe_token = probe_guard.probe_token();
                probe_guard.disarm();
                if self.config_generation.load(Ordering::Acquire) != generation {
                    return DecisionEvaluateResponse {
                        schema_version: DECISION_SCHEMA_VERSION,
                        probability: 0.0,
                        decision: "skipped".into(),
                        provider: cfg.provider,
                        model: cfg.model,
                        latency_ms: start.elapsed().as_millis() as u64,
                        cached: false,
                        degraded: false,
                        reason: Some("config_changed".into()),
                    };
                }
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                // Async observation errors must NEVER open the synchronous enforcement circuit
                // breaker (while observations still respect an already-open sync circuit).
                if !reserve_sync_capacity {
                    self.circuit
                        .record_failure(&self.config_generation, generation, probe_token);
                }
                tracing::warn!(
                    provider = %cfg.provider,
                    hook = %req.hook,
                    fail_mode = %cfg.fail_mode,
                    %err,
                    "semantic decision model upstream evaluation failed"
                );
                let reason = if cfg.fail_mode == "closed" {
                    "fail_closed"
                } else {
                    "fail_open"
                };
                self.degraded_response(&cfg, start, reason)
            }
        }
    }

    fn degraded_response(
        &self,
        cfg: &DecisionModelConfig,
        start: Instant,
        reason: &str,
    ) -> DecisionEvaluateResponse {
        let (probability, decision) = if cfg.fail_mode == "closed" {
            (1.0, "block".to_string())
        } else {
            (0.0, "allow".to_string())
        };
        self.record_decision_metric(&decision);
        DecisionEvaluateResponse {
            schema_version: DECISION_SCHEMA_VERSION,
            probability,
            decision,
            provider: cfg.provider.clone(),
            model: cfg.model.clone(),
            latency_ms: start.elapsed().as_millis() as u64,
            cached: false,
            degraded: true,
            reason: Some(reason.into()),
        }
    }

    fn record_decision_metric(&self, decision: &str) {
        match decision {
            "block" => self.metrics.blocks_total.fetch_add(1, Ordering::Relaxed),
            "log" => self.metrics.logs_total.fetch_add(1, Ordering::Relaxed),
            _ => self.metrics.allows_total.fetch_add(1, Ordering::Relaxed),
        };
    }

    fn lookup_cache(&self, generation: u64, key: &str) -> CacheLookup {
        let now = Instant::now();
        let mut cache = self.cache.lock().expect("decision cache lock");
        if self.config_generation.load(Ordering::Acquire) != generation {
            return CacheLookup::ConfigChanged;
        }
        if let Some(entry) = cache.get(key) {
            if entry.expires_at > now {
                return CacheLookup::Hit(entry.clone());
            }
            cache.remove(key);
        }
        CacheLookup::Miss
    }

    fn store_cache(&self, generation: u64, key: String, entry: CacheEntry, max_entries: usize) {
        let now = Instant::now();
        let mut cache = self.cache.lock().expect("decision cache lock");
        if self.config_generation.load(Ordering::Acquire) != generation {
            return;
        }
        if cache.len() >= max_entries {
            cache.retain(|_, v| v.expires_at > now);
        }
        if cache.len() >= max_entries
            && let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, v)| v.inserted_at)
                .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest_key);
        }
        cache.insert(key, entry);
    }

    #[cfg(test)]
    fn try_acquire_circuit(&self, generation: u64) -> CircuitAdmission<'_> {
        self.circuit
            .try_acquire(&self.config_generation, generation, false)
    }

    /// Issue a fresh single-use server challenge bound to `client_nonce`.
    pub(super) fn issue_challenge(&self, client_nonce: &str) -> Result<String, StatusCode> {
        let server_nonce = secure_random_hex(16).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let now = Instant::now();
        let mut table = self.challenges.lock().expect("decision challenge lock");
        if table.len() >= MAX_PENDING_CHALLENGES {
            table.retain(|_, entry| entry.expires_at > now);
        }
        if table.len() >= MAX_PENDING_CHALLENGES {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        table.insert(
            server_nonce.clone(),
            ChallengeEntry {
                client_nonce: client_nonce.to_string(),
                expires_at: now + CHALLENGE_TTL,
            },
        );
        Ok(server_nonce)
    }

    /// Atomically consume a server challenge, ensuring each signed request can execute at most once.
    pub(super) fn consume_challenge(&self, server_nonce: &str, client_nonce: &str) -> bool {
        let now = Instant::now();
        let entry = self
            .challenges
            .lock()
            .expect("decision challenge lock")
            .remove(server_nonce);
        match entry {
            Some(e) if e.expires_at > now => {
                constant_time_eq(e.client_nonce.as_bytes(), client_nonce.as_bytes())
            }
            _ => false,
        }
    }

    async fn call_upstream(
        &self,
        cfg: &DecisionModelConfig,
        req: &DecisionEvaluateRequest,
    ) -> Result<f64> {
        if cfg.endpoint.is_empty() {
            bail!("decision_model endpoint is empty");
        }
        let parsed = parse_endpoint_url(&cfg.endpoint)?;
        if cfg.from_cloud_endpoint {
            validate_cloud_endpoint_url(&parsed)?;
        }
        let payload = match cfg.provider.as_str() {
            "jev" => build_jev_payload(cfg, req),
            "openai_decisions" => build_openai_decisions_payload(cfg, req),
            "openai_compatible" => build_openai_payload(cfg, req),
            "generic_http" => build_generic_payload(cfg, req),
            other => bail!("unsupported decision_model provider {other:?}"),
        };
        let client = if cfg.from_cloud_endpoint {
            &self.http_cloud
        } else {
            &self.http
        };
        let mut builder = client
            .post(parsed)
            .timeout(Duration::from_millis(cfg.timeout_ms))
            .json(&payload);
        if let Some(key) = cfg.api_key.as_deref().filter(|s| !s.is_empty()) {
            builder = builder.bearer_auth(key);
        }
        let mut resp = builder
            .send()
            .await
            .with_context(|| format!("calling {} endpoint", cfg.provider))?;
        let status = resp.status();
        if !status.is_success() {
            bail!(
                "decision model {} returned HTTP {}",
                cfg.provider,
                status.as_u16()
            );
        }
        if let Some(len) = resp.content_length()
            && len > MAX_UPSTREAM_RESPONSE_BYTES as u64
        {
            bail!(
                "decision model {} response content-length {} exceeded {} byte limit",
                cfg.provider,
                len,
                MAX_UPSTREAM_RESPONSE_BYTES
            );
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .context("reading decision model response chunk")?
        {
            if body.len().saturating_add(chunk.len()) > MAX_UPSTREAM_RESPONSE_BYTES {
                bail!(
                    "decision model {} response exceeded {} byte limit",
                    cfg.provider,
                    MAX_UPSTREAM_RESPONSE_BYTES
                );
            }
            body.extend_from_slice(&chunk);
        }
        let json_val: Value =
            serde_json::from_slice(&body).context("parsing decision model JSON response")?;
        let prob = match cfg.provider.as_str() {
            "jev" => parse_jev_probability(&json_val)?,
            "openai_decisions" => parse_openai_decisions_probability(&json_val)?,
            "openai_compatible" => parse_openai_probability(&json_val)?,
            "generic_http" => parse_generic_probability(&json_val)?,
            other => bail!("unsupported provider {other:?}"),
        };
        if !prob.is_finite() || !(0.0..=1.0).contains(&prob) {
            bail!("decision model returned out-of-range probability {prob}");
        }
        Ok(prob)
    }
}
