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

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::model::AgentEvent;
use crate::outbox::{Outbox, WalRecord};
use crate::store::EventStore;
use crate::util::{
    atomic_write_file, constant_time_eq, hmac_ctr_xor, hmac_sha256, hmac_sha256_hex, now_rfc3339,
    secure_random_hex, sha256_hex,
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
const CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
const CIRCUIT_BREAKER_COOLDOWN: Duration = Duration::from_secs(30);
const CHALLENGE_TTL: Duration = Duration::from_secs(15);
const MAX_PENDING_CHALLENGES: usize = 2048;
const HELLO_TIMESTAMP_SKEW_SECS: i64 = 60;
pub const PROTOCOL_ENC_V2: &str = "hmac-ctr-v2";
pub const BROKER_CAPABILITIES: &str = "enc-v2,observe-v1";
pub const MAX_OBSERVE_QUEUE_DEPTH: usize = 256;
pub const OBSERVE_WORKERS: usize = 4;
const OBSERVE_JOB_MAX_AGE: Duration = Duration::from_secs(15);
const OBSERVE_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_BREADCRUMBS: usize = 8;
const HEADER_CLIENT_NONCE: &str = "x-ohmyrasp-client-nonce";
const HEADER_TIMESTAMP: &str = "x-ohmyrasp-timestamp";
const HEADER_CLIENT_PROOF: &str = "x-ohmyrasp-client-proof";
const HEADER_SERVER_NONCE: &str = "x-ohmyrasp-server-nonce";
const HEADER_REQUEST_PROOF: &str = "x-ohmyrasp-request-proof";
const HEADER_ENC: &str = "x-ohmyrasp-enc";
const HEADER_SERVER_NONCE_OUT: HeaderName = HeaderName::from_static("x-ohmyrasp-server-nonce");
const HEADER_SERVER_PROOF_OUT: HeaderName = HeaderName::from_static("x-ohmyrasp-server-proof");
const HEADER_CAPABILITIES_OUT: HeaderName = HeaderName::from_static("x-ohmyrasp-capabilities");
const HEADER_RESPONSE_PROOF: HeaderName = HeaderName::from_static("x-ohmyrasp-response-proof");
const HEADER_ENC_OUT: HeaderName = HeaderName::from_static("x-ohmyrasp-enc");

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

/// Parse a decision-broker bind address (`"none"` / `"off"` / `"disabled"` disables).
///
/// The evaluate-only broker accepts local JVM agent traffic only and MUST bind loopback.
pub fn parse_decision_bind(raw: &str) -> Result<Option<SocketAddr>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("disabled")
    {
        return Ok(None);
    }
    let addr: SocketAddr = trimmed.parse().with_context(|| {
        format!("invalid decision_model bind address {raw:?}; expected host:port or \"none\"")
    })?;
    if !addr.ip().is_loopback() {
        bail!(
            "refusing non-loopback decision_model bind address {addr}; loopback address required (e.g. 127.0.0.1:19801 or [::1]:19801)"
        );
    }
    Ok(Some(addr))
}

fn deserialize_decision_bind<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<SocketAddr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(raw) => parse_decision_bind(&raw).map_err(serde::de::Error::custom),
    }
}

/// Daemon-side semantic decision model configuration (`[decision_model]` in TOML).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecisionModelConfig {
    /// Disabled by default (zero runtime cost when false).
    pub enabled: bool,
    /// Evaluate-only local loopback bind address (default `127.0.0.1:19801`).
    #[serde(deserialize_with = "deserialize_decision_bind")]
    pub bind: Option<SocketAddr>,
    /// Optional Unix Domain Socket path for the evaluate-only semantic decision broker.
    pub unix_socket: Option<PathBuf>,
    /// Optional octal Unix permissions for `unix_socket` (default `"0600"`).
    pub unix_socket_mode: Option<String>,
    /// Optional path for the daemon-owned bootstrap discovery file (`decision-broker.json`).
    pub bootstrap_path: Option<PathBuf>,
    /// True when the operator explicitly pinned `bind` (disables `AddrInUse` fallback to `:0`).
    #[serde(skip)]
    pub bind_explicit: bool,
    /// True when the host explicitly configured `[decision_model]` via TOML/env/CLI/console.
    #[serde(skip)]
    pub host_explicit: bool,
    /// True when the current endpoint was supplied by a remote cloud policy (enforces HTTPS + public IP).
    #[serde(skip)]
    pub from_cloud_endpoint: bool,
    /// Upstream provider adapter: `jev`, `openai_decisions`, `generic_http`, or `openai_compatible`.
    pub provider: String,
    /// Upstream provider HTTP/HTTPS URL.
    pub endpoint: String,
    /// Upstream model identifier (e.g. `jev-latest`).
    pub model: String,
    /// Upstream Bearer API key (kept strictly in daemon memory; NEVER written to `control.json`).
    pub api_key: Option<String>,
    /// Probability threshold at or above which block mode blocks the request (default `0.85`).
    pub block_threshold: f64,
    /// Probability threshold at or above which an advisory log event is emitted (default `0.50`).
    pub log_threshold: f64,
    /// Upstream evaluation timeout in milliseconds (`100..=15000`, default `1500`).
    pub timeout_ms: u64,
    /// Behavior on upstream timeout/error/circuit-open: `open` (default) or `closed`.
    pub fail_mode: String,
    /// When the agent invokes semantic evaluation: `suspicious_miss` (default),
    /// `adjudicate_findings`, or `both`.
    pub trigger_mode: String,
    /// Require the agent's fast local suspicious pre-filter to trigger before calling the daemon.
    pub require_suspicious: bool,
    /// Hook families allowed to call semantic evaluation (subset of [`SEMANTIC_HOOKS`]).
    pub enabled_hooks: Vec<String>,
    /// Optional URI include prefixes/globs; empty means all non-excluded URIs.
    pub uri_allowlist: Vec<String>,
    /// Optional URI exclude prefixes/globs that always bypass semantic evaluation.
    pub uri_excludelist: Vec<String>,
    /// Shared TTL cache duration in seconds (default `60`).
    pub cache_ttl_secs: u64,
    /// Maximum cached evaluation entries (default `256`).
    pub cache_max_entries: usize,
    /// Maximum concurrent in-flight upstream evaluations (default `32`, max `128`).
    pub max_in_flight: usize,
}

impl Default for DecisionModelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: Some(
                DEFAULT_DECISION_BIND
                    .parse()
                    .expect("valid default decision bind"),
            ),
            unix_socket: None,
            unix_socket_mode: None,
            bootstrap_path: None,
            bind_explicit: false,
            host_explicit: false,
            from_cloud_endpoint: false,
            provider: DEFAULT_PROVIDER.into(),
            endpoint: DEFAULT_JEV_ENDPOINT.into(),
            model: DEFAULT_JEV_MODEL.into(),
            api_key: None,
            block_threshold: DEFAULT_BLOCK_THRESHOLD,
            log_threshold: DEFAULT_LOG_THRESHOLD,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            fail_mode: "open".into(),
            trigger_mode: "suspicious_miss".into(),
            require_suspicious: true,
            enabled_hooks: SEMANTIC_HOOKS.iter().map(|s| (*s).to_string()).collect(),
            uri_allowlist: Vec::new(),
            uri_excludelist: Vec::new(),
            cache_ttl_secs: DEFAULT_CACHE_TTL_SECS,
            cache_max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        }
    }
}

impl DecisionModelConfig {
    /// Effective Unix permissions for `unix_socket` (default `0600`).
    pub fn effective_unix_socket_mode(&self) -> Result<u32> {
        match self.unix_socket_mode.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => crate::control::parse_file_mode(raw),
            _ => Ok(0o600),
        }
    }
    /// Returns the normalized `(provider, origin)` pair for origin-bound credential checks
    /// across startup config layering (TOML -> env -> CLI).
    pub fn effective_provider_origin(&self) -> (String, Option<String>) {
        let mut copy = self.clone();
        let _ = copy.normalize_provider_and_endpoint();
        let origin = normalized_origin(&copy.endpoint);
        (copy.provider, origin)
    }

    fn normalize_provider_and_endpoint(&mut self) -> Result<()> {
        self.provider = self.provider.trim().to_ascii_lowercase();
        if self.provider.is_empty() {
            self.provider = DEFAULT_PROVIDER.into();
        }
        if !matches!(
            self.provider.as_str(),
            "jev" | "openai_decisions" | "generic_http" | "openai_compatible"
        ) {
            bail!(
                "invalid decision_model provider {:?}; expected jev, openai_decisions, generic_http, or openai_compatible",
                self.provider
            );
        }

        self.endpoint = self.endpoint.trim().to_string();
        if self.provider == "jev"
            && (self.endpoint.is_empty() || self.endpoint == DEFAULT_OPENAI_DECISIONS_ENDPOINT)
        {
            self.endpoint = DEFAULT_JEV_ENDPOINT.into();
        } else if self.provider == "openai_decisions"
            && (self.endpoint.is_empty() || self.endpoint == DEFAULT_JEV_ENDPOINT)
        {
            self.endpoint = DEFAULT_OPENAI_DECISIONS_ENDPOINT.into();
        }
        Ok(())
    }

    /// Normalize and validate all fields, returning a clear operator error on invalid settings.
    pub fn validate(&mut self) -> Result<()> {
        if let Some(addr) = self.bind
            && !addr.ip().is_loopback()
        {
            bail!(
                "refusing non-loopback decision_model bind address {addr}; loopback address required"
            );
        }
        self.normalize_provider_and_endpoint()?;
        if !self.endpoint.is_empty() {
            let parsed = parse_endpoint_url(&self.endpoint)?;
            if self.from_cloud_endpoint {
                validate_cloud_endpoint_url(&parsed)?;
            }
        } else if self.enabled {
            bail!(
                "decision_model endpoint is required when enabled for provider {:?}",
                self.provider
            );
        }

        self.model = self.model.trim().to_string();
        if self.provider == "jev"
            && (self.model.is_empty() || self.model == DEFAULT_OPENAI_DECISIONS_MODEL)
        {
            self.model = DEFAULT_JEV_MODEL.into();
        } else if self.provider == "openai_decisions"
            && (self.model.is_empty() || self.model == DEFAULT_JEV_MODEL)
        {
            self.model = DEFAULT_OPENAI_DECISIONS_MODEL.into();
        }

        self.api_key = self
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if !self.block_threshold.is_finite()
            || self.block_threshold <= 0.0
            || self.block_threshold > 1.0
        {
            bail!(
                "invalid decision_model block_threshold {}; expected (0.0, 1.0]",
                self.block_threshold
            );
        }
        if !self.log_threshold.is_finite()
            || self.log_threshold < 0.0
            || self.log_threshold > self.block_threshold
        {
            bail!(
                "invalid decision_model log_threshold {}; expected [0.0, block_threshold ({})]",
                self.log_threshold,
                self.block_threshold
            );
        }
        if self.timeout_ms < MIN_TIMEOUT_MS || self.timeout_ms > MAX_TIMEOUT_MS {
            bail!(
                "invalid decision_model timeout_ms {}; expected {}..={}",
                self.timeout_ms,
                MIN_TIMEOUT_MS,
                MAX_TIMEOUT_MS
            );
        }

        self.fail_mode = self.fail_mode.trim().to_ascii_lowercase();
        if !matches!(self.fail_mode.as_str(), "open" | "closed") {
            bail!(
                "invalid decision_model fail_mode {:?}; expected open or closed",
                self.fail_mode
            );
        }

        self.trigger_mode = self.trigger_mode.trim().to_ascii_lowercase();
        if !matches!(
            self.trigger_mode.as_str(),
            "suspicious_miss" | "adjudicate_findings" | "both"
        ) {
            bail!(
                "invalid decision_model trigger_mode {:?}; expected suspicious_miss, adjudicate_findings, or both",
                self.trigger_mode
            );
        }

        self.enabled_hooks = normalize_hooks(&self.enabled_hooks)?;
        self.uri_allowlist = normalize_patterns(&self.uri_allowlist, "uri_allowlist")?;
        self.uri_excludelist = normalize_patterns(&self.uri_excludelist, "uri_excludelist")?;
        if self.cache_ttl_secs > MAX_CACHE_TTL_SECS {
            bail!(
                "invalid decision_model cache_ttl_secs {}; expected 0..={}",
                self.cache_ttl_secs,
                MAX_CACHE_TTL_SECS
            );
        }
        if self.cache_max_entries == 0 {
            self.cache_max_entries = DEFAULT_CACHE_MAX_ENTRIES;
        }
        if self.cache_max_entries > MAX_CACHE_MAX_ENTRIES {
            bail!(
                "invalid decision_model cache_max_entries {}; expected 1..={}",
                self.cache_max_entries,
                MAX_CACHE_MAX_ENTRIES
            );
        }
        if self.max_in_flight == 0 {
            self.max_in_flight = DEFAULT_MAX_IN_FLIGHT;
        }
        if self.max_in_flight > MAX_MAX_IN_FLIGHT {
            bail!(
                "invalid decision_model max_in_flight {}; expected 1..={}",
                self.max_in_flight,
                MAX_MAX_IN_FLIGHT
            );
        }
        let _ = self.effective_unix_socket_mode()?;
        Ok(())
    }

    /// Mask upstream credentials before returning configuration over the admin console API.
    pub fn masked_view(&self) -> DecisionModelView {
        DecisionModelView {
            enabled: self.enabled,
            provider: self.provider.clone(),
            endpoint: sanitize_endpoint_for_display(&self.endpoint),
            model: self.model.clone(),
            api_key_configured: self.api_key.as_deref().is_some_and(|s| !s.is_empty()),
            block_threshold: self.block_threshold,
            log_threshold: self.log_threshold,
            timeout_ms: self.timeout_ms,
            fail_mode: self.fail_mode.clone(),
            trigger_mode: self.trigger_mode.clone(),
            require_suspicious: self.require_suspicious,
            enabled_hooks: self.enabled_hooks.clone(),
            uri_allowlist: self.uri_allowlist.clone(),
            uri_excludelist: self.uri_excludelist.clone(),
            cache_ttl_secs: self.cache_ttl_secs,
            cache_max_entries: self.cache_max_entries,
        }
    }
}

fn normalize_hooks(raw: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for item in raw {
        let h = item.trim().to_ascii_lowercase();
        if h.is_empty() {
            continue;
        }
        if h == "*" {
            return Ok(SEMANTIC_HOOKS.iter().map(|s| (*s).to_string()).collect());
        }
        if !SEMANTIC_HOOKS.contains(&h.as_str()) {
            bail!("unsupported decision_model hook {:?}", item);
        }
        if !out.contains(&h) {
            out.push(h);
        }
    }
    Ok(out)
}

fn normalize_patterns(raw: &[String], field: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for item in raw {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if s.len() > 256 {
            bail!("decision_model {field} entry exceeds 256 bytes");
        }
        if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
            bail!("decision_model {field} entry contains control characters");
        }
        if !out.iter().any(|existing| existing == s) {
            out.push(s.to_string());
        }
        if out.len() > 128 {
            bail!("decision_model {field} exceeds 128 entries");
        }
    }
    Ok(out)
}

/// Non-secret agent projection written into `control.json` when semantic probing is
/// explicitly configured (enabled or explicitly disabled).
///
/// Contains the daemon's local evaluate-only transport metadata (`endpoint` and/or
/// `unix_socket`) and dedicated evaluate-only `decision_token`. NEVER contains the
/// upstream provider URL, upstream API key, or admin console token.
/// Non-secret policy projection written into `control.json` for local Java agents.
///
/// Transport addresses (`endpoint`, `unix_socket`) and the broker's secret authentication
/// `token` live exclusively in the restricted `decision-broker.json` bootstrap file so they
/// never spill into world-readable `control.json` or `control.json.bak`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentDecisionControl {
    pub enabled: bool,
    pub block_threshold: f64,
    pub log_threshold: f64,
    pub timeout_ms: u64,
    pub fail_mode: String,
    pub trigger_mode: String,
    pub require_suspicious: bool,
    pub enabled_hooks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uri_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uri_excludelist: Vec<String>,
}

impl AgentDecisionControl {
    /// Explicit disabled projection written when an operator or cloud policy disables
    /// semantic probing, sets `enabled_hooks: []`, or disables all local listeners,
    /// preventing agents from falling back to startup JVM broker overrides.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            block_threshold: DEFAULT_BLOCK_THRESHOLD,
            log_threshold: DEFAULT_LOG_THRESHOLD,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            fail_mode: "open".into(),
            trigger_mode: "suspicious_miss".into(),
            require_suspicious: true,
            enabled_hooks: Vec::new(),
            uri_allowlist: Vec::new(),
            uri_excludelist: Vec::new(),
        }
    }
}

/// Dedicated daemon-owned bootstrap discovery file (`decision-broker.json`) separating
/// immutable local broker transport & authentication metadata from mutable detection policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrokerBootstrapDocument {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<String>,
    pub token: String,
    pub daemon_uid: u32,
    pub daemon_pid: u32,
}

/// Cleanup guard for `decision-broker.json` written on daemon startup.
pub struct BootstrapFileCleanup {
    path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl BootstrapFileCleanup {
    pub fn remove_if_owned(self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = std::fs::symlink_metadata(&self.path)
                && meta.dev() == self.dev
                && meta.ino() == self.ino
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Atomically write the daemon-owned broker bootstrap file with restricted secret permissions
/// (never world-readable, never group/world-writable: `mode & 0o640 | 0o600`).
pub fn write_bootstrap_file(
    path: &Path,
    mode: u32,
    doc: &BrokerBootstrapDocument,
) -> Result<BootstrapFileCleanup> {
    let secret_mode = (mode & 0o640) | 0o600;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "creating parent directory for decision broker bootstrap file {}",
                path.display()
            )
        })?;
    }
    let json = serde_json::to_string_pretty(doc)?;
    atomic_write_file(path, json.as_bytes(), secret_mode)
        .with_context(|| format!("writing decision broker bootstrap file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path)?;
        Ok(BootstrapFileCleanup {
            path: path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    Ok(BootstrapFileCleanup {
        path: path.to_path_buf(),
    })
}

/// Masked view returned by `GET /api/decision/config` and `POST /api/decision/config`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionModelView {
    pub enabled: bool,
    pub provider: String,
    pub endpoint: String,
    pub model: String,
    pub api_key_configured: bool,
    pub block_threshold: f64,
    pub log_threshold: f64,
    pub timeout_ms: u64,
    pub fail_mode: String,
    pub trigger_mode: String,
    pub require_suspicious: bool,
    pub enabled_hooks: Vec<String>,
    pub uri_allowlist: Vec<String>,
    pub uri_excludelist: Vec<String>,
    pub cache_ttl_secs: u64,
    pub cache_max_entries: usize,
}

/// Partial update payload accepted by `POST /api/decision/config` and cloud policy config.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DecisionModelPatch {
    pub enabled: Option<bool>,
    pub provider: Option<String>,
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub api_key: Option<String>,
    #[serde(default)]
    pub clear_api_key: bool,
    pub block_threshold: Option<f64>,
    pub log_threshold: Option<f64>,
    pub timeout_ms: Option<u64>,
    pub fail_mode: Option<String>,
    pub trigger_mode: Option<String>,
    pub require_suspicious: Option<bool>,
    pub enabled_hooks: Option<Vec<String>>,
    pub uri_allowlist: Option<Vec<String>>,
    pub uri_excludelist: Option<Vec<String>>,
    pub cache_ttl_secs: Option<u64>,
    pub cache_max_entries: Option<usize>,
}

/// Lightweight preceding-sink summary on the same HTTP request (no raw PII or operands).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestBreadcrumb {
    #[serde(default)]
    pub seq: u32,
    #[serde(default)]
    pub hook: String,
    #[serde(default)]
    pub operation: String,
    #[serde(default)]
    pub verdict: String,
    #[serde(default = "default_repeat_count")]
    pub repeat_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<String>,
}

fn default_repeat_count() -> u32 {
    1
}

/// Frozen local request payload sent by the Java agent to `POST /api/decision/evaluate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionEvaluateRequest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub hook: String,
    #[serde(default)]
    pub operation: String,
    #[serde(default = "default_phase")]
    pub phase: String,
    #[serde(default)]
    pub sink_payload: String,
    #[serde(default)]
    pub suspicious_signals: Vec<String>,
    #[serde(default)]
    pub request: Option<DecisionRequestContext>,
    #[serde(default)]
    pub call_stack: Vec<String>,
    #[serde(default)]
    pub deterministic_finding: Option<DeterministicFindingContext>,
    /// Bounded preceding-sink breadcrumbs on the same HTTP request (included in prompt & cache key).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_chain: Vec<RequestBreadcrumb>,
}

/// Async non-blocking observation request sent to `POST /api/decision/observe` when the hook cannot
/// block (monitor mode or advisory-only scope). Correlation metadata (`observation_id`,
/// `observed_at`, `request_seq`) stays outside the scoring cache key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionObserveRequest {
    #[serde(flatten)]
    pub eval: DecisionEvaluateRequest,
    #[serde(default)]
    pub observation_id: String,
    #[serde(default)]
    pub observed_at: String,
    #[serde(default)]
    pub request_seq: u32,
}

/// Encrypted acknowledgement returned by `POST /api/decision/observe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionObserveAck {
    pub schema_version: u32,
    pub accepted: bool,
    pub observation_id: String,
    pub reason: String,
}

/// Daemon event publication sink used by completed async observations (WAL-before-store-before-notify).
#[derive(Clone)]
pub struct ObserveEventSink {
    pub hostname: String,
    pub outbox: Arc<Outbox>,
    pub store: Arc<EventStore>,
    pub wal_notify: Arc<tokio::sync::Notify>,
    pub next_seq: Arc<AtomicU64>,
}

struct ObserveJob {
    req: DecisionObserveRequest,
    enqueued_at: Instant,
    admitted_generation: u64,
}

fn default_schema_version() -> u32 {
    DECISION_SCHEMA_VERSION
}

fn default_phase() -> String {
    "suspicious_miss".into()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DecisionRequestContext {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub uri: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub remote_addr: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub parameters: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeterministicFindingContext {
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub severity: String,
}

/// Frozen local response payload returned by `POST /api/decision/evaluate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionEvaluateResponse {
    pub schema_version: u32,
    pub probability: f64,
    pub decision: String,
    pub provider: String,
    pub model: String,
    pub latency_ms: u64,
    pub cached: bool,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Snapshot of decision broker Prometheus metrics.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DecisionMetricsSnapshot {
    pub enabled: bool,
    pub requests_total: u64,
    pub cache_hits_total: u64,
    pub blocks_total: u64,
    pub logs_total: u64,
    pub allows_total: u64,
    pub errors_total: u64,
    pub circuit_open_total: u64,
    pub overloaded_total: u64,
    pub observe_admitted_total: u64,
    pub observe_dropped_full_total: u64,
    pub observe_expired_total: u64,
    pub observe_stale_total: u64,
    pub observe_completed_total: u64,
    pub observe_persist_errors_total: u64,
    pub observe_dropped_shutdown_total: u64,
}

#[derive(Default)]
struct DecisionMetrics {
    requests_total: AtomicU64,
    cache_hits_total: AtomicU64,
    blocks_total: AtomicU64,
    logs_total: AtomicU64,
    allows_total: AtomicU64,
    errors_total: AtomicU64,
    circuit_open_total: AtomicU64,
    overloaded_total: AtomicU64,
    observe_admitted_total: AtomicU64,
    observe_dropped_full_total: AtomicU64,
    observe_expired_total: AtomicU64,
    observe_stale_total: AtomicU64,
    observe_completed_total: AtomicU64,
    observe_persist_errors_total: AtomicU64,
    observe_dropped_shutdown_total: AtomicU64,
}

#[derive(Debug, Clone)]
struct ChallengeEntry {
    client_nonce: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    probability: f64,
    provider: String,
    model: String,
    expires_at: Instant,
    inserted_at: Instant,
}

fn sanitize_endpoint_for_display(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Ok(mut url) = Url::parse(trimmed) else {
        return String::new();
    };
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none_or(str::is_empty) {
        return String::new();
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

fn parse_endpoint_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| anyhow!("invalid decision_model endpoint URL"))?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("invalid decision_model endpoint: expected http:// or https:// URL");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("invalid decision_model endpoint: embedded URL credentials are not allowed");
    }
    if url.query().is_some() || raw.contains('?') || url.fragment().is_some() || raw.contains('#') {
        bail!("invalid decision_model endpoint: query parameters and fragments are not allowed");
    }
    if url.host_str().is_none_or(str::is_empty) {
        bail!("invalid decision_model endpoint: host is required");
    }
    Ok(url)
}

fn normalized_origin(raw: &str) -> Option<String> {
    let url = parse_endpoint_url(raw).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    let port = url.port_or_known_default()?;
    Some(format!("{}://{}:{}", url.scheme(), host, port))
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
    {
        return false;
    }
    let o = v4.octets();
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (Shared Address Space / CGNAT)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // 240.0.0.0/4 (reserved)
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let seg = v6.segments();
    // Only globally routable unicast (2000::/3), excluding documentation (2001:db8::/32),
    // Teredo (2001::/32), benchmarking (2001:2::/48), and ORCHID (2001:10::/28, 2001:20::/28).
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    if seg[0] == 0x2001
        && (seg[1] == 0x0db8
            || seg[1] == 0x0000
            || (seg[1] == 0x0002 && seg[2] == 0x0000)
            || (seg[1] & 0xfff0) == 0x0010
            || (seg[1] & 0xfff0) == 0x0020)
    {
        return false;
    }
    true
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn validate_cloud_endpoint_url(url: &Url) -> Result<()> {
    if url.scheme() != "https" {
        bail!(
            "cloud decision_model endpoint must use https:// (configure local http:// scorers directly on the host daemon)"
        );
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("cloud decision_model endpoint cannot contain query parameters or fragments");
    }
    let host_raw = url
        .host_str()
        .ok_or_else(|| anyhow!("cloud decision_model endpoint missing host"))?;
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localdomain")
        || host.ends_with(".home.arpa")
    {
        bail!("refusing cloud decision_model endpoint with local/internal host");
    }
    let ip_candidate = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>()
        && !is_public_ip(ip)
    {
        bail!("refusing cloud decision_model endpoint targeting non-public IP");
    }
    Ok(())
}

/// Custom DNS resolver for cloud-supplied endpoints: validates every resolved IP
/// address is globally routable right before connection, eliminating DNS-rebinding TOCTOU.
struct PublicIpResolver;

impl reqwest::dns::Resolve for PublicIpResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no DNS addresses resolved for {host}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let mut public_addrs = Vec::with_capacity(addrs.len());
            for addr in addrs {
                if !is_public_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing cloud decision_model connection to non-public IP resolved for {host}"
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                public_addrs.push(addr);
            }
            let iter: reqwest::dns::Addrs = Box::new(public_addrs.into_iter());
            Ok(iter)
        })
    }
}

#[derive(Debug, Default)]
struct CircuitState {
    consecutive_errors: u32,
    open_until: Option<Instant>,
    next_probe_token: u64,
    active_probe_token: Option<u64>,
}

struct ProbeGuard<'a> {
    broker: &'a DecisionBroker,
    generation: u64,
    probe_token: Option<u64>,
    active: bool,
}

impl<'a> ProbeGuard<'a> {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if self.active
            && let Some(tok) = self.probe_token
            && self.broker.config_generation.load(Ordering::Acquire) == self.generation
        {
            let mut cb = self.broker.circuit.lock().expect("decision circuit lock");
            if cb.active_probe_token == Some(tok) {
                cb.active_probe_token = None;
            }
        }
    }
}

#[derive(Debug, Clone)]
struct BrokerConfigState {
    /// Host-local baseline configuration (startup TOML/env/CLI + local console patches).
    /// Cloud overlays are NEVER copied into `host_baseline`, so local edits never make a
    /// cloud-selected endpoint permanent and key updates stay bound to the host baseline origin.
    host_baseline: DecisionModelConfig,
    /// True when the host explicitly configured `[decision_model]` (via TOML, env, CLI, or local
    /// console), even with `enabled = false`. Preserved across cloud apply and withdrawal.
    host_explicit: bool,
    /// Independent cloud policy overlay (`Some(patch)` while cloud supplies `config.decision_model`,
    /// `None` when absent or withdrawn).
    cloud_overlay: Option<DecisionModelPatch>,
}

/// Derive the effective runtime configuration deterministically from the independent
/// `host_baseline` and optional `cloud_overlay`.
fn derive_effective_config(
    host_baseline: &DecisionModelConfig,
    cloud_overlay: Option<&DecisionModelPatch>,
) -> Result<DecisionModelConfig> {
    let mut effective = host_baseline.clone();
    effective.from_cloud_endpoint = false;
    if let Some(overlay) = cloud_overlay {
        let (base_provider, base_origin) = host_baseline.effective_provider_origin();
        apply_patch(
            &mut effective,
            overlay.clone(),
            &base_provider,
            base_origin.as_deref(),
            host_baseline.api_key.as_deref(),
            true,
        )?;
    }
    effective.validate()?;
    Ok(effective)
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

enum CircuitAdmission<'a> {
    Admitted(ProbeGuard<'a>),
    CircuitOpen,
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
    circuit: Mutex<CircuitState>,
    /// Single-use challenge table (`server_nonce -> client_nonce + expiry`) preventing replay.
    challenges: Mutex<HashMap<String, ChallengeEntry>>,
    /// Non-blocking bounded concurrency semaphore capping total concurrent upstream evaluations.
    in_flight_limit: RwLock<Arc<Semaphore>>,
    /// Dedicated race-free semaphore capping concurrent async observations at `max_in_flight / 2`
    /// so synchronous enforcement always retains at least `ceil(max_in_flight / 2)` permits
    /// (at `max_in_flight == 1`, observations get 0 permits and never starve sync enforcement).
    observe_in_flight_limit: RwLock<Arc<Semaphore>>,
    /// Serializes async observation WAL publication + generation check off the Tokio async pool.
    observe_publish_lock: Arc<tokio::sync::Mutex<()>>,
    /// Bounded volatile queue sender for non-blocking `POST /api/decision/observe` jobs.
    observe_tx: Mutex<Option<tokio::sync::mpsc::Sender<ObserveJob>>>,
    /// Fixed background worker tasks draining `observe_tx` into WAL -> EventStore -> wal_notify.
    observe_workers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Approximate count of admitted async observations not yet finished (for shutdown drop accounting).
    observe_in_queue: AtomicU64,
    /// Lock-free counters exported via `/metrics` and `/api/decision/config`.
    metrics: DecisionMetrics,
}

impl DecisionBroker {
    /// Create a new broker from validated daemon startup configuration.
    pub fn new(mut cfg: DecisionModelConfig) -> Result<Self> {
        cfg.validate()?;
        let max_in_flight = cfg.max_in_flight;
        let observe_limit = max_in_flight / 2;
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
            circuit: Mutex::new(CircuitState::default()),
            challenges: Mutex::new(HashMap::new()),
            in_flight_limit: RwLock::new(Arc::new(Semaphore::new(max_in_flight))),
            observe_in_flight_limit: RwLock::new(Arc::new(Semaphore::new(observe_limit))),
            observe_publish_lock: Arc::new(tokio::sync::Mutex::new(())),
            observe_tx: Mutex::new(None),
            observe_workers: Mutex::new(Vec::new()),
            observe_in_queue: AtomicU64::new(0),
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
                *self
                    .observe_in_flight_limit
                    .write()
                    .expect("observe_in_flight lock") = Arc::new(Semaphore::new(next_limit / 2));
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
        let mut cb = self.circuit.lock().expect("decision circuit lock");
        cb.consecutive_errors = 0;
        cb.open_until = None;
        cb.active_probe_token = None;
    }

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
            let mut tx_guard = self.observe_tx.lock().expect("observe tx lock");
            *tx_guard = Some(tx);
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
        let mut workers_guard = self.observe_workers.lock().expect("observe workers lock");
        *workers_guard = handles;
    }

    /// Stop accepting new async observations and drain queued/in-flight jobs up to
    /// [`OBSERVE_SHUTDOWN_DRAIN_TIMEOUT`] before returning so completed findings reach WAL prior
    /// to shipper shutdown. Any workers still running when the deadline elapses are explicitly
    /// aborted and joined so zero detached tasks can append to WAL after shipper final flush starts.
    pub async fn shutdown_observe_queue(&self) {
        // Drop sender first so workers observe channel closure after draining queued items.
        {
            let mut tx_guard = self.observe_tx.lock().expect("observe tx lock");
            tx_guard.take();
        }
        let mut handles = {
            let mut workers_guard = self.observe_workers.lock().expect("observe workers lock");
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
            let remaining_jobs = self.observe_in_queue.swap(0, Ordering::AcqRel);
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

        let tx_opt = self.observe_tx.lock().expect("observe tx lock").clone();
        let Some(tx) = tx_opt else {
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
        };
        match tx.try_send(job) {
            Ok(()) => {
                self.observe_in_queue.fetch_add(1, Ordering::AcqRel);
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
        let _dec = QueueDecrement(&self.observe_in_queue);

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
        };
        // Serialize publication + final generation check, and offload blocking WAL fsync onto
        // Tokio's blocking pool so async broker handlers (/challenge, /evaluate) are never stalled.
        let _pub_guard = self.observe_publish_lock.lock().await;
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

    /// Evaluate a single runtime hook context against the configured upstream provider.
    pub async fn evaluate(&self, req: DecisionEvaluateRequest) -> DecisionEvaluateResponse {
        self.evaluate_with_options(req, None, false).await
    }

    async fn evaluate_with_options(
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

        let mut probe_guard =
            match self.try_acquire_circuit_with_mode(generation, reserve_sync_capacity) {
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
            let obs_sem = self
                .observe_in_flight_limit
                .read()
                .expect("observe_in_flight lock")
                .clone();
            match obs_sem.try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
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
                let probe_token = probe_guard.probe_token;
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
                    self.record_upstream_success(generation, probe_token);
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
                let probe_token = probe_guard.probe_token;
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
                    self.record_upstream_failure(generation, probe_token);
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
        self.try_acquire_circuit_with_mode(generation, false)
    }

    fn try_acquire_circuit_with_mode(
        &self,
        generation: u64,
        is_observe: bool,
    ) -> CircuitAdmission<'_> {
        let mut cb = self.circuit.lock().expect("decision circuit lock");
        if self.config_generation.load(Ordering::Acquire) != generation {
            return CircuitAdmission::ConfigChanged;
        }
        if let Some(until) = cb.open_until {
            if Instant::now() < until {
                return CircuitAdmission::CircuitOpen;
            }
            // Observations respect an open/half-open circuit without stealing the sync probe slot.
            if is_observe || cb.active_probe_token.is_some() {
                return CircuitAdmission::CircuitOpen;
            }
            cb.next_probe_token = cb.next_probe_token.wrapping_add(1).max(1);
            let tok = cb.next_probe_token;
            cb.active_probe_token = Some(tok);
            return CircuitAdmission::Admitted(ProbeGuard {
                broker: self,
                generation,
                probe_token: Some(tok),
                active: true,
            });
        }
        CircuitAdmission::Admitted(ProbeGuard {
            broker: self,
            generation,
            probe_token: None,
            active: true,
        })
    }

    /// Issue a fresh single-use server challenge bound to `client_nonce`.
    fn issue_challenge(&self, client_nonce: &str) -> Result<String, StatusCode> {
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
    fn consume_challenge(&self, server_nonce: &str, client_nonce: &str) -> bool {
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

    fn record_upstream_success(&self, generation: u64, probe_token: Option<u64>) {
        let mut cb = self.circuit.lock().expect("decision circuit lock");
        if self.config_generation.load(Ordering::Acquire) != generation {
            return;
        }
        if (cb.active_probe_token.is_some() || cb.open_until.is_some())
            && (probe_token.is_none() || cb.active_probe_token != probe_token)
        {
            return;
        }
        cb.consecutive_errors = 0;
        cb.open_until = None;
        cb.active_probe_token = None;
    }

    fn record_upstream_failure(&self, generation: u64, probe_token: Option<u64>) {
        let mut cb = self.circuit.lock().expect("decision circuit lock");
        if self.config_generation.load(Ordering::Acquire) != generation {
            return;
        }
        if let Some(tok) = probe_token {
            if cb.active_probe_token != Some(tok) {
                return;
            }
            cb.active_probe_token = None;
            cb.consecutive_errors = cb.consecutive_errors.saturating_add(1);
            cb.open_until = Some(Instant::now() + CIRCUIT_BREAKER_COOLDOWN);
            tracing::warn!(
                cooldown_secs = CIRCUIT_BREAKER_COOLDOWN.as_secs(),
                half_open_probe = true,
                "re-opening semantic decision model circuit breaker after failed half-open probe"
            );
            return;
        }
        // Closed-state failure: do not interfere with an already open or half-open breaker.
        if cb.open_until.is_some() || cb.active_probe_token.is_some() {
            return;
        }
        cb.consecutive_errors = cb.consecutive_errors.saturating_add(1);
        if cb.consecutive_errors >= CIRCUIT_BREAKER_THRESHOLD {
            cb.open_until = Some(Instant::now() + CIRCUIT_BREAKER_COOLDOWN);
            tracing::warn!(
                cooldown_secs = CIRCUIT_BREAKER_COOLDOWN.as_secs(),
                half_open_probe = false,
                "opening semantic decision model circuit breaker after consecutive upstream failures"
            );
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

/// Bind the dedicated evaluate-only loopback TCP listener.
///
/// Unless `bind_explicit` is true (operator explicitly pinned `--decision-bind` or
/// `OHMYRASP_DECISION_MODEL_BIND`), an `AddrInUse` error on the default port
/// (`127.0.0.1:19801`) falls back cleanly to an ephemeral loopback port (`127.0.0.1:0`)
/// so multiple daemon instances can coexist on one host.
pub async fn bind_evaluate_listener(
    addr: SocketAddr,
    bind_explicit: bool,
) -> Result<(TcpListener, SocketAddr)> {
    if !addr.ip().is_loopback() {
        bail!("refusing to bind decision broker on non-loopback address {addr}; loopback required");
    }
    match TcpListener::bind(addr).await {
        Ok(listener) => {
            let local = listener.local_addr()?;
            Ok((listener, local))
        }
        Err(err)
            if err.kind() == std::io::ErrorKind::AddrInUse
                && !bind_explicit
                && addr.ip().is_loopback() =>
        {
            let fallback = SocketAddr::new(addr.ip(), 0);
            let listener = TcpListener::bind(fallback)
                .await
                .with_context(|| format!("binding fallback decision listener on {fallback}"))?;
            let local = listener.local_addr()?;
            tracing::info!(
                requested = %addr,
                actual = %local,
                "default decision broker port in use; bound ephemeral loopback port"
            );
            Ok((listener, local))
        }
        Err(err) => Err(err).with_context(|| format!("binding decision broker listener on {addr}")),
    }
}

/// Dedicated evaluate-only `axum::Router` for local Java agents.
///
/// Only exposes `GET /healthz`, `POST /api/decision/challenge`, `POST /api/decision/evaluate`,
/// and `POST /api/decision/observe` (capped at 64 KiB and gated by an authenticated zero-body
/// handshake + per-exchange `hmac-ctr-v2` Encrypt-then-MAC with single-use replay rejection).
/// NEVER exposes admin control, settings, or event read routes.
pub fn evaluate_router(broker: Arc<DecisionBroker>) -> Router {
    Router::new()
        .route("/healthz", get(evaluate_healthz))
        .route("/api/decision/challenge", post(challenge_handler))
        .route("/api/decision/evaluate", post(evaluate_handler))
        .route("/api/decision/observe", post(observe_handler))
        .layer(DefaultBodyLimit::max(MAX_EVALUATE_BODY_BYTES))
        .with_state(broker)
}

async fn evaluate_healthz() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "ohmyrasp-decision-broker" }))
}

/// Evaluate daemon-side URI exclude/allowlists with exact parity to `SemanticConfig.matchesUriPattern`.
pub fn uri_permitted(cfg: &DecisionModelConfig, uri: &str) -> bool {
    if cfg.uri_excludelist.is_empty() && cfg.uri_allowlist.is_empty() {
        return true;
    }
    for pat in &cfg.uri_excludelist {
        if matches_uri_pattern(pat, uri) {
            return false;
        }
    }
    if cfg.uri_allowlist.is_empty() {
        return true;
    }
    if uri.is_empty() {
        return false;
    }
    cfg.uri_allowlist
        .iter()
        .any(|pat| matches_uri_pattern(pat, uri))
}

fn matches_uri_pattern(pattern: &str, uri: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    let Some(star) = pattern.find('*') else {
        return pattern == uri;
    };
    if star == pattern.len() - 1 {
        return uri.starts_with(&pattern[..star]);
    }
    if star == 0 && !pattern[1..].contains('*') {
        return uri.ends_with(&pattern[1..]);
    }
    let p = pattern.as_bytes();
    let u = uri.as_bytes();
    let (mut pi, mut ui) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while ui < u.len() {
        if pi < p.len() && p[pi] == u[ui] {
            pi += 1;
            ui += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ui;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ui = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Derive per-exchange 256-bit request encryption, response encryption, and MAC keys from the
/// shared broker secret and both fresh handshake nonces.
pub fn derive_exchange_keys(
    token: &str,
    client_nonce: &str,
    server_nonce: &str,
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let enc_req = hmac_sha256(
        token.as_bytes(),
        format!("ohmyrasp-enc-req-v2\n{client_nonce}\n{server_nonce}").as_bytes(),
    );
    let enc_res = hmac_sha256(
        token.as_bytes(),
        format!("ohmyrasp-enc-res-v2\n{client_nonce}\n{server_nonce}").as_bytes(),
    );
    let mac_key = hmac_sha256(
        token.as_bytes(),
        format!("ohmyrasp-mac-v2\n{client_nonce}\n{server_nonce}").as_bytes(),
    );
    (enc_req, enc_res, mac_key)
}

/// Compute authenticated client-hello proof checked BEFORE allocating challenge replay state.
pub fn compute_hello_proof(token: &str, client_nonce: &str, timestamp_secs: i64) -> String {
    let msg = format!("ohmyrasp-hello-v2\n{client_nonce}\n{timestamp_secs}");
    hmac_sha256_hex(token.as_bytes(), msg.as_bytes())
}

/// Compute server handshake proof authenticating the local daemon and its signed capability list
/// BEFORE the JVM encrypts or transmits any request context bytes.
pub fn compute_challenge_proof(
    token: &str,
    client_nonce: &str,
    server_nonce: &str,
    capabilities: &str,
) -> String {
    let msg = format!("ohmyrasp-challenge-v2\n{client_nonce}\n{server_nonce}\n{capabilities}");
    hmac_sha256_hex(token.as_bytes(), msg.as_bytes())
}

/// Compute Encrypt-then-MAC proof over `(path, client_nonce, server_nonce, sha256(ciphertext))`.
pub fn compute_request_proof(
    mac_key: &[u8; 32],
    path: &str,
    client_nonce: &str,
    server_nonce: &str,
    ciphertext: &[u8],
) -> String {
    let body_hash = sha256_hex(ciphertext);
    let msg = format!("req\n{path}\n{client_nonce}\n{server_nonce}\n{body_hash}");
    hmac_sha256_hex(mac_key, msg.as_bytes())
}

/// Compute Encrypt-then-MAC proof over `(status, path, client_nonce, server_nonce, sha256(ciphertext))`.
pub fn compute_response_proof(
    mac_key: &[u8; 32],
    status_code: u16,
    path: &str,
    client_nonce: &str,
    server_nonce: &str,
    ciphertext: &[u8],
) -> String {
    let body_hash = sha256_hex(ciphertext);
    let msg = format!("res\n{status_code}\n{path}\n{client_nonce}\n{server_nonce}\n{body_hash}");
    hmac_sha256_hex(mac_key, msg.as_bytes())
}

fn single_nonce_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut iter = headers.get_all(name).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    let val = first.to_str().ok()?.trim();
    if val.len() < 16 || val.len() > 128 || !val.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(val)
}

fn single_header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut iter = headers.get_all(name).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    let val = first.to_str().ok()?.trim();
    if val.is_empty() || val.len() > 64 {
        return None;
    }
    Some(val)
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn challenge_handler(
    State(broker): State<Arc<DecisionBroker>>,
    headers: HeaderMap,
) -> Response {
    let Some(client_nonce) = single_nonce_header(&headers, HEADER_CLIENT_NONCE) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing or invalid X-OhMyRasp-Client-Nonce" })),
        )
            .into_response();
    };
    let Some(ts_raw) = single_header_str(&headers, HEADER_TIMESTAMP) else {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                WWW_AUTHENTICATE,
                "HMAC-SHA256 realm=\"ohmyrasp-decision-broker\"",
            )],
            Json(json!({ "error": "unauthorized: client hello authentication required" })),
        )
            .into_response();
    };
    let Ok(ts_secs) = ts_raw.parse::<i64>() else {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                WWW_AUTHENTICATE,
                "HMAC-SHA256 realm=\"ohmyrasp-decision-broker\"",
            )],
            Json(json!({ "error": "unauthorized: invalid hello timestamp" })),
        )
            .into_response();
    };
    let now_secs = now_unix_secs();
    if (now_secs - ts_secs).abs() > HELLO_TIMESTAMP_SKEW_SECS {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                WWW_AUTHENTICATE,
                "HMAC-SHA256 realm=\"ohmyrasp-decision-broker\"",
            )],
            Json(json!({ "error": "unauthorized: stale client hello timestamp" })),
        )
            .into_response();
    }
    let Some(client_proof) = single_nonce_header(&headers, HEADER_CLIENT_PROOF) else {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                WWW_AUTHENTICATE,
                "HMAC-SHA256 realm=\"ohmyrasp-decision-broker\"",
            )],
            Json(json!({ "error": "unauthorized: client hello proof required" })),
        )
            .into_response();
    };
    let expected_hello = compute_hello_proof(broker.evaluate_token(), client_nonce, ts_secs);
    if !constant_time_eq(client_proof.as_bytes(), expected_hello.as_bytes()) {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                WWW_AUTHENTICATE,
                "HMAC-SHA256 realm=\"ohmyrasp-decision-broker\"",
            )],
            Json(json!({ "error": "unauthorized: invalid client hello proof" })),
        )
            .into_response();
    }
    // Client is authenticated before allocating any replay state in the bounded challenge table.
    let server_nonce = match broker.issue_challenge(client_nonce) {
        Ok(n) => n,
        Err(status) => {
            return (
                status,
                Json(json!({ "error": "decision challenge queue unavailable" })),
            )
                .into_response();
        }
    };
    let proof = compute_challenge_proof(
        broker.evaluate_token(),
        client_nonce,
        &server_nonce,
        BROKER_CAPABILITIES,
    );
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    if let Ok(val) = HeaderValue::from_str(&server_nonce) {
        resp_headers.insert(HEADER_SERVER_NONCE_OUT, val);
    }
    if let Ok(val) = HeaderValue::from_str(&proof) {
        resp_headers.insert(HEADER_SERVER_PROOF_OUT, val);
    }
    resp_headers.insert(
        HEADER_CAPABILITIES_OUT,
        HeaderValue::from_static(BROKER_CAPABILITIES),
    );
    (StatusCode::OK, resp_headers, Bytes::new()).into_response()
}

async fn evaluate_handler(
    State(broker): State<Arc<DecisionBroker>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let expected_token = broker.evaluate_token();
    let enc = single_header_str(&headers, HEADER_ENC);
    let client_nonce = single_nonce_header(&headers, HEADER_CLIENT_NONCE);
    let server_nonce = single_nonce_header(&headers, HEADER_SERVER_NONCE);
    let req_proof = single_nonce_header(&headers, HEADER_REQUEST_PROOF);
    let (Some(PROTOCOL_ENC_V2), Some(cn), Some(sn), Some(rp)) =
        (enc, client_nonce, server_nonce, req_proof)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                WWW_AUTHENTICATE,
                "HMAC-SHA256 realm=\"ohmyrasp-decision-broker\"",
            )],
            Json(json!({ "error": "unauthorized: encrypted handshake challenge proofs required" })),
        )
            .into_response();
    };
    let (enc_req_key, enc_res_key, mac_key) = derive_exchange_keys(expected_token, cn, sn);
    // Encrypt-then-MAC: verify MAC over ciphertext BEFORE decrypting and atomically consume the
    // single-use server_nonce so unauthenticated callers cannot burn nonces and replays fail.
    let expected_proof = compute_request_proof(&mac_key, "/api/decision/evaluate", cn, sn, &body);
    if !constant_time_eq(rp.as_bytes(), expected_proof.as_bytes())
        || !broker.consume_challenge(sn, cn)
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                WWW_AUTHENTICATE,
                "HMAC-SHA256 realm=\"ohmyrasp-decision-broker\"",
            )],
            Json(json!({ "error": "unauthorized: invalid or replayed decision challenge proof" })),
        )
            .into_response();
    }
    let plain_body = hmac_ctr_xor(&enc_req_key, &body);
    let req: DecisionEvaluateRequest = match serde_json::from_slice(&plain_body) {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid decision evaluation JSON payload" })),
            )
                .into_response();
        }
    };
    if req.schema_version != DECISION_SCHEMA_VERSION {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "unsupported schema_version {}; expected {}",
                    req.schema_version, DECISION_SCHEMA_VERSION
                )
            })),
        )
            .into_response();
    }
    let resp = broker.evaluate(req).await;
    let resp_plain = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
    let resp_cipher = hmac_ctr_xor(&enc_res_key, &resp_plain);
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp_headers.insert(HEADER_ENC_OUT, HeaderValue::from_static(PROTOCOL_ENC_V2));
    let proof = compute_response_proof(
        &mac_key,
        StatusCode::OK.as_u16(),
        "/api/decision/evaluate",
        cn,
        sn,
        &resp_cipher,
    );
    if let Ok(val) = HeaderValue::from_str(&proof) {
        resp_headers.insert(HEADER_RESPONSE_PROOF, val);
    }
    (StatusCode::OK, resp_headers, resp_cipher).into_response()
}

async fn observe_handler(
    State(broker): State<Arc<DecisionBroker>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let expected_token = broker.evaluate_token();
    let enc = single_header_str(&headers, HEADER_ENC);
    let client_nonce = single_nonce_header(&headers, HEADER_CLIENT_NONCE);
    let server_nonce = single_nonce_header(&headers, HEADER_SERVER_NONCE);
    let req_proof = single_nonce_header(&headers, HEADER_REQUEST_PROOF);
    let (Some(PROTOCOL_ENC_V2), Some(cn), Some(sn), Some(rp)) =
        (enc, client_nonce, server_nonce, req_proof)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                WWW_AUTHENTICATE,
                "HMAC-SHA256 realm=\"ohmyrasp-decision-broker\"",
            )],
            Json(json!({ "error": "unauthorized: encrypted handshake challenge proofs required" })),
        )
            .into_response();
    };
    let (enc_req_key, enc_res_key, mac_key) = derive_exchange_keys(expected_token, cn, sn);
    let expected_proof = compute_request_proof(&mac_key, "/api/decision/observe", cn, sn, &body);
    if !constant_time_eq(rp.as_bytes(), expected_proof.as_bytes())
        || !broker.consume_challenge(sn, cn)
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                WWW_AUTHENTICATE,
                "HMAC-SHA256 realm=\"ohmyrasp-decision-broker\"",
            )],
            Json(json!({ "error": "unauthorized: invalid or replayed decision challenge proof" })),
        )
            .into_response();
    }
    let plain_body = hmac_ctr_xor(&enc_req_key, &body);
    let req: DecisionObserveRequest = match serde_json::from_slice(&plain_body) {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid decision observation JSON payload" })),
            )
                .into_response();
        }
    };
    if req.eval.schema_version != DECISION_SCHEMA_VERSION {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "unsupported schema_version {}; expected {}",
                    req.eval.schema_version, DECISION_SCHEMA_VERSION
                )
            })),
        )
            .into_response();
    }
    if !req.observation_id.is_empty() && !is_valid_observation_id(&req.observation_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid observation_id: must be 1..=96 ASCII [A-Za-z0-9_-]" })),
        )
            .into_response();
    }
    let (status, ack) = broker.enqueue_observe(req);
    let resp_plain = serde_json::to_vec(&ack).unwrap_or_else(|_| b"{}".to_vec());
    let resp_cipher = hmac_ctr_xor(&enc_res_key, &resp_plain);
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp_headers.insert(HEADER_ENC_OUT, HeaderValue::from_static(PROTOCOL_ENC_V2));
    let proof = compute_response_proof(
        &mac_key,
        status.as_u16(),
        "/api/decision/observe",
        cn,
        sn,
        &resp_cipher,
    );
    if let Ok(val) = HeaderValue::from_str(&proof) {
        resp_headers.insert(HEADER_RESPONSE_PROOF, val);
    }
    (status, resp_headers, resp_cipher).into_response()
}

/// Validate caller-supplied `observation_id` at ingress (pure ASCII prevents UTF-8 truncation panics).
fn is_valid_observation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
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

/// Unix Domain Socket listener wrapper enforcing kernel-verified peer credentials (`SO_PEERCRED`)
/// before axum/hyper parses a single byte of HTTP.
#[cfg(unix)]
pub struct PeerCheckedUnixListener {
    inner: tokio::net::UnixListener,
    allowed_uid: u32,
    allowed_gid: Option<u32>,
}

#[cfg(unix)]
impl PeerCheckedUnixListener {
    pub fn new(inner: tokio::net::UnixListener, socket_mode: u32) -> Self {
        let allowed_uid = crate::util::current_euid();
        let allowed_gid = if (socket_mode & 0o060) != 0 {
            Some(crate::util::current_egid())
        } else {
            None
        };
        Self {
            inner,
            allowed_uid,
            allowed_gid,
        }
    }

    fn is_peer_allowed(&self, uid: u32, gid: u32) -> bool {
        uid == self.allowed_uid
            || uid == 0
            || self.allowed_gid.is_some_and(|allowed| gid == allowed)
    }
}

#[cfg(unix)]
impl axum::serve::Listener for PeerCheckedUnixListener {
    type Io = tokio::net::UnixStream;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => match stream.peer_cred() {
                    Ok(cred) if self.is_peer_allowed(cred.uid(), cred.gid()) => {
                        return (stream, addr);
                    }
                    Ok(cred) => {
                        tracing::warn!(
                            peer_uid = cred.uid(),
                            peer_gid = cred.gid(),
                            allowed_uid = self.allowed_uid,
                            "rejected unauthorized Unix domain socket peer on decision broker"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            "rejected Unix domain socket peer without verifiable SO_PEERCRED"
                        );
                    }
                },
                Err(err) => {
                    tracing::warn!(%err, "decision broker UDS accept error; retrying");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

fn apply_patch(
    cfg: &mut DecisionModelConfig,
    patch: DecisionModelPatch,
    base_provider: &str,
    base_origin: Option<&str>,
    base_api_key: Option<&str>,
    from_cloud: bool,
) -> Result<()> {
    let prev_provider = cfg.provider.clone();
    let prev_origin = normalized_origin(&cfg.endpoint);
    let prev_api_key = cfg.api_key.clone();
    let endpoint_specified = patch.endpoint.is_some();
    let provider_specified = patch.provider.is_some();

    if let Some(v) = patch.enabled {
        cfg.enabled = v;
    }
    if let Some(v) = patch.provider {
        cfg.provider = v;
    }
    if let Some(v) = patch.endpoint {
        cfg.endpoint = v;
    }
    if let Some(v) = patch.model {
        cfg.model = v;
    }

    cfg.normalize_provider_and_endpoint()?;
    let next_origin = normalized_origin(&cfg.endpoint);

    if from_cloud {
        if endpoint_specified || (provider_specified && next_origin != prev_origin) {
            cfg.from_cloud_endpoint = true;
        }
        // Upstream API keys are strictly host-daemon-local; cloud policy never injects
        // credentials and changing provider or endpoint origin clears any mismatched key.
        if cfg.provider == prev_provider && next_origin == prev_origin {
            cfg.api_key = prev_api_key.or_else(|| {
                if cfg.provider == base_provider && next_origin.as_deref() == base_origin {
                    base_api_key.map(str::to_string)
                } else {
                    None
                }
            });
        } else if cfg.provider == base_provider && next_origin.as_deref() == base_origin {
            cfg.api_key = base_api_key.map(str::to_string);
        } else {
            cfg.api_key = None;
        }
    } else {
        if endpoint_specified || next_origin != prev_origin {
            cfg.from_cloud_endpoint = false;
        }
        if patch.clear_api_key {
            cfg.api_key = None;
        } else if let Some(v) = patch.api_key
            && !v.trim().is_empty()
        {
            cfg.api_key = Some(v.trim().to_string());
        } else if cfg.provider != prev_provider || next_origin != prev_origin {
            cfg.api_key = None;
        } else {
            cfg.api_key = prev_api_key;
        }
    }

    if let Some(v) = patch.block_threshold {
        cfg.block_threshold = v;
    }
    if let Some(v) = patch.log_threshold {
        cfg.log_threshold = v;
    }
    if let Some(v) = patch.timeout_ms {
        cfg.timeout_ms = v;
    }
    if let Some(v) = patch.fail_mode {
        cfg.fail_mode = v;
    }
    if let Some(v) = patch.trigger_mode {
        cfg.trigger_mode = v;
    }
    if let Some(v) = patch.require_suspicious {
        cfg.require_suspicious = v;
    }
    if let Some(v) = patch.enabled_hooks {
        cfg.enabled_hooks = v;
    }
    if let Some(v) = patch.uri_allowlist {
        cfg.uri_allowlist = v;
    }
    if let Some(v) = patch.uri_excludelist {
        cfg.uri_excludelist = v;
    }
    // Cache sizing is daemon-local only; cloud policies cannot override host memory/TTL caps.
    if !from_cloud {
        if let Some(v) = patch.cache_ttl_secs {
            cfg.cache_ttl_secs = v;
        }
        if let Some(v) = patch.cache_max_entries {
            cfg.cache_max_entries = v;
        }
    }
    Ok(())
}

fn classify_probability(probability: f64, cfg: &DecisionModelConfig) -> String {
    if probability >= cfg.block_threshold {
        "block".into()
    } else if probability >= cfg.log_threshold {
        "log".into()
    } else {
        "allow".into()
    }
}

fn build_cache_key(cfg: &DecisionModelConfig, req: &DecisionEvaluateRequest) -> String {
    let key_doc = json!({
        "v": 2,
        "provider": cfg.provider,
        "endpoint": cfg.endpoint,
        "model": cfg.model,
        "req": req,
    });
    let bytes = serde_json::to_vec(&key_doc).unwrap_or_default();
    sha256_hex(&bytes)
}

fn hook_prompt(hook: &str) -> &'static str {
    match hook {
        "sql" => {
            "Assess whether this SQL statement contains SQL injection (tautologies, UNION/stacked queries, blind/time-based/error-based injection, or untrusted user input altering SQL semantics) rather than benign application SQL. Return the probability that this request should be blocked."
        }
        "command" => {
            "Assess whether this OS process invocation represents command injection or unauthorized shell/reverse-shell/download-exec behavior derived from untrusted HTTP input rather than benign operational execution. Return the probability that this request should be blocked."
        }
        "deserialization" => {
            "Assess whether this Java deserialization / XMLDecoder / RMI binding context contains gadget-chain exploitation or untrusted polymorphic deserialization rather than benign internal serialization. Return the probability that this request should be blocked."
        }
        "expression" => {
            "Assess whether this SpEL / OGNL / MVEL / EL / Groovy / ScriptEngine expression evaluation contains Remote Code Execution, classloader/ProcessBuilder/Runtime access, or template injection from untrusted input rather than benign application expression logic. Return the probability that this request should be blocked."
        }
        "fileupload" => {
            "Assess whether this multipart file upload contains a webshell, executable script upload (.jsp/.jspx/.php/.war/.class), double-extension bypass, or path traversal in the filename rather than a benign user upload. Return the probability that this request should be blocked."
        }
        "jndi" => {
            "Assess whether this JNDI lookup (LDAP/RMI/DNS/CORBA/IIOP) represents JNDI injection (e.g. Log4Shell / attacker-controlled remote factory lookup) rather than a benign local container resource lookup. Return the probability that this request should be blocked."
        }
        "readfile" => {
            "Assess whether this filesystem read operation represents path traversal or arbitrary sensitive file disclosure (/etc/passwd, SSH keys, cloud credentials, WEB-INF/web.xml, .env) influenced by untrusted input rather than benign application asset loading. Return the probability that this request should be blocked."
        }
        "writefile" => {
            "Assess whether this filesystem write operation represents arbitrary file write, webshell drop, cron/authorized_keys tampering, or path traversal from untrusted input rather than benign application persistence. Return the probability that this request should be blocked."
        }
        "ssrf" => {
            "Assess whether this outbound network request represents Server-Side Request Forgery targeting cloud metadata (169.254.169.254), loopback/internal services, DNS rebinding, or dangerous protocols (file/gopher/dict) controlled by user input rather than a benign upstream API call. Return the probability that this request should be blocked."
        }
        "xxe" => {
            "Assess whether this XML document or entity resolution represents an XML External Entity (XXE) or SSRF/DTD parameter-entity attack rather than benign XML parsing. Return the probability that this request should be blocked."
        }
        "request" => {
            "Assess whether this HTTP request exhibits exploit payloads, framework RCE gadgets, auth-bypass traversal, header/CRLF injection, or webshell traffic rather than normal web application traffic. Return the probability that this request should be blocked."
        }
        _ => {
            "Assess whether this Java runtime security hook context represents an active exploitation attempt from untrusted input rather than benign application behavior. Return the probability that this request should be blocked."
        }
    }
}

fn build_jev_payload(cfg: &DecisionModelConfig, req: &DecisionEvaluateRequest) -> Value {
    let hook_norm = req.hook.trim().to_ascii_lowercase();
    let state = json!({
        "hook": hook_norm,
        "operation": req.operation,
        "phase": req.phase,
        "sink_payload": req.sink_payload,
        "suspicious_signals": req.suspicious_signals,
        "request": req.request,
        "request_chain": req.request_chain,
        "call_stack": req.call_stack,
        "deterministic_finding": req.deterministic_finding,
    });
    json!({
        "model": cfg.model,
        "state": state,
        "questions": {
            "should_block": {
                "type": "noul",
                "instructions": hook_prompt(&hook_norm),
            }
        }
    })
}

fn build_openai_decisions_payload(
    cfg: &DecisionModelConfig,
    req: &DecisionEvaluateRequest,
) -> Value {
    let hook_norm = req.hook.trim().to_ascii_lowercase();
    let input_text = serde_json::to_string(&json!({
        "hook": hook_norm,
        "operation": req.operation,
        "phase": req.phase,
        "sink_payload": req.sink_payload,
        "suspicious_signals": req.suspicious_signals,
        "request": req.request,
        "request_chain": req.request_chain,
        "call_stack": req.call_stack,
        "deterministic_finding": req.deterministic_finding,
    }))
    .unwrap_or_default();
    json!({
        "model": cfg.model,
        "input": input_text,
        "questions": [
            {
                "type": "predicate",
                "name": "should_block",
                "instructions": hook_prompt(&hook_norm),
            }
        ]
    })
}

fn build_generic_payload(cfg: &DecisionModelConfig, req: &DecisionEvaluateRequest) -> Value {
    let hook_norm = req.hook.trim().to_ascii_lowercase();
    json!({
        "schema_version": req.schema_version,
        "model": cfg.model,
        "instructions": hook_prompt(&hook_norm),
        "hook": hook_norm,
        "operation": req.operation,
        "phase": req.phase,
        "sink_payload": req.sink_payload,
        "suspicious_signals": req.suspicious_signals,
        "request": req.request,
        "request_chain": req.request_chain,
        "call_stack": req.call_stack,
        "deterministic_finding": req.deterministic_finding,
    })
}

fn build_openai_payload(cfg: &DecisionModelConfig, req: &DecisionEvaluateRequest) -> Value {
    let hook_norm = req.hook.trim().to_ascii_lowercase();
    let system_prompt = format!(
        "You are a calibrated Java RASP runtime security decision model. {} Respond ONLY with a compact JSON object of the form {{\"probability\": <float 0.0..1.0>}}.",
        hook_prompt(&hook_norm)
    );
    let user_content = serde_json::to_string(&json!({
        "hook": hook_norm,
        "operation": req.operation,
        "phase": req.phase,
        "sink_payload": req.sink_payload,
        "suspicious_signals": req.suspicious_signals,
        "request": req.request,
        "request_chain": req.request_chain,
        "call_stack": req.call_stack,
        "deterministic_finding": req.deterministic_finding,
    }))
    .unwrap_or_default();
    json!({
        "model": cfg.model,
        "temperature": 0.0,
        "max_tokens": 64,
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": user_content }
        ]
    })
}

fn parse_jev_probability(val: &Value) -> Result<f64> {
    if let Some(answer) = val.pointer("/answers/should_block") {
        if let Some(p) = answer.get("noul").and_then(Value::as_f64) {
            return Ok(p);
        }
        if let Some(p) = answer.get("probability").and_then(Value::as_f64) {
            return Ok(p);
        }
        if let Some(p) = answer.get("value").and_then(Value::as_f64) {
            return Ok(p);
        }
        if let Some(p) = answer.as_f64() {
            return Ok(p);
        }
    }
    parse_generic_probability(val)
}

fn parse_openai_decisions_probability(val: &Value) -> Result<f64> {
    if let Some(answers) = val.get("answers").and_then(Value::as_array) {
        for item in answers {
            if item.get("name").and_then(Value::as_str) == Some("should_block")
                && let Some(p) = item.get("probability").and_then(Value::as_f64)
            {
                return Ok(p);
            }
        }
        if let Some(p) = answers
            .first()
            .and_then(|item| item.get("probability"))
            .and_then(Value::as_f64)
        {
            return Ok(p);
        }
    }
    parse_generic_probability(val)
}

fn parse_generic_probability(val: &Value) -> Result<f64> {
    for key in ["probability", "block_probability", "score", "noul"] {
        if let Some(p) = val.get(key).and_then(Value::as_f64) {
            return Ok(p);
        }
    }
    if let Some(p) = val
        .pointer("/answers/should_block/noul")
        .and_then(Value::as_f64)
    {
        return Ok(p);
    }
    Err(anyhow!(
        "missing probability/noul field in decision model response"
    ))
}

fn parse_openai_probability(val: &Value) -> Result<f64> {
    let content = val
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow!("missing choices[0].message.content in openai_compatible response")
        })?;
    let trimmed = content.trim();
    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
        && let Ok(p) = parse_generic_probability(&parsed)
    {
        return Ok(p);
    }
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}'))
        && end > start
        && let Ok(parsed) = serde_json::from_str::<Value>(&trimmed[start..=end])
        && let Ok(p) = parse_generic_probability(&parsed)
    {
        return Ok(p);
    }
    if let Ok(p) = trimmed.parse::<f64>() {
        return Ok(p);
    }
    Err(anyhow!(
        "could not extract probability from openai_compatible response content"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use axum::http::header::AUTHORIZATION;
    use tower::ServiceExt;

    async fn spawn_mock_upstream(
        handler: impl Fn(Value, Option<String>) -> (StatusCode, Value) + Send + Sync + 'static,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let handler = Arc::new(handler);
        let app = Router::new().fallback(post({
            let handler = handler.clone();
            move |headers: HeaderMap, Json(body): Json<Value>| {
                let handler = handler.clone();
                async move {
                    let auth = headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let (status, resp) = handler(body, auth);
                    (status, Json(resp))
                }
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    fn sample_sql_request() -> DecisionEvaluateRequest {
        DecisionEvaluateRequest {
            schema_version: DECISION_SCHEMA_VERSION,
            hook: "sql".into(),
            operation: "Statement.executeQuery".into(),
            phase: "suspicious_miss".into(),
            sink_payload: "SELECT * FROM users WHERE id = 1 OR 1=1".into(),
            suspicious_signals: vec!["sql_tautology".into()],
            request: Some(DecisionRequestContext {
                method: "GET".into(),
                uri: "/api/users".into(),
                query: "id=1+OR+1=1".into(),
                ..Default::default()
            }),
            call_stack: vec!["com.example.UserRepo.find(UserRepo.java:42)".into()],
            deterministic_finding: None,
            request_chain: Vec::new(),
        }
    }

    #[tokio::test]
    async fn jev_provider_evaluates_caches_and_sends_bearer_token() {
        let hits = Arc::new(AtomicU64::new(0));
        let hits_clone = hits.clone();
        let (addr, server) = spawn_mock_upstream(move |body, auth| {
            hits_clone.fetch_add(1, Ordering::Relaxed);
            assert_eq!(auth.as_deref(), Some("Bearer tsai_test_key"));
            assert_eq!(body["model"], "jev-latest");
            assert_eq!(body["questions"]["should_block"]["type"], "noul");
            assert_eq!(body["state"]["hook"], "sql");
            (
                StatusCode::OK,
                json!({ "answers": { "should_block": { "noul": 0.93 } } }),
            )
        })
        .await;

        let broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "jev".into(),
            endpoint: format!("http://{addr}/v1/systemone"),
            model: "jev-latest".into(),
            api_key: Some("tsai_test_key".into()),
            ..Default::default()
        })
        .expect("broker");

        let first = broker.evaluate(sample_sql_request()).await;
        assert_eq!(first.decision, "block");
        assert!((first.probability - 0.93).abs() < 1e-6);
        assert!(!first.cached);
        assert!(!first.degraded);

        // Identical request hits TTL cache without a second upstream call.
        let second = broker.evaluate(sample_sql_request()).await;
        assert_eq!(second.decision, "block");
        assert!(second.cached);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        let metrics = broker.metrics_snapshot();
        assert_eq!(metrics.requests_total, 2);
        assert_eq!(metrics.cache_hits_total, 1);
        assert_eq!(metrics.blocks_total, 2);
        server.abort();
    }

    #[tokio::test]
    async fn generic_http_and_openai_compatible_providers_parse_probabilities() {
        let (gen_addr, gen_srv) = spawn_mock_upstream(|body, _| {
            assert_eq!(body["hook"], "sql");
            (StatusCode::OK, json!({ "probability": 0.67 }))
        })
        .await;

        let gen_broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "generic_http".into(),
            endpoint: format!("http://{gen_addr}/score"),
            ..Default::default()
        })
        .expect("generic broker");
        let resp = gen_broker.evaluate(sample_sql_request()).await;
        assert_eq!(resp.decision, "log");
        assert!((resp.probability - 0.67).abs() < 1e-6);
        gen_srv.abort();

        let (oai_addr, oai_srv) = spawn_mock_upstream(|body, _| {
            assert_eq!(body["model"], "gpt-4o-mini");
            (
                StatusCode::OK,
                json!({
                    "choices": [
                        { "message": { "content": "```json\n{\"probability\": 0.12}\n```" } }
                    ]
                }),
            )
        })
        .await;

        let oai_broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "openai_compatible".into(),
            endpoint: format!("http://{oai_addr}/v1/chat/completions"),
            model: "gpt-4o-mini".into(),
            ..Default::default()
        })
        .expect("openai broker");
        let resp = oai_broker.evaluate(sample_sql_request()).await;
        assert_eq!(resp.decision, "allow");
        assert!((resp.probability - 0.12).abs() < 1e-6);
        oai_srv.abort();

        let (dec_addr, dec_srv) = spawn_mock_upstream(|body, auth| {
            assert_eq!(auth.as_deref(), Some("Bearer sk_test_decisions"));
            assert_eq!(body["model"], "gpt-6-luna");
            assert_eq!(body["questions"][0]["type"], "predicate");
            assert_eq!(body["questions"][0]["name"], "should_block");
            (
                StatusCode::OK,
                json!({
                    "model": "gpt-6-luna",
                    "answers": [
                        { "type": "predicate", "name": "should_block", "probability": 0.91 }
                    ]
                }),
            )
        })
        .await;

        let dec_broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "openai_decisions".into(),
            endpoint: format!("http://{dec_addr}/v1/decisions"),
            api_key: Some("sk_test_decisions".into()),
            ..Default::default()
        })
        .expect("openai_decisions broker");
        assert_eq!(dec_broker.config_snapshot().model, "gpt-6-luna");
        let resp = dec_broker.evaluate(sample_sql_request()).await;
        assert_eq!(resp.decision, "block");
        assert!((resp.probability - 0.91).abs() < 1e-6);
        dec_srv.abort();
    }

    #[tokio::test]
    async fn circuit_breaker_opens_and_honors_fail_mode() {
        let (addr, server) =
            spawn_mock_upstream(|_, _| (StatusCode::INTERNAL_SERVER_ERROR, json!({"err": "boom"})))
                .await;

        let broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "jev".into(),
            endpoint: format!("http://{addr}/v1/systemone"),
            fail_mode: "closed".into(),
            cache_ttl_secs: 0,
            ..Default::default()
        })
        .expect("broker");

        for _ in 0..CIRCUIT_BREAKER_THRESHOLD {
            let r = broker.evaluate(sample_sql_request()).await;
            assert_eq!(r.decision, "block");
            assert!(r.degraded);
            assert_eq!(r.reason.as_deref(), Some("fail_closed"));
        }
        let open_r = broker.evaluate(sample_sql_request()).await;
        assert_eq!(open_r.decision, "block");
        assert!(open_r.degraded);
        assert_eq!(open_r.reason.as_deref(), Some("circuit_open"));
        assert_eq!(broker.metrics_snapshot().circuit_open_total, 1);
        server.abort();
    }

    #[test]
    fn cloud_policy_strips_api_key_keeps_local_key_only_on_matching_origin() {
        let broker = DecisionBroker::new(DecisionModelConfig {
            api_key: Some("env_fallback_key".into()),
            ..Default::default()
        })
        .expect("broker");
        broker.set_bound_addr("127.0.0.1:19801".parse().unwrap());

        // Cloud policy matching daemon's startup origin preserves local env key and ignores/strips cloud api_key.
        let cloud_policy = serde_json::to_string(&json!({
            "version": 3,
            "config": {
                "decision_model": {
                    "enabled": true,
                    "provider": "jev",
                    "api_key": "tsai_cloud_secret_999",
                    "block_threshold": 0.90,
                    "log_threshold": 0.55,
                    "enabled_hooks": ["sql", "command"]
                }
            }
        }))
        .unwrap();

        let (sanitized, agent_ctrl) = broker.apply_cloud_policy(Some(cloud_policy));
        let sanitized_str = sanitized.expect("policy retained");
        assert!(
            !sanitized_str.contains("tsai_cloud_secret_999"),
            "upstream api_key must never appear in sanitized policy: {sanitized_str}"
        );
        assert_eq!(
            broker.config_snapshot().api_key.as_deref(),
            Some("env_fallback_key")
        );
        let ctrl = agent_ctrl.expect("agent projection emitted when enabled");
        assert!(ctrl.enabled);
        let ctrl_json = serde_json::to_string(&ctrl).unwrap();
        assert!(
            !ctrl_json.contains(broker.evaluate_token()),
            "control.json decision_model must never embed the secret broker token"
        );
        assert_eq!(ctrl.block_threshold, 0.90);
        assert_eq!(ctrl.enabled_hooks, vec!["sql", "command"]);

        // Switching cloud endpoint to a different origin MUST wipe the local key so it is never exfiltrated.
        let switched_origin = serde_json::to_string(&json!({
            "version": 4,
            "config": {
                "decision_model": {
                    "enabled": true,
                    "provider": "jev",
                    "endpoint": "https://other.example.com/v1/systemone"
                }
            }
        }))
        .unwrap();
        let _ = broker.apply_cloud_policy(Some(switched_origin));
        assert_eq!(broker.config_snapshot().api_key, None);
        assert!(broker.config_snapshot().from_cloud_endpoint);

        // Switching back to the startup origin restores the host-local fallback key.
        let restored = serde_json::to_string(&json!({
            "version": 5,
            "config": {
                "decision_model": {
                    "enabled": true,
                    "provider": "jev",
                    "endpoint": DEFAULT_JEV_ENDPOINT
                }
            }
        }))
        .unwrap();
        let _ = broker.apply_cloud_policy(Some(restored));
        assert_eq!(
            broker.config_snapshot().api_key.as_deref(),
            Some("env_fallback_key")
        );
    }

    #[test]
    fn local_update_wipes_key_on_origin_change_and_rejects_non_loopback_bind() {
        assert!(parse_decision_bind("0.0.0.0:19801").is_err());
        assert!(parse_decision_bind("192.168.1.5:19801").is_err());
        assert!(parse_decision_bind("127.0.0.1:19801").is_ok());
        assert!(parse_decision_bind("[::1]:19801").is_ok());

        let broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "generic_http".into(),
            endpoint: "http://127.0.0.1:9001/score".into(),
            api_key: Some("local_secret".into()),
            ..Default::default()
        })
        .expect("broker");

        // Same origin (different path) preserves local key.
        broker
            .update_config(DecisionModelPatch {
                endpoint: Some("http://127.0.0.1:9001/score/v2".into()),
                ..Default::default()
            })
            .expect("same-origin update");
        assert_eq!(
            broker.config_snapshot().api_key.as_deref(),
            Some("local_secret")
        );

        // Different port changes origin and clears key unless a new key is supplied.
        broker
            .update_config(DecisionModelPatch {
                endpoint: Some("http://127.0.0.1:9002/score".into()),
                ..Default::default()
            })
            .expect("new-origin update");
        assert_eq!(broker.config_snapshot().api_key, None);
    }

    #[test]
    fn cloud_policy_rejects_non_https_and_private_endpoints() {
        let broker = DecisionBroker::new(DecisionModelConfig::default()).expect("broker");
        let bad_endpoints = [
            "http://api.typesafe.ai/v1/systemone",
            "https://127.0.0.1/v1/systemone",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/score",
            "https://localhost/score",
            "https://[::ffff:127.0.0.1]/score",
            "https://user:pass@api.typesafe.ai/v1/systemone",
        ];
        for bad in bad_endpoints {
            let policy = serde_json::to_string(&json!({
                "version": 9,
                "config": {
                    "decision_model": {
                        "enabled": true,
                        "provider": "generic_http",
                        "endpoint": bad
                    }
                }
            }))
            .unwrap();
            let _ = broker.apply_cloud_policy(Some(policy));
            assert!(
                !broker.config_snapshot().enabled,
                "cloud endpoint {bad:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn disabled_or_empty_hooks_returns_skipped_and_emits_explicit_disabled_override() {
        let broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "generic_http".into(),
            endpoint: "http://127.0.0.1:19999/score".into(),
            enabled_hooks: Vec::new(),
            ..Default::default()
        })
        .expect("broker");
        broker.set_bound_addr("127.0.0.1:19801".parse().unwrap());
        let ctrl = broker
            .agent_control()
            .expect("empty enabled_hooks must emit explicit disabled override so agents do not fall back to startup");
        assert!(!ctrl.enabled);
        assert!(ctrl.enabled_hooks.is_empty());
        let resp = broker.evaluate(sample_sql_request()).await;
        assert_eq!(resp.decision, "skipped");
        assert!(!resp.degraded);
        assert_eq!(resp.reason.as_deref(), Some("hook_not_enabled"));

        let disabled = DecisionBroker::disabled();
        assert!(disabled.agent_control().is_none());
        let dresp = disabled.evaluate(sample_sql_request()).await;
        assert_eq!(dresp.decision, "skipped");
        assert_eq!(dresp.reason.as_deref(), Some("disabled"));
    }

    #[test]
    fn cloud_withdrawal_reverts_to_local_base_and_local_clear_is_not_resurrected() {
        let broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "jev".into(),
            api_key: Some("startup_key".into()),
            block_threshold: 0.85,
            ..Default::default()
        })
        .expect("broker");
        broker.set_bound_addr("127.0.0.1:19801".parse().unwrap());

        // Cloud overrides threshold & attempts unbounded cache_ttl_secs (ignored by daemon).
        let cloud = serde_json::to_string(&json!({
            "version": 1,
            "config": {
                "decision_model": {
                    "enabled": true,
                    "provider": "jev",
                    "block_threshold": 0.92,
                    "cache_ttl_secs": 999999999,
                    "cache_max_entries": 999999999
                }
            }
        }))
        .unwrap();
        let _ = broker.apply_cloud_policy(Some(cloud));
        assert_eq!(broker.config_snapshot().block_threshold, 0.92);
        assert_eq!(
            broker.config_snapshot().cache_ttl_secs,
            DEFAULT_CACHE_TTL_SECS
        );
        assert_eq!(
            broker.config_snapshot().cache_max_entries,
            DEFAULT_CACHE_MAX_ENTRIES
        );

        // Cloud withdrawal reverts back to local_base (block_threshold 0.85).
        let _ = broker.apply_cloud_policy(None);
        assert_eq!(broker.config_snapshot().block_threshold, 0.85);

        // Local console clears api_key -> subsequent matching cloud refresh MUST NOT resurrect startup_key.
        broker
            .update_config(DecisionModelPatch {
                clear_api_key: true,
                ..Default::default()
            })
            .expect("clear local key");
        assert_eq!(broker.config_snapshot().api_key, None);
        let cloud_again = serde_json::to_string(&json!({
            "version": 2,
            "config": { "decision_model": { "enabled": true, "provider": "jev" } }
        }))
        .unwrap();
        let _ = broker.apply_cloud_policy(Some(cloud_again));
        assert_eq!(broker.config_snapshot().api_key, None);
    }

    #[tokio::test]
    async fn unchanged_cloud_policy_preserves_cache_and_cache_key_covers_headers_and_stack() {
        let hits = Arc::new(AtomicU64::new(0));
        let hits_clone = hits.clone();
        let (addr, server) = spawn_mock_upstream(move |_, _| {
            hits_clone.fetch_add(1, Ordering::Relaxed);
            (StatusCode::OK, json!({ "probability": 0.92 }))
        })
        .await;

        let broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "generic_http".into(),
            endpoint: format!("http://{addr}/score"),
            ..Default::default()
        })
        .expect("broker");

        let r1 = broker.evaluate(sample_sql_request()).await;
        assert!(!r1.cached);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // Re-applying an identical cloud policy (without endpoint override) must preserve cache.
        let same_policy = serde_json::to_string(&json!({
            "version": 1,
            "config": {
                "decision_model": {
                    "enabled": true,
                    "provider": "generic_http",
                    "block_threshold": DEFAULT_BLOCK_THRESHOLD,
                    "log_threshold": DEFAULT_LOG_THRESHOLD
                }
            }
        }))
        .unwrap();
        let _ = broker.apply_cloud_policy(Some(same_policy));

        let r2 = broker.evaluate(sample_sql_request()).await;
        assert!(r2.cached, "unchanged cloud refresh must keep warm cache");
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // Changing headers or call_stack produces a distinct cache key and misses cache.
        let mut req_diff_hdr = sample_sql_request();
        req_diff_hdr
            .request
            .as_mut()
            .unwrap()
            .headers
            .insert("x-forwarded-for".into(), "198.51.100.42".into());
        let r3 = broker.evaluate(req_diff_hdr).await;
        assert!(!r3.cached);
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        let mut req_diff_stack = sample_sql_request();
        req_diff_stack
            .call_stack
            .push("com.example.AdminController.exec(AdminController.java:9)".into());
        let r4 = broker.evaluate(req_diff_stack).await;
        assert!(!r4.cached);
        assert_eq!(hits.load(Ordering::Relaxed), 3);

        server.abort();
    }

    #[tokio::test]
    async fn upstream_redirects_and_oversized_responses_are_rejected() {
        // 1. Redirect server: must NOT follow 307 redirect.
        let redir_app = Router::new().fallback(post(|| async {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(axum::http::header::LOCATION, "http://127.0.0.1:9/secret")],
                "",
            )
        }));
        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        let redir_srv = tokio::spawn(async move {
            let _ = axum::serve(redir_listener, redir_app).await;
        });

        let redir_broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "generic_http".into(),
            endpoint: format!("http://{redir_addr}/score"),
            cache_ttl_secs: 0,
            ..Default::default()
        })
        .expect("broker");
        let resp = redir_broker.evaluate(sample_sql_request()).await;
        assert!(
            resp.degraded,
            "307 redirect must fail closed/open instead of following"
        );
        assert_eq!(redir_broker.metrics_snapshot().errors_total, 1);
        redir_srv.abort();

        // 2. Oversized response (> 128 KiB): must reject cleanly.
        let big_body = format!(
            "{{\"pad\":\"{}\",\"probability\":0.9}}",
            "A".repeat(MAX_UPSTREAM_RESPONSE_BYTES + 1024)
        );
        let big_app = Router::new().fallback(post(move || {
            let body = big_body.clone();
            async move { (StatusCode::OK, body) }
        }));
        let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let big_addr = big_listener.local_addr().unwrap();
        let big_srv = tokio::spawn(async move {
            let _ = axum::serve(big_listener, big_app).await;
        });

        let big_broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "generic_http".into(),
            endpoint: format!("http://{big_addr}/score"),
            cache_ttl_secs: 0,
            ..Default::default()
        })
        .expect("broker");
        let big_resp = big_broker.evaluate(sample_sql_request()).await;
        assert!(
            big_resp.degraded,
            "oversized upstream body must be rejected"
        );
        assert_eq!(big_broker.metrics_snapshot().errors_total, 1);
        big_srv.abort();
    }

    #[tokio::test]
    async fn evaluate_router_enforces_handshake_and_rejects_replay_and_bearer() {
        let broker = Arc::new(DecisionBroker::disabled());
        let app = evaluate_router(broker.clone());

        let req_bytes = serde_json::to_vec(&sample_sql_request()).unwrap();

        // 1. Unauthenticated and stateless Bearer requests are rejected.
        let unauth = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/decision/evaluate")
                    .header("content-type", "application/json")
                    .body(Body::from(req_bytes.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let bearer_rejected = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/decision/evaluate")
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        format!("Bearer {}", broker.evaluate_token()),
                    )
                    .body(Body::from(req_bytes.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bearer_rejected.status(), StatusCode::UNAUTHORIZED);

        // 2. Unauthenticated challenge MUST be rejected with 401 BEFORE allocating replay state.
        let client_nonce = "client_nonce_0123456789abcdef";
        let unauth_challenge = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/decision/challenge")
                    .header(HEADER_CLIENT_NONCE, client_nonce)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_challenge.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(broker.challenges.lock().unwrap().len(), 0);

        // 3. Authenticated two-step handshake + hmac-ctr-v2 Encrypt-then-MAC confidentiality.
        let ts = now_unix_secs();
        let hello_proof = compute_hello_proof(broker.evaluate_token(), client_nonce, ts);
        let challenge = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/decision/challenge")
                    .header(HEADER_CLIENT_NONCE, client_nonce)
                    .header(HEADER_TIMESTAMP, ts.to_string())
                    .header(HEADER_CLIENT_PROOF, &hello_proof)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(challenge.status(), StatusCode::OK);
        assert_eq!(
            challenge
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("0")
        );
        let server_nonce = challenge
            .headers()
            .get(&HEADER_SERVER_NONCE_OUT)
            .and_then(|v| v.to_str().ok())
            .expect("server nonce header")
            .to_string();
        let server_proof = challenge
            .headers()
            .get(&HEADER_SERVER_PROOF_OUT)
            .and_then(|v| v.to_str().ok())
            .expect("server proof header")
            .to_string();
        let caps = challenge
            .headers()
            .get(&HEADER_CAPABILITIES_OUT)
            .and_then(|v| v.to_str().ok())
            .expect("capabilities header")
            .to_string();
        assert_eq!(caps, BROKER_CAPABILITIES);
        assert_eq!(
            server_proof,
            compute_challenge_proof(broker.evaluate_token(), client_nonce, &server_nonce, &caps)
        );
        let challenge_body = axum::body::to_bytes(challenge.into_body(), 1024)
            .await
            .unwrap();
        assert!(challenge_body.is_empty());

        let (enc_req_key, enc_res_key, mac_key) =
            derive_exchange_keys(broker.evaluate_token(), client_nonce, &server_nonce);
        let cipher_req = hmac_ctr_xor(&enc_req_key, &req_bytes);
        // Plaintext context must NEVER be visible in wire ciphertext (confidential against local MitM).
        assert!(
            !cipher_req.windows(6).any(|w| w == b"SELECT"),
            "encrypted request must not expose plaintext SQL on the wire"
        );
        let req_proof = compute_request_proof(
            &mac_key,
            "/api/decision/evaluate",
            client_nonce,
            &server_nonce,
            &cipher_req,
        );
        let mutual = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/decision/evaluate")
                    .header("content-type", "application/octet-stream")
                    .header(HEADER_ENC, PROTOCOL_ENC_V2)
                    .header(HEADER_CLIENT_NONCE, client_nonce)
                    .header(HEADER_SERVER_NONCE, &server_nonce)
                    .header(HEADER_REQUEST_PROOF, &req_proof)
                    .body(Body::from(cipher_req.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mutual.status(), StatusCode::OK);
        assert_eq!(
            mutual
                .headers()
                .get(&HEADER_ENC_OUT)
                .and_then(|v| v.to_str().ok()),
            Some(PROTOCOL_ENC_V2)
        );
        let resp_proof = mutual
            .headers()
            .get(&HEADER_RESPONSE_PROOF)
            .and_then(|v| v.to_str().ok())
            .expect("response proof header")
            .to_string();
        let resp_cipher = axum::body::to_bytes(mutual.into_body(), 65_536)
            .await
            .unwrap();
        assert_eq!(
            resp_proof,
            compute_response_proof(
                &mac_key,
                200,
                "/api/decision/evaluate",
                client_nonce,
                &server_nonce,
                &resp_cipher
            )
        );
        let resp_plain = hmac_ctr_xor(&enc_res_key, &resp_cipher);
        let resp_json: DecisionEvaluateResponse =
            serde_json::from_slice(&resp_plain).expect("decrypted JSON response");
        assert_eq!(resp_json.decision, "skipped");

        // 4. Replaying the exact same signed request MUST fail with 401 (atomic single-use nonce).
        let replay = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/decision/evaluate")
                    .header("content-type", "application/octet-stream")
                    .header(HEADER_ENC, PROTOCOL_ENC_V2)
                    .header(HEADER_CLIENT_NONCE, client_nonce)
                    .header(HEADER_SERVER_NONCE, &server_nonce)
                    .header(HEADER_REQUEST_PROOF, &req_proof)
                    .body(Body::from(cipher_req))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        // 5. Admin control route does NOT exist on the evaluate-only router.
        let admin_probe = app
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/api/control")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_probe.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn malformed_cloud_policy_envelope_rejected_and_daemon_enforces_uri_lists() {
        let broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "generic_http".into(),
            endpoint: "http://127.0.0.1:19999/score".into(),
            uri_excludelist: vec!["/health*".into(), "/internal/*".into()],
            uri_allowlist: vec!["/api/*".into()],
            ..Default::default()
        })
        .expect("broker");
        // Truncated or non-object cloud JSON MUST set rejection_reason so controller refuses it.
        assert!(
            broker
                .prepare_cloud_policy(Some("{truncated".into()))
                .rejection_reason()
                .is_some()
        );
        assert!(
            broker
                .prepare_cloud_policy(Some("[1,2,3]".into()))
                .rejection_reason()
                .is_some()
        );

        // Excluded URI MUST be skipped before upstream call.
        let mut excluded_req = sample_sql_request();
        excluded_req.request.as_mut().unwrap().uri = "/healthz".into();
        let excluded_resp = broker.evaluate(excluded_req).await;
        assert_eq!(excluded_resp.decision, "skipped");
        assert_eq!(excluded_resp.reason.as_deref(), Some("uri_excluded"));

        // URI outside non-empty allowlist MUST be skipped before upstream call.
        let mut outside_req = sample_sql_request();
        outside_req.request.as_mut().unwrap().uri = "/other/path".into();
        let outside_resp = broker.evaluate(outside_req).await;
        assert_eq!(outside_resp.decision, "skipped");
        assert_eq!(outside_resp.reason.as_deref(), Some("uri_excluded"));
    }

    #[test]
    fn local_edits_during_cloud_overlay_never_persist_cloud_origin_or_attach_host_key() {
        let broker = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            host_explicit: true,
            provider: "generic_http".into(),
            endpoint: "https://local-a.example.com/score".into(),
            api_key: Some("host_key_a1".into()),
            timeout_ms: 1500,
            ..Default::default()
        })
        .expect("broker");
        broker.set_bound_addr("127.0.0.1:19801".parse().unwrap());

        // Cloud selects a different origin B.
        let cloud_b = serde_json::to_string(&json!({
            "version": 1,
            "config": {
                "decision_model": {
                    "enabled": true,
                    "provider": "generic_http",
                    "endpoint": "https://cloud-b.example.com/eval",
                    "timeout_ms": 2000
                }
            }
        }))
        .unwrap();
        let _ = broker.apply_cloud_policy(Some(cloud_b.clone()));
        assert_eq!(
            broker.config_snapshot().endpoint,
            "https://cloud-b.example.com/eval"
        );
        assert_eq!(broker.config_snapshot().api_key, None);

        // 1. Timeout-only local edit updates host_baseline only; cloud B stays active while applied,
        //    and MUST NOT survive cloud withdrawal.
        broker
            .update_config(DecisionModelPatch {
                timeout_ms: Some(2500),
                ..Default::default()
            })
            .expect("local timeout edit");
        assert_eq!(
            broker.config_snapshot().endpoint,
            "https://cloud-b.example.com/eval"
        );
        assert_eq!(broker.config_snapshot().api_key, None);

        // 2. Local key-only rotation while cloud B is active binds new key ONLY to host_baseline (A),
        //    NEVER attaching it to cloud B.
        broker
            .update_config(DecisionModelPatch {
                api_key: Some("host_key_a2".into()),
                ..Default::default()
            })
            .expect("local key rotation");
        assert_eq!(
            broker.config_snapshot().endpoint,
            "https://cloud-b.example.com/eval"
        );
        assert_eq!(
            broker.config_snapshot().api_key,
            None,
            "host key rotation MUST NEVER attach to active cloud origin B"
        );

        // 3. Cloud withdrawal reverts cleanly to host_baseline A with rotated key + edited timeout.
        let _ = broker.apply_cloud_policy(None);
        let reverted = broker.config_snapshot();
        assert_eq!(reverted.endpoint, "https://local-a.example.com/score");
        assert_eq!(reverted.api_key.as_deref(), Some("host_key_a2"));
        assert_eq!(reverted.timeout_ms, 2500);

        // 4. Local clear_api_key while cloud A is active clears permanently even across cloud refresh.
        let cloud_a = serde_json::to_string(&json!({
            "version": 2,
            "config": {
                "decision_model": {
                    "enabled": true,
                    "provider": "generic_http",
                    "endpoint": "https://local-a.example.com/score"
                }
            }
        }))
        .unwrap();
        let _ = broker.apply_cloud_policy(Some(cloud_a.clone()));
        assert_eq!(
            broker.config_snapshot().api_key.as_deref(),
            Some("host_key_a2")
        );
        broker
            .update_config(DecisionModelPatch {
                clear_api_key: true,
                ..Default::default()
            })
            .expect("clear key");
        assert_eq!(broker.config_snapshot().api_key, None);
        let _ = broker.apply_cloud_policy(Some(cloud_a));
        assert_eq!(broker.config_snapshot().api_key, None);
    }

    #[test]
    fn explicit_host_disable_unavailable_listener_and_restart_cloud_restore() {
        // Explicit host enabled=false emits explicit disabled projection (never None).
        let explicit_disabled = DecisionBroker::new(DecisionModelConfig {
            enabled: false,
            host_explicit: true,
            ..Default::default()
        })
        .expect("broker");
        let ctrl = explicit_disabled
            .agent_control()
            .expect("explicit host disable must emit disabled projection");
        assert!(!ctrl.enabled);

        // Enabled with no listener (bind=none, no unix_socket) emits explicit disabled projection (never None).
        let no_listener = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            bind: None,
            ..Default::default()
        })
        .expect("broker");
        let no_listener_ctrl = no_listener
            .agent_control()
            .expect("enabled without listener must emit explicit disabled projection");
        assert!(!no_listener_ctrl.enabled);

        // Untouched host baseline + cloud override + withdrawal returns cleanly to None.
        let untouched = DecisionBroker::disabled();
        untouched.set_bound_addr("127.0.0.1:19801".parse().unwrap());
        assert!(untouched.agent_control().is_none());
        let saved_enable = serde_json::to_string(&json!({
            "version": 1,
            "config": { "decision_model": { "enabled": true, "provider": "jev" } }
        }))
        .unwrap();
        let _ = untouched.apply_cloud_policy(Some(saved_enable.clone()));
        assert!(untouched.agent_control().unwrap().enabled);
        let _ = untouched.apply_cloud_policy(None);
        assert!(
            untouched.agent_control().is_none(),
            "withdrawing cloud policy on untouched host must restore None projection"
        );

        // Restart restores saved cloud policy before control plane comes online (both enable & disable).
        let restarted = DecisionBroker::disabled();
        restarted.set_bound_addr("127.0.0.1:19801".parse().unwrap());
        restarted.restore_saved_cloud_policy(Some(&saved_enable));
        assert!(restarted.config_snapshot().enabled);
        assert!(restarted.agent_control().unwrap().enabled);

        let saved_disable = serde_json::to_string(&json!({
            "version": 2,
            "config": { "decision_model": { "enabled": false, "provider": "jev" } }
        }))
        .unwrap();
        let restarted_off = DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            host_explicit: true,
            ..Default::default()
        })
        .expect("broker");
        restarted_off.set_bound_addr("127.0.0.1:19801".parse().unwrap());
        restarted_off.restore_saved_cloud_policy(Some(&saved_disable));
        assert!(!restarted_off.config_snapshot().enabled);
        assert!(!restarted_off.agent_control().unwrap().enabled);
    }

    #[test]
    fn endpoint_validation_rejects_query_credentials_without_leaking_secret_in_error() {
        let secret_url = "https://user:super_secret_pw@api.typesafe.ai/v1/systemone?api_key=leak99";
        let err = parse_endpoint_url(secret_url).expect_err("must reject userinfo/query");
        let msg = err.to_string();
        assert!(
            !msg.contains("super_secret_pw") && !msg.contains("leak99"),
            "endpoint validation error must never interpolate credentials: {msg}"
        );

        let query_url = "https://api.typesafe.ai/v1/systemone?api_key=leak99";
        let qerr = parse_endpoint_url(query_url).expect_err("must reject query params");
        assert!(!qerr.to_string().contains("leak99"));

        let broker = DecisionBroker::disabled();
        let bad_policy = serde_json::to_string(&json!({
            "version": 3,
            "config": {
                "decision_model": {
                    "enabled": true,
                    "provider": "generic_http",
                    "endpoint": "https://scorer.local/eval"
                }
            }
        }))
        .unwrap();
        let pending = broker.prepare_cloud_policy(Some(bad_policy));
        assert!(
            pending.rejection_reason().is_some(),
            "invalid cloud decision_model must produce an explicit rejection reason"
        );
    }

    #[tokio::test]
    async fn concurrency_limit_returns_overloaded_and_generation_change_returns_config_changed() {
        let broker = Arc::new(
            DecisionBroker::new(DecisionModelConfig {
                enabled: true,
                provider: "generic_http".into(),
                endpoint: "http://127.0.0.1:19999/score".into(),
                cache_ttl_secs: 0,
                max_in_flight: 1,
                fail_mode: "closed".into(),
                ..Default::default()
            })
            .expect("broker"),
        );
        // Hold the sole in-flight permit -> next evaluate returns explicit overloaded outcome.
        let _held = broker
            .in_flight_limit
            .read()
            .unwrap()
            .clone()
            .try_acquire_owned()
            .expect("permit");
        let overloaded = broker.evaluate(sample_sql_request()).await;
        assert!(overloaded.degraded);
        assert_eq!(overloaded.reason.as_deref(), Some("overloaded"));
        assert_eq!(broker.metrics_snapshot().overloaded_total, 1);
        drop(_held);

        // At max_in_flight == 1, dedicated observe semaphore has 0 permits so async observe NEVER
        // starves synchronous enforcement!
        let obs_reserved = broker
            .evaluate_with_options(sample_sql_request(), None, true)
            .await;
        assert!(obs_reserved.degraded);
        assert_eq!(
            obs_reserved.reason.as_deref(),
            Some("sync_capacity_reserved")
        );

        // Generation mismatch during circuit admission returns ConfigChanged (never CircuitOpen).
        let stale_gen = broker.config_generation.load(Ordering::Acquire);
        broker.config_generation.fetch_add(1, Ordering::AcqRel);
        assert!(matches!(
            broker.try_acquire_circuit(stale_gen),
            CircuitAdmission::ConfigChanged
        ));
        assert!(matches!(
            broker.lookup_cache(stale_gen, "any"),
            CacheLookup::ConfigChanged
        ));
    }

    #[tokio::test]
    async fn async_observe_returns_202_persists_wal_and_store_as_log_and_drops_stale_or_full() {
        let seen_chain_len = Arc::new(AtomicU64::new(0));
        let seen_chain_clone = seen_chain_len.clone();
        let (addr, server) = spawn_mock_upstream(move |body, _auth| {
            let len = body["state"]["request_chain"]
                .as_array()
                .map(|a| a.len() as u64)
                .unwrap_or(0);
            seen_chain_clone.store(len, Ordering::SeqCst);
            // Score above block_threshold (0.96 >= 0.85): async observe MUST still record action="log".
            (
                StatusCode::OK,
                json!({ "answers": { "should_block": { "noul": 0.96 } } }),
            )
        })
        .await;

        let dir = tempfile::tempdir().unwrap();
        let outbox = Arc::new(
            Outbox::open(&crate::config::BufferConfig {
                dir: dir.path().to_path_buf(),
                max_pending: 1000,
                max_pending_bytes: 4 * 1024 * 1024,
            })
            .unwrap(),
        );
        let store = Arc::new(EventStore::new(64));
        let notify = Arc::new(tokio::sync::Notify::new());
        let broker = Arc::new(
            DecisionBroker::new(DecisionModelConfig {
                enabled: true,
                provider: "jev".into(),
                endpoint: format!("http://{addr}/v1/systemone"),
                model: "jev-latest".into(),
                api_key: Some("k".into()),
                block_threshold: 0.85,
                log_threshold: 0.50,
                cache_ttl_secs: 60,
                ..Default::default()
            })
            .expect("broker"),
        );
        broker.start_observe_workers(ObserveEventSink {
            hostname: "host-a".into(),
            outbox: outbox.clone(),
            store: store.clone(),
            wal_notify: notify.clone(),
            next_seq: Arc::new(AtomicU64::new(100)),
        });

        let app = evaluate_router(broker.clone());
        let client_nonce = "observe_client_nonce_0123456789";
        let ts = now_unix_secs();
        let hello_proof = compute_hello_proof(broker.evaluate_token(), client_nonce, ts);
        let chal = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/decision/challenge")
                    .header(HEADER_CLIENT_NONCE, client_nonce)
                    .header(HEADER_TIMESTAMP, ts.to_string())
                    .header(HEADER_CLIENT_PROOF, &hello_proof)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chal.status(), StatusCode::OK);
        let caps = chal
            .headers()
            .get(&HEADER_CAPABILITIES_OUT)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(caps.contains("observe-v1"));
        let sn = chal
            .headers()
            .get(&HEADER_SERVER_NONCE_OUT)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let mut eval_req = sample_sql_request();
        eval_req.request_chain = vec![
            RequestBreadcrumb {
                seq: 1,
                hook: "fileupload".into(),
                operation: "MultipartUpload.filename".into(),
                verdict: "miss".into(),
                repeat_count: 1,
                signals: vec!["upload_script_ext".into()],
            },
            RequestBreadcrumb {
                seq: 2,
                hook: "readfile".into(),
                operation: "File.read".into(),
                verdict: "miss".into(),
                repeat_count: 3,
                signals: vec!["path_traversal".into()],
            },
        ];
        // Cache key must depend on bounded request_chain, NEVER on observation_id.
        let mut req_no_chain = eval_req.clone();
        req_no_chain.request_chain.clear();
        let cfg_snap = broker.config_snapshot();
        assert_ne!(
            build_cache_key(&cfg_snap, &eval_req),
            build_cache_key(&cfg_snap, &req_no_chain)
        );

        let obs_req = DecisionObserveRequest {
            eval: eval_req,
            observation_id: "obs_1234567890abcdef".into(),
            observed_at: "2026-12-01T00:00:00Z".into(),
            request_seq: 3,
        };
        let plain_bytes = serde_json::to_vec(&obs_req).unwrap();
        let (enc_req_key, enc_res_key, mac_key) =
            derive_exchange_keys(broker.evaluate_token(), client_nonce, &sn);
        let cipher_req = hmac_ctr_xor(&enc_req_key, &plain_bytes);
        let req_proof = compute_request_proof(
            &mac_key,
            "/api/decision/observe",
            client_nonce,
            &sn,
            &cipher_req,
        );
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/decision/observe")
                    .header("content-type", "application/octet-stream")
                    .header(HEADER_ENC, PROTOCOL_ENC_V2)
                    .header(HEADER_CLIENT_NONCE, client_nonce)
                    .header(HEADER_SERVER_NONCE, &sn)
                    .header(HEADER_REQUEST_PROOF, &req_proof)
                    .body(Body::from(cipher_req))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let resp_proof = resp
            .headers()
            .get(&HEADER_RESPONSE_PROOF)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let resp_cipher = axum::body::to_bytes(resp.into_body(), 65_536)
            .await
            .unwrap();
        assert_eq!(
            resp_proof,
            compute_response_proof(
                &mac_key,
                202,
                "/api/decision/observe",
                client_nonce,
                &sn,
                &resp_cipher
            )
        );
        let ack: DecisionObserveAck =
            serde_json::from_slice(&hmac_ctr_xor(&enc_res_key, &resp_cipher)).unwrap();
        assert!(ack.accepted);
        assert_eq!(ack.observation_id, "obs_1234567890abcdef");

        // Graceful shutdown drains the admitted observation to WAL + EventStore before returning!
        broker.shutdown_observe_queue().await;

        assert_eq!(seen_chain_len.load(Ordering::SeqCst), 2);
        let metrics = broker.metrics_snapshot();
        assert_eq!(metrics.observe_admitted_total, 1);
        assert_eq!(metrics.observe_completed_total, 1);
        assert_eq!(metrics.observe_persist_errors_total, 0);

        let wal_items = outbox.peek_batch(10).unwrap();
        assert_eq!(wal_items.len(), 1);
        assert_eq!(
            wal_items[0].record.client_event_id,
            observe_client_event_id("host-a", "obs_1234567890abcdef")
        );
        assert_eq!(wal_items[0].record.raw["action"], "log");
        assert_eq!(wal_items[0].record.raw["latency_us"], 0);
        assert!(wal_items[0].record.raw["details"]["scoring_latency_ms"].is_string());
        assert_eq!(
            wal_items[0].record.raw["algorithm"],
            "sql_semantic_decision"
        );
        assert_eq!(
            wal_items[0].record.raw["details"]["evaluation_mode"],
            "async_observe"
        );
        assert_eq!(
            wal_items[0].record.raw["details"]["request_chain"],
            "fileupload(miss)->readfile(missx3)"
        );
        assert_eq!(store.recent(10, None, None).len(), 1);

        // Non-ASCII / malformed observation_id MUST be rejected with 400 (never panicking on truncate).
        let mut bad_obs = obs_req.clone();
        bad_obs.observation_id = "🔥".repeat(40);
        let (bad_status, bad_ack) = broker.enqueue_observe(bad_obs);
        assert_eq!(bad_status, StatusCode::BAD_REQUEST);
        assert!(!bad_ack.accepted);
        assert_eq!(bad_ack.reason, "invalid_observation_id");

        // After shutdown, new admissions return 503 cleanly.
        let (closed_status, closed_ack) = broker.enqueue_observe(obs_req.clone());
        assert_eq!(closed_status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!closed_ack.accepted);

        // Bounded queue full drops with 503 and increments observe_dropped_full_total.
        let (tx, _rx_held) = tokio::sync::mpsc::channel::<ObserveJob>(1);
        *broker.observe_tx.lock().unwrap() = Some(tx);
        let (s1, a1) = broker.enqueue_observe(obs_req.clone());
        assert_eq!(s1, StatusCode::ACCEPTED);
        assert!(a1.accepted);
        let (s2, a2) = broker.enqueue_observe(obs_req);
        assert_eq!(s2, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(a2.reason, "queue_full");
        assert_eq!(broker.metrics_snapshot().observe_dropped_full_total, 1);

        server.abort();
    }
}
