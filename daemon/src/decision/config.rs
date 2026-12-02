//! Semantic decision-model configuration, validation, cloud/local patching, and bootstrap file helpers.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::util::atomic_write_file;

use super::endpoint::{
    normalized_origin, parse_endpoint_url, sanitize_endpoint_for_display,
    validate_cloud_endpoint_url,
};
use super::{
    DEFAULT_BLOCK_THRESHOLD, DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_TTL_SECS,
    DEFAULT_DECISION_BIND, DEFAULT_JEV_ENDPOINT, DEFAULT_JEV_MODEL, DEFAULT_LOG_THRESHOLD,
    DEFAULT_MAX_IN_FLIGHT, DEFAULT_OPENAI_DECISIONS_ENDPOINT, DEFAULT_OPENAI_DECISIONS_MODEL,
    DEFAULT_PROVIDER, DEFAULT_TIMEOUT_MS, MAX_CACHE_MAX_ENTRIES, MAX_CACHE_TTL_SECS,
    MAX_MAX_IN_FLIGHT, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS, SEMANTIC_HOOKS,
};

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

    pub(super) fn normalize_provider_and_endpoint(&mut self) -> Result<()> {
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

#[derive(Debug, Clone)]
pub(super) struct BrokerConfigState {
    /// Host-local baseline configuration (startup TOML/env/CLI + local console patches).
    /// Cloud overlays are NEVER copied into `host_baseline`, so local edits never make a
    /// cloud-selected endpoint permanent and key updates stay bound to the host baseline origin.
    pub(super) host_baseline: DecisionModelConfig,
    /// True when the host explicitly configured `[decision_model]` (via TOML, env, CLI, or local
    /// console), even with `enabled = false`. Preserved across cloud apply and withdrawal.
    pub(super) host_explicit: bool,
    /// Independent cloud policy overlay (`Some(patch)` while cloud supplies `config.decision_model`,
    /// `None` when absent or withdrawn).
    pub(super) cloud_overlay: Option<DecisionModelPatch>,
}

/// Derive the effective runtime configuration deterministically from the independent
/// `host_baseline` and optional `cloud_overlay`.
pub(super) fn derive_effective_config(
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

pub(super) fn apply_patch(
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
