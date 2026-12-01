//! Daemon configuration.
//!
//! Configuration is layered, lowest precedence first:
//!   1. Built-in defaults (see the `Default` impls below).
//!   2. An optional TOML file (`--config <path>` or `./ohmyrasp-daemon.toml`).
//!   3. Environment variables (`OHMYRASP_*` / `OHMYRASP_DAEMON_*`).
//!   4. Command-line flags (highest precedence).
//!
//! Every field has a sane default so the daemon runs standalone with zero
//! configuration: it tails the agent's default spool file and serves the
//! console on `127.0.0.1:7070` with the cloud uplink disabled.

use std::env::VarError;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde::Deserialize;

use crate::cli::Cli;
use crate::control::Mode;
use crate::decision::{DecisionModelConfig, parse_decision_bind};

/// Environment lookup used by [`Config::apply_env`]; `std::env::var` in
/// production.
type EnvLookup = dyn Fn(&str) -> std::result::Result<String, VarError>;

/// Default spool file written by the Java agent's `JsonEventLogger`.
pub const DEFAULT_SPOOL: &str = "/tmp/ohmyrasp-events.jsonl";
/// Default control file polled by the Java agent's runtime.
pub const DEFAULT_CONTROL: &str = "/tmp/ohmyrasp-control.json";

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub log: LogConfig,
    pub spool: SpoolConfig,
    pub control: ControlConfig,
    pub console: ConsoleConfig,
    pub cloud: CloudConfig,
    pub buffer: BufferConfig,
    pub store: StoreConfig,
    pub decision_model: DecisionModelConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    /// Tracing filter, e.g. `info`, `debug`, `ohmyrasp_daemon=debug`.
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
        }
    }
}

/// Default spool rotation threshold (100 MiB) when `[spool] rotate = true`.
pub const DEFAULT_SPOOL_MAX_BYTES: u64 = 104_857_600;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SpoolConfig {
    /// NDJSON event file the agent appends to.
    pub path: PathBuf,
    /// How often to poll the spool for new bytes.
    pub poll_interval_ms: u64,
    /// When true, replay the whole existing file on startup; otherwise resume
    /// from the persisted `(dev, ino, offset)` cursor (or current EOF if none).
    pub from_start: bool,
    /// Opt-in spool reclamation: when caught up past `max_bytes`, rename the
    /// spool to `<path>.draining`, finish draining in-flight writes, commit
    /// cursor, and unlink it. Off by default.
    pub rotate: bool,
    /// Byte threshold for opt-in spool reclamation (default 100 MiB).
    pub max_bytes: u64,
}

impl Default for SpoolConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from(DEFAULT_SPOOL),
            poll_interval_ms: 250,
            from_start: false,
            rotate: false,
            max_bytes: DEFAULT_SPOOL_MAX_BYTES,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ControlConfig {
    /// JSON control file the daemon owns and the agent polls.
    pub path: PathBuf,
    /// Initial mode written on startup if no control file exists yet.
    /// One of `off`, `monitor`, `block`.
    pub default_mode: String,
    /// Optional explicit Unix octal file mode (e.g. `"0640"` or `"0600"`).
    /// When omitted, defaults to `0600` under `/tmp` and `0640` elsewhere so
    /// a separate-UID JVM in the shared group can read the file without making
    /// it world-readable.
    pub file_mode: Option<String>,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from(DEFAULT_CONTROL),
            default_mode: "monitor".into(),
            file_mode: None,
        }
    }
}

impl ControlConfig {
    /// The parsed `default_mode`. A typo must fail startup: silently falling
    /// back to `monitor` would leave an operator who asked for `block`
    /// unprotected while the agent still logs detections.
    pub fn mode(&self) -> Result<Mode> {
        Mode::parse(&self.default_mode).ok_or_else(|| {
            anyhow!(
                "invalid control default_mode {:?}; expected off, monitor or block",
                self.default_mode
            )
        })
    }

    /// Effective Unix file mode for `control.json` and its `.bak` backup.
    pub fn effective_file_mode(&self) -> Result<u32> {
        match self.file_mode.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => crate::control::parse_file_mode(raw),
            _ => Ok(crate::control::default_file_mode(&self.path)),
        }
    }
}

/// Parse a console bind string: `"none"`, `"off"`, `"disabled"`, or empty disables TCP;
/// otherwise expects a `SocketAddr`.
pub fn parse_console_bind(raw: &str) -> Result<Option<SocketAddr>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("disabled")
    {
        return Ok(None);
    }
    let addr: SocketAddr = trimmed.parse().with_context(|| {
        format!("invalid console bind address {raw:?}; expected host:port or \"none\"")
    })?;
    Ok(Some(addr))
}

fn deserialize_console_bind<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<SocketAddr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(raw) => parse_console_bind(&raw).map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleConfig {
    /// TCP bind address, or `None` when disabled (e.g. `"none"` when using `unix_socket`).
    #[serde(deserialize_with = "deserialize_console_bind")]
    pub bind: Option<SocketAddr>,
    /// Optional Unix Domain Socket path for the local console.
    pub unix_socket: Option<PathBuf>,
    /// Optional octal Unix permissions for `unix_socket` (default `"0600"`).
    pub unix_socket_mode: Option<String>,
    /// Explicit Bearer auth token (normally supplied via `OHMYRASP_DAEMON_CONSOLE_TOKEN`).
    pub auth_token: Option<String>,
    /// Path to a file containing the Bearer auth token (whitespace trimmed).
    pub auth_token_file: Option<PathBuf>,
    /// Additional allowed `Host` header hostnames/IPs beyond loopback (`localhost`, `127.0.0.1`, `[::1]`).
    pub allowed_hosts: Vec<String>,
    /// Explicitly disable Bearer authentication on the TCP console (for local demos only).
    pub insecure_no_auth: bool,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        Self {
            bind: Some("127.0.0.1:7070".parse().expect("valid default addr")),
            unix_socket: None,
            unix_socket_mode: None,
            auth_token: None,
            auth_token_file: None,
            allowed_hosts: Vec::new(),
            insecure_no_auth: false,
        }
    }
}

impl ConsoleConfig {
    /// Effective Unix permissions for the console UDS socket (default `0600`).
    pub fn effective_unix_socket_mode(&self) -> Result<u32> {
        match self.unix_socket_mode.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => crate::control::parse_file_mode(raw),
            _ => Ok(0o600),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CloudConfig {
    /// When false the daemon runs fully offline; events stay local.
    pub enabled: bool,
    /// Base URL of the Go control plane, e.g. `http://127.0.0.1:18090`.
    pub backend_url: String,
    pub app_id: String,
    pub app_secret: String,
    pub environment_id: String,
    /// Reported host identity; defaults to the machine hostname.
    pub hostname: String,
    pub runtime: String,
    pub version: String,
    pub heartbeat_interval_s: u64,
    pub upload_interval_ms: u64,
    pub upload_batch_max: usize,
    pub request_timeout_s: u64,
}

impl Default for CloudConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            backend_url: String::new(),
            app_id: String::new(),
            app_secret: String::new(),
            environment_id: String::new(),
            hostname: hostname(),
            runtime: "java".into(),
            version: "unknown".into(),
            heartbeat_interval_s: 30,
            upload_interval_ms: 1000,
            upload_batch_max: 200,
            request_timeout_s: 5,
        }
    }
}

impl CloudConfig {
    /// The cloud uplink is usable only when explicitly enabled and the minimum
    /// identity fields are present (mirrors the Java `ControlPlaneConfig`).
    pub fn usable(&self) -> bool {
        self.enabled
            && !self.backend_url.trim().is_empty()
            && !self.app_id.trim().is_empty()
            && !self.app_secret.trim().is_empty()
            && !self.environment_id.trim().is_empty()
    }
}

/// Default cap on pending WAL outbox bytes (64 MiB).
pub const DEFAULT_MAX_PENDING_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BufferConfig {
    /// Working directory for the durable segmented WAL outbox, cursor, and identity state.
    pub dir: PathBuf,
    /// Max events retained in the WAL outbox before the oldest closed segment is evicted.
    pub max_pending: usize,
    /// Max bytes retained in the WAL outbox before the oldest closed segment is evicted.
    pub max_pending_bytes: u64,
}

impl Default for BufferConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("/tmp/ohmyrasp-daemon"),
            max_pending: 10_000,
            max_pending_bytes: DEFAULT_MAX_PENDING_BYTES,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StoreConfig {
    /// Recent events kept in memory for the console ring buffer.
    pub capacity: usize,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self { capacity: 2000 }
    }
}

impl Config {
    /// Build the effective configuration from file + env + CLI layers.
    pub fn load(cli: &Cli) -> Result<Self> {
        Self::load_with_env(cli, &|key| std::env::var(key))
    }

    /// [`Config::load`] with an injectable environment lookup, so tests can
    /// exercise the full layering without mutating the process environment.
    fn load_with_env(cli: &Cli, env: &EnvLookup) -> Result<Self> {
        let mut config = match Self::config_path(cli) {
            Some(path) => Self::from_file(&path)
                .with_context(|| format!("loading config file {}", path.display()))?,
            None => Self::default(),
        };
        config.apply_env(env)?;
        config.apply_cli(cli)?;
        config.control.mode()?;
        config.control.effective_file_mode()?;
        config.console.effective_unix_socket_mode()?;
        config.decision_model.validate()?;
        Ok(config)
    }

    fn config_path(cli: &Cli) -> Option<PathBuf> {
        if let Some(path) = &cli.config {
            return Some(path.clone());
        }
        let default = PathBuf::from("ohmyrasp-daemon.toml");
        default.exists().then_some(default)
    }

    fn from_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let raw_table: toml::Value = toml::from_str(&text)?;
        let mut config: Self = toml::from_str(&text)?;
        if let Some(dm_table) = raw_table
            .get("decision_model")
            .and_then(toml::Value::as_table)
        {
            config.decision_model.host_explicit = true;
            if dm_table.contains_key("bind") {
                config.decision_model.bind_explicit = true;
            }
        }
        Ok(config)
    }

    fn apply_env(&mut self, env: &EnvLookup) -> Result<()> {
        if let Ok(v) = env("OHMYRASP_DAEMON_LOG") {
            self.log.level = v;
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_SPOOL_PATH") {
            self.spool.path = v.into();
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_SPOOL_ROTATE") {
            self.spool.rotate = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_SPOOL_MAX_BYTES")
            && let Ok(bytes) = v.trim().parse::<u64>()
        {
            self.spool.max_bytes = bytes;
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_CONTROL_PATH") {
            self.control.path = v.into();
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_CONTROL_FILE_MODE") {
            self.control.file_mode = Some(v);
        }
        // Unlike the other keys, a non-UTF-8 value is kept (lossily) rather
        // than skipped, so validation rejects it instead of silently keeping
        // the built-in `monitor`.
        match env("OHMYRASP_DAEMON_DEFAULT_MODE") {
            Ok(v) => self.control.default_mode = v,
            Err(VarError::NotUnicode(raw)) => {
                self.control.default_mode = raw.to_string_lossy().into_owned();
            }
            Err(VarError::NotPresent) => {}
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_CONSOLE_BIND") {
            self.console.bind = parse_console_bind(&v)?;
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_CONSOLE_UNIX_SOCKET") {
            let trimmed = v.trim();
            self.console.unix_socket = (!trimmed.is_empty()).then(|| PathBuf::from(trimmed));
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_CONSOLE_UNIX_SOCKET_MODE") {
            self.console.unix_socket_mode = Some(v);
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_CONSOLE_TOKEN_FILE") {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                self.console.auth_token_file = None;
            } else {
                self.console.auth_token_file = Some(PathBuf::from(trimmed));
                // Env token-file overrides any lower-precedence inline token from TOML.
                self.console.auth_token = None;
            }
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_CONSOLE_TOKEN") {
            let trimmed = v.trim().to_string();
            if trimmed.is_empty() {
                self.console.auth_token = None;
            } else {
                self.console.auth_token = Some(trimmed);
                self.console.auth_token_file = None;
            }
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_CONSOLE_ALLOWED_HOSTS") {
            self.console.allowed_hosts = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_BUFFER_DIR") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                self.buffer.dir = PathBuf::from(trimmed);
            }
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_BUFFER_MAX_PENDING_BYTES")
            && let Ok(bytes) = v.trim().parse::<u64>()
        {
            self.buffer.max_pending_bytes = bytes;
        }
        if let Ok(v) = env("OHMYRASP_DAEMON_CLOUD_ENABLED") {
            self.cloud.enabled = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        if let Ok(v) = env("OHMYRASP_BACKEND_URL") {
            self.cloud.backend_url = v;
        }
        if let Ok(v) = env("OHMYRASP_APP_ID") {
            self.cloud.app_id = v;
        }
        if let Ok(v) = env("OHMYRASP_APP_SECRET") {
            self.cloud.app_secret = v;
        }
        if let Ok(v) = env("OHMYRASP_ENVIRONMENT_ID") {
            self.cloud.environment_id = v;
        }
        if let Ok(v) = env("OHMYRASP_HOSTNAME") {
            self.cloud.hostname = v;
        }
        if let Ok(v) = env("OHMYRASP_VERSION") {
            self.cloud.version = v;
        }
        self.apply_decision_env(env)?;
        Ok(())
    }

    fn apply_decision_env(&mut self, env: &EnvLookup) -> Result<()> {
        let parse_bool = |v: &str| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        };
        let split_csv = |v: &str| -> Vec<String> {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };
        let (prev_provider, prev_origin) = self.decision_model.effective_provider_origin();
        let mut env_set_api_key = false;
        let mut env_touched_decision = false;
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_ENABLED") {
            self.decision_model.enabled = parse_bool(&v);
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_BIND") {
            self.decision_model.bind = parse_decision_bind(&v)?;
            self.decision_model.bind_explicit = true;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_UNIX_SOCKET") {
            let trimmed = v.trim();
            self.decision_model.unix_socket = (!trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("none")
                && !trimmed.eq_ignore_ascii_case("off"))
            .then(|| PathBuf::from(trimmed));
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_UNIX_SOCKET_MODE") {
            let trimmed = v.trim();
            self.decision_model.unix_socket_mode = (!trimmed.is_empty()).then(|| trimmed.into());
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_BOOTSTRAP_PATH") {
            let trimmed = v.trim();
            self.decision_model.bootstrap_path = (!trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("none"))
            .then(|| PathBuf::from(trimmed));
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_PROVIDER") {
            self.decision_model.provider = v;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_ENDPOINT") {
            self.decision_model.endpoint = v;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_MODEL") {
            self.decision_model.model = v;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_API_KEY") {
            let trimmed = v.trim();
            self.decision_model.api_key = (!trimmed.is_empty()).then(|| trimmed.to_string());
            env_set_api_key = true;
            env_touched_decision = true;
        }
        if !env_set_api_key {
            let (next_provider, next_origin) = self.decision_model.effective_provider_origin();
            if next_provider != prev_provider || next_origin != prev_origin {
                self.decision_model.api_key = None;
            }
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_BLOCK_THRESHOLD") {
            self.decision_model.block_threshold = v.trim().parse::<f64>().with_context(|| {
                format!("invalid OHMYRASP_DECISION_MODEL_BLOCK_THRESHOLD {v:?}")
            })?;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_LOG_THRESHOLD") {
            self.decision_model.log_threshold = v
                .trim()
                .parse::<f64>()
                .with_context(|| format!("invalid OHMYRASP_DECISION_MODEL_LOG_THRESHOLD {v:?}"))?;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_TIMEOUT_MS") {
            self.decision_model.timeout_ms = v
                .trim()
                .parse::<u64>()
                .with_context(|| format!("invalid OHMYRASP_DECISION_MODEL_TIMEOUT_MS {v:?}"))?;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_FAIL_MODE") {
            self.decision_model.fail_mode = v;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_TRIGGER_MODE") {
            self.decision_model.trigger_mode = v;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_REQUIRE_SUSPICIOUS") {
            self.decision_model.require_suspicious = parse_bool(&v);
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_HOOKS") {
            self.decision_model.enabled_hooks = split_csv(&v);
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_URI_ALLOWLIST") {
            self.decision_model.uri_allowlist = split_csv(&v);
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_URI_EXCLUDELIST") {
            self.decision_model.uri_excludelist = split_csv(&v);
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_CACHE_TTL_SECS") {
            self.decision_model.cache_ttl_secs = v
                .trim()
                .parse::<u64>()
                .with_context(|| format!("invalid OHMYRASP_DECISION_MODEL_CACHE_TTL_SECS {v:?}"))?;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_CACHE_MAX_ENTRIES") {
            self.decision_model.cache_max_entries =
                v.trim().parse::<usize>().with_context(|| {
                    format!("invalid OHMYRASP_DECISION_MODEL_CACHE_MAX_ENTRIES {v:?}")
                })?;
            env_touched_decision = true;
        }
        if let Ok(v) = env("OHMYRASP_DECISION_MODEL_MAX_IN_FLIGHT") {
            self.decision_model.max_in_flight = v
                .trim()
                .parse::<usize>()
                .with_context(|| format!("invalid OHMYRASP_DECISION_MODEL_MAX_IN_FLIGHT {v:?}"))?;
            env_touched_decision = true;
        }
        if env_touched_decision {
            self.decision_model.host_explicit = true;
        }
        Ok(())
    }

    fn apply_cli(&mut self, cli: &Cli) -> Result<()> {
        if let Some(v) = &cli.spool {
            self.spool.path = v.clone();
        }
        if let Some(v) = &cli.control {
            self.control.path = v.clone();
        }
        if let Some(v) = &cli.default_mode {
            self.control.default_mode = v.clone();
        }
        if let Some(v) = &cli.console_bind {
            self.console.bind = parse_console_bind(v)?;
        }
        if let Some(v) = &cli.console_unix_socket {
            self.console.unix_socket = Some(v.clone());
        }
        if let Some(v) = &cli.console_token_file {
            self.console.auth_token_file = Some(v.clone());
            // CLI --console-token-file has highest precedence and overrides any
            // inline token configured via TOML or OHMYRASP_DAEMON_CONSOLE_TOKEN.
            self.console.auth_token = None;
        }
        if cli.insecure_no_auth {
            self.console.insecure_no_auth = true;
        }
        if let Some(v) = &cli.backend_url {
            self.cloud.backend_url = v.clone();
            self.cloud.enabled = true;
        }
        if cli.cloud {
            self.cloud.enabled = true;
        }
        if cli.from_start {
            self.spool.from_start = true;
        }
        let (prev_provider, prev_origin) = self.decision_model.effective_provider_origin();
        let mut cli_touched_decision = false;
        if let Some(v) = &cli.decision_bind {
            self.decision_model.bind = parse_decision_bind(v)?;
            self.decision_model.bind_explicit = true;
            cli_touched_decision = true;
        }
        if let Some(v) = &cli.decision_unix_socket {
            self.decision_model.unix_socket = Some(v.clone());
            cli_touched_decision = true;
        }
        if let Some(v) = &cli.decision_bootstrap {
            self.decision_model.bootstrap_path = Some(v.clone());
            cli_touched_decision = true;
        }
        if cli.decision_enabled {
            self.decision_model.enabled = true;
            cli_touched_decision = true;
        }
        if let Some(v) = &cli.decision_provider {
            self.decision_model.provider = v.clone();
            cli_touched_decision = true;
        }
        if let Some(v) = &cli.decision_endpoint {
            self.decision_model.endpoint = v.clone();
            cli_touched_decision = true;
        }
        if let Some(v) = &cli.decision_model {
            self.decision_model.model = v.clone();
            cli_touched_decision = true;
        }
        if cli_touched_decision {
            self.decision_model.host_explicit = true;
        }
        let (next_provider, next_origin) = self.decision_model.effective_provider_origin();
        if next_provider != prev_provider || next_origin != prev_origin {
            self.decision_model.api_key = None;
        }
        Ok(())
    }
}

/// Best-effort machine hostname; falls back to `"unknown"`.
pub fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
        })
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn config_from_args(args: &[&str]) -> Config {
        let cli =
            Cli::try_parse_from(std::iter::once("ohmyrasp-daemon").chain(args.iter().copied()))
                .expect("valid args");
        let mut config = Config::default();
        config.apply_cli(&cli).expect("valid cli");
        config
    }

    fn load(args: &[&str], env: &[(&str, &str)]) -> Result<Config> {
        let cli =
            Cli::try_parse_from(std::iter::once("ohmyrasp-daemon").chain(args.iter().copied()))
                .expect("valid args");
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::load_with_env(&cli, &move |key| {
            env.iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .ok_or(VarError::NotPresent)
        })
    }

    const MODE_ENV: &str = "OHMYRASP_DAEMON_DEFAULT_MODE";

    #[test]
    fn env_default_mode_is_applied() {
        let config = load(&[], &[(MODE_ENV, "block")]).unwrap();
        assert_eq!(config.control.mode().unwrap(), Mode::Block);
    }

    #[test]
    fn cli_default_mode_beats_env() {
        let config = load(&["--default-mode", "block"], &[(MODE_ENV, "off")]).unwrap();
        assert_eq!(config.control.mode().unwrap(), Mode::Block);
        // A valid flag also rescues an unusable env value.
        let config = load(&["--default-mode", "block"], &[(MODE_ENV, "")]).unwrap();
        assert_eq!(config.control.mode().unwrap(), Mode::Block);
    }

    #[test]
    fn load_rejects_invalid_env_default_mode() {
        for bad in ["", "  ", "blcok"] {
            let err = load(&[], &[(MODE_ENV, bad)]).unwrap_err().to_string();
            assert!(err.contains("default_mode"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn non_utf8_env_default_mode_is_rejected() {
        use std::os::unix::ffi::OsStringExt;
        let cli = Cli::try_parse_from(["ohmyrasp-daemon"]).unwrap();
        let err = Config::load_with_env(&cli, &|key| {
            if key == MODE_ENV {
                Err(VarError::NotUnicode(std::ffi::OsString::from_vec(
                    b"bl\xffck".to_vec(),
                )))
            } else {
                Err(VarError::NotPresent)
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("default_mode"), "{err}");
    }

    #[test]
    fn default_mode_is_monitor() {
        assert_eq!(Config::default().control.mode().unwrap(), Mode::Monitor);
    }

    #[test]
    fn cli_default_mode_overrides_builtin() {
        let config = config_from_args(&["--default-mode", "block"]);
        assert_eq!(config.control.mode().unwrap(), Mode::Block);
    }

    #[test]
    fn invalid_default_mode_is_rejected() {
        let config = config_from_args(&["--default-mode", "blcok"]);
        let err = config.control.mode().unwrap_err().to_string();
        assert!(err.contains("blcok"), "{err}");
    }

    #[test]
    fn toml_default_mode_is_read() {
        let config: Config = toml::from_str("[control]\ndefault_mode = \"off\"\n").unwrap();
        assert_eq!(config.control.mode().unwrap(), Mode::Off);
    }

    #[test]
    fn console_bind_none_and_unix_socket_config_work() {
        let config: Config = toml::from_str(
            r#"
[control]
path = "/run/ohmyrasp/control.json"
file_mode = "0640"
[console]
bind = "none"
unix_socket = "/run/ohmyrasp/daemon.sock"
allowed_hosts = ["rasp.internal"]
"#,
        )
        .unwrap();
        assert_eq!(config.console.bind, None);
        assert_eq!(
            config.console.unix_socket.as_deref(),
            Some(Path::new("/run/ohmyrasp/daemon.sock"))
        );
        assert_eq!(config.console.allowed_hosts, vec!["rasp.internal"]);
        assert_eq!(config.control.effective_file_mode().unwrap(), 0o640);
    }

    #[test]
    fn cli_and_env_console_security_options_layer() {
        let cfg = load(
            &[
                "--console-bind",
                "none",
                "--console-unix-socket",
                "/tmp/d.sock",
                "--insecure-no-auth",
            ],
            &[
                ("OHMYRASP_DAEMON_CONSOLE_TOKEN", "my-secret"),
                (
                    "OHMYRASP_DAEMON_CONSOLE_ALLOWED_HOSTS",
                    "host1.local, host2.local",
                ),
            ],
        )
        .unwrap();
        assert_eq!(cfg.console.bind, None);
        assert_eq!(
            cfg.console.unix_socket.as_deref(),
            Some(Path::new("/tmp/d.sock"))
        );
        assert_eq!(cfg.console.auth_token.as_deref(), Some("my-secret"));
        assert_eq!(
            cfg.console.allowed_hosts,
            vec!["host1.local", "host2.local"]
        );
        assert!(cfg.console.insecure_no_auth);
    }

    #[test]
    fn cli_console_token_file_overrides_env_and_toml_inline_token() {
        let dir = tempfile::tempdir().unwrap();
        let toml_path = dir.path().join("daemon.toml");
        let cli_token_path = dir.path().join("cli.token");
        let env_token_path = dir.path().join("env.token");
        std::fs::write(&cli_token_path, "cli-file-secret\n").unwrap();
        std::fs::write(&env_token_path, "env-file-secret\n").unwrap();
        std::fs::write(&toml_path, "[console]\nauth_token = \"toml-inline\"\n").unwrap();

        // 1. CLI --console-token-file overrides both TOML auth_token and env OHMYRASP_DAEMON_CONSOLE_TOKEN.
        let cfg = load(
            &[
                "--config",
                toml_path.to_str().unwrap(),
                "--console-token-file",
                cli_token_path.to_str().unwrap(),
            ],
            &[("OHMYRASP_DAEMON_CONSOLE_TOKEN", "env-inline")],
        )
        .unwrap();
        assert_eq!(cfg.console.auth_token, None);
        assert_eq!(cfg.console.auth_token_file, Some(cli_token_path.clone()));
        let resolved = crate::console::resolve_tcp_security(
            &cfg.console,
            dir.path(),
            "127.0.0.1:7070".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(
            resolved.security.bearer_token.as_deref(),
            Some("cli-file-secret")
        );

        // 2. Env OHMYRASP_DAEMON_CONSOLE_TOKEN_FILE overrides TOML inline auth_token when env inline is unset.
        let cfg_env_file = load(
            &["--config", toml_path.to_str().unwrap()],
            &[(
                "OHMYRASP_DAEMON_CONSOLE_TOKEN_FILE",
                env_token_path.to_str().unwrap(),
            )],
        )
        .unwrap();
        assert_eq!(cfg_env_file.console.auth_token, None);
        assert_eq!(cfg_env_file.console.auth_token_file, Some(env_token_path));
        let resolved_env = crate::console::resolve_tcp_security(
            &cfg_env_file.console,
            dir.path(),
            "127.0.0.1:7070".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(
            resolved_env.security.bearer_token.as_deref(),
            Some("env-file-secret")
        );
    }

    #[test]
    fn toml_and_env_preserve_decision_bind_and_explicit_host_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let toml_path = dir.path().join("daemon.toml");
        std::fs::write(
            &toml_path,
            "[decision_model]\nenabled = false\nbind = \"127.0.0.2:19855\"\n",
        )
        .unwrap();
        let from_toml = load(&["--config", toml_path.to_str().unwrap()], &[]).unwrap();
        assert!(from_toml.decision_model.host_explicit);
        assert!(from_toml.decision_model.bind_explicit);
        assert_eq!(
            from_toml.decision_model.bind,
            Some("127.0.0.2:19855".parse().unwrap())
        );

        let from_env_off = load(&[], &[("OHMYRASP_DECISION_MODEL_ENABLED", "false")]).unwrap();
        assert!(!from_env_off.decision_model.enabled);
        assert!(from_env_off.decision_model.host_explicit);
        assert!(!from_env_off.decision_model.bind_explicit);

        let untouched = load(&[], &[]).unwrap();
        assert!(!untouched.decision_model.host_explicit);
        assert!(!untouched.decision_model.bind_explicit);
    }
}
