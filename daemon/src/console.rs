//! Local single-host console: a small HTTP surface that renders the embedded
//! dashboard and exposes JSON APIs for live attack logs, statistics, the
//! business-latency panel, and the algorithm/mode controls.
//!
//! It is intentionally dependency-light: one embedded HTML page that polls a
//! handful of JSON endpoints. No build step, no external assets.
//!
//! Security model:
//! - Optional Unix Domain Socket (`[console] unix_socket` / `--console-unix-socket`)
//!   allows disabling TCP completely and relying on OS filesystem permissions.
//! - On TCP binds, all `/api/*` endpoints (and `/metrics` on non-loopback binds)
//!   require constant-time `Authorization: Bearer <token>`, auto-generating a
//!   32-byte CSPRNG hex token into `<buffer.dir>/console.token` (`0600`) on
//!   loopback binds when no explicit token is configured.
//! - Non-loopback TCP binds fail closed at startup unless explicit auth is
//!   configured or `--insecure-no-auth` is passed.
//! - Every non-`/healthz` TCP request must carry an allowlisted `Host` header
//!   (defending against DNS rebinding), and mutating requests must pass CSRF
//!   validation (`Content-Type: application/json`, same-origin `Sec-Fetch-Site`
//!   and matching `Origin` when present).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::{Query, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN, WWW_AUTHENTICATE};
use axum::http::{HeaderName, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::get;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::ConsoleConfig;
use crate::control::{
    ControlNotDurable, ControlState, ControlStatus, ControlTooLarge, Controller, Mode,
    OutsideRequest,
};
use crate::decision::{DecisionBroker, DecisionModelPatch};
use crate::jvms::{Counts, Jvms, Report};
use crate::store::EventStore;
use crate::uploader::{CloudStatus, CloudStatusHandle};

/// Prometheus text exposition content type (version 0.0.4).
const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Effective HTTP security policy enforced by the console middleware.
#[derive(Debug, Clone)]
pub struct ConsoleSecurity {
    /// Expected Bearer token, or `None` when auth is disabled (UDS or `--insecure-no-auth`).
    pub bearer_token: Option<String>,
    /// Whether `/metrics` also requires Bearer auth (enabled on non-loopback TCP binds).
    pub auth_metrics: bool,
    /// Whether an allowlisted `Host` header is required (enabled on TCP binds).
    pub require_host: bool,
    /// Extra allowed hostnames/IPs beyond loopback (`localhost`, `127.0.0.1`, `[::1]`).
    pub allowed_hosts: Vec<String>,
}

impl ConsoleSecurity {
    /// Security policy for a Unix Domain Socket listener: OS socket permissions
    /// authenticate local peers; CSRF checks still run if browser headers appear.
    pub fn for_uds(allowed_hosts: Vec<String>) -> Self {
        Self {
            bearer_token: None,
            auth_metrics: false,
            require_host: false,
            allowed_hosts: normalize_allowed_hosts(allowed_hosts),
        }
    }
}

/// Output of resolving TCP console auth/security settings at startup.
#[derive(Debug, Clone)]
pub struct ResolvedTcpSecurity {
    pub security: ConsoleSecurity,
    /// Set when a fresh 32-byte CSPRNG token was written to `<buffer_dir>/console.token`.
    pub generated_token_path: Option<PathBuf>,
}

/// Resolve and validate security settings for a TCP console bind address.
///
/// Fails closed if `bind` is non-loopback without an explicit auth token or
/// `--insecure-no-auth`. On loopback binds with no explicit token configured,
/// generates a fresh 32-byte CSPRNG hex token into `<buffer_dir>/console.token`
/// (`0600`).
pub fn resolve_tcp_security(
    cfg: &ConsoleConfig,
    buffer_dir: &Path,
    bind: SocketAddr,
) -> Result<ResolvedTcpSecurity> {
    let is_loopback = bind.ip().is_loopback();
    let allowed_hosts = normalize_allowed_hosts(cfg.allowed_hosts.clone());

    if cfg.insecure_no_auth {
        tracing::warn!(
            %bind,
            "console authentication is DISABLED via --insecure-no-auth; do not expose this socket to untrusted users or networks"
        );
        return Ok(ResolvedTcpSecurity {
            security: ConsoleSecurity {
                bearer_token: None,
                auth_metrics: false,
                require_host: true,
                allowed_hosts,
            },
            generated_token_path: None,
        });
    }

    if let Some(token) = cfg
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(ResolvedTcpSecurity {
            security: ConsoleSecurity {
                bearer_token: Some(token.to_string()),
                auth_metrics: !is_loopback,
                require_host: true,
                allowed_hosts,
            },
            generated_token_path: None,
        });
    }

    if let Some(token_file) = &cfg.auth_token_file {
        let raw = crate::util::read_to_string_nofollow(token_file)
            .with_context(|| format!("reading console auth_token_file {}", token_file.display()))?;
        let token = raw.trim();
        if token.is_empty() {
            bail!(
                "console auth_token_file {} is empty; refusing to start without a token",
                token_file.display()
            );
        }
        return Ok(ResolvedTcpSecurity {
            security: ConsoleSecurity {
                bearer_token: Some(token.to_string()),
                auth_metrics: !is_loopback,
                require_host: true,
                allowed_hosts,
            },
            generated_token_path: None,
        });
    }

    if !is_loopback {
        bail!(
            "refusing to bind console on non-loopback address {bind} without authentication; \
             configure OHMYRASP_DAEMON_CONSOLE_TOKEN or [console] auth_token_file, \
             use --console-unix-socket, bind loopback, or pass --insecure-no-auth explicitly"
        );
    }

    crate::util::ensure_private_dir(buffer_dir, 0o700)
        .with_context(|| format!("preparing buffer directory {}", buffer_dir.display()))?;
    let token = crate::util::random_hex(32).context("generating console auth token")?;
    let token_path = buffer_dir.join("console.token");
    crate::util::atomic_write_file(&token_path, format!("{token}\n").as_bytes(), 0o600)
        .with_context(|| format!("writing generated console token {}", token_path.display()))?;

    Ok(ResolvedTcpSecurity {
        security: ConsoleSecurity {
            bearer_token: Some(token),
            auth_metrics: false,
            require_host: true,
            allowed_hosts,
        },
        generated_token_path: Some(token_path),
    })
}

/// A bound Unix Domain Socket listener alongside its inode-verified cleanup token.
#[cfg(unix)]
pub struct BoundUnixSocket {
    pub listener: tokio::net::UnixListener,
    pub cleanup: UnixSocketCleanup,
}

/// Removes a bound console Unix socket on shutdown only when `path` still points
/// to the exact socket inode `(dev, ino)` bound at startup.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct UnixSocketCleanup {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
impl UnixSocketCleanup {
    pub fn remove_if_owned(&self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && (meta.dev(), meta.ino()) == (self.dev, self.ino)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Bind a Unix Domain Socket listener safely with zero world-accessible window:
///
/// 1. Refuses if `path` is a non-socket or if a live listener responds to `connect()`.
/// 2. Creates a private `0700` sibling staging directory, binds inside it, applies
///    `mode` while shielded from other users, records `(dev, ino)`, atomically
///    `rename`s the socket into `path`, and removes the empty staging directory.
#[cfg(unix)]
pub fn bind_unix_socket(path: &Path, mode: u32) -> Result<BoundUnixSocket> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            std::fs::create_dir_all(p)
                .with_context(|| format!("creating unix socket directory {}", p.display()))?;
            p
        }
        _ => Path::new("."),
    };

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                bail!(
                    "refusing to remove non-socket path {} for console unix_socket",
                    path.display()
                );
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    bail!(
                        "console unix_socket {} is already in use by a live listener",
                        path.display()
                    );
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) =>
                {
                    // Stale socket inode with no active listener; will be atomically replaced.
                }
                Err(err) => {
                    bail!(
                        "cannot verify whether console unix_socket {} is stale ({err}); refusing to replace",
                        path.display()
                    );
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting unix socket path {}", path.display()));
        }
    }

    // Bind inside a private `0700` sibling staging dir so the socket is never
    // exposed with default umask permissions before `chmod` runs.
    let mut stage_dir = None;
    for _ in 0..8 {
        let suffix = crate::util::random_hex(4).context("generating unix socket staging dir")?;
        let candidate = parent.join(format!(".s.{suffix}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                crate::util::ensure_private_dir(&candidate, 0o700)?;
                stage_dir = Some(candidate);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "creating private staging directory for unix socket {}",
                        path.display()
                    )
                });
            }
        }
    }
    let stage_dir = stage_dir.ok_or_else(|| {
        anyhow::anyhow!("could not allocate private staging directory for unix socket")
    })?;
    let staged_sock = stage_dir.join("s");

    let bind_result = (|| -> Result<BoundUnixSocket> {
        let listener = tokio::net::UnixListener::bind(&staged_sock).with_context(|| {
            format!(
                "binding console unix socket in staging path {}",
                staged_sock.display()
            )
        })?;
        std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(mode))
            .with_context(|| {
                format!(
                    "setting mode {:04o} on staged unix socket {}",
                    mode,
                    staged_sock.display()
                )
            })?;
        let meta = std::fs::symlink_metadata(&staged_sock)?;
        let (dev, ino) = (meta.dev(), meta.ino());
        std::fs::rename(&staged_sock, path).with_context(|| {
            format!(
                "publishing console unix socket {} into place",
                path.display()
            )
        })?;
        Ok(BoundUnixSocket {
            listener,
            cleanup: UnixSocketCleanup {
                path: path.to_path_buf(),
                dev,
                ino,
            },
        })
    })();

    if bind_result.is_err() {
        let _ = std::fs::remove_file(&staged_sock);
    }
    let _ = std::fs::remove_dir(&stage_dir);
    bind_result
}

/// Shared application state handed to every console handler.
pub struct AppState {
    pub store: Arc<EventStore>,
    pub controller: Arc<Controller>,
    pub cloud_status: CloudStatusHandle,
    pub decision_broker: Arc<DecisionBroker>,
    pub jvms: Arc<Jvms>,
    pub spool_path: String,
    pub control_path: String,
    pub version: &'static str,
    pub security: ConsoleSecurity,
}

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/api/events", get(events))
        .route("/api/events/export-cases", get(export_cases))
        .route("/api/stats", get(stats))
        .route("/api/jvms", get(jvms))
        .route("/api/control", get(control_get).post(control_post))
        .route(
            "/api/decision/config",
            get(decision_config_get).post(decision_config_post),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}

async fn security_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    // Keep liveness probes open without requiring Host allowlisting or auth.
    if path == "/healthz" && req.method() == Method::GET {
        return next.run(req).await;
    }

    let headers = req.headers();

    // 1. Host header allowlist (DNS-rebinding defense).
    let raw_host = match extract_single_host(headers) {
        Ok(host) => host,
        Err(msg) => return forbidden(msg),
    };
    if state.security.require_host {
        let Some(host) = raw_host else {
            return forbidden("missing Host header");
        };
        if !host_allowed(host, &state.security.allowed_hosts) {
            return forbidden("forbidden Host header");
        }
    }

    // 2. CSRF defenses on mutating methods (POST /api/control).
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        if !has_json_content_type(headers) {
            return forbidden("forbidden Content-Type; expected application/json");
        }
        if let Some(fetch_site) = headers.get(&SEC_FETCH_SITE) {
            let Ok(site) = fetch_site.to_str() else {
                return forbidden("invalid Sec-Fetch-Site header");
            };
            let normalized = site.trim().to_ascii_lowercase();
            if normalized != "same-origin" && normalized != "none" {
                return forbidden("forbidden cross-site Sec-Fetch-Site");
            }
        }
        if let Some(origin_val) = headers.get(ORIGIN) {
            let Ok(origin) = origin_val.to_str() else {
                return forbidden("invalid Origin header");
            };
            if !origin_allowed(origin, raw_host, &state.security.allowed_hosts) {
                return forbidden("forbidden Origin header");
            }
        }
    }

    // 3. Bearer token authentication on /api/* (and /metrics on non-loopback binds).
    if let Some(expected) = &state.security.bearer_token {
        let protected = path == "/api"
            || path.starts_with("/api/")
            || (state.security.auth_metrics && path == "/metrics");
        if protected && !bearer_authorized(headers, expected) {
            return unauthorized();
        }
    }

    next.run(req).await
}

fn forbidden(msg: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(ApiError {
            error: msg.to_string(),
        }),
    )
        .into_response()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(WWW_AUTHENTICATE, "Bearer realm=\"ohmyrasp-daemon\"")],
        Json(ApiError {
            error: "unauthorized: missing or invalid Bearer token".into(),
        }),
    )
        .into_response()
}

fn extract_single_host(
    headers: &axum::http::HeaderMap,
) -> std::result::Result<Option<&str>, &'static str> {
    let mut iter = headers.get_all(HOST).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err("duplicate Host header");
    }
    first.to_str().map(Some).map_err(|_| "invalid Host header")
}

fn normalize_allowed_hosts(hosts: Vec<String>) -> Vec<String> {
    hosts
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect()
}

/// Parse an HTTP `Host` header value into `(lowercased_host, optional_port)`.
/// Rejects whitespace, credentials (`@`), path separators, or malformed ports.
fn parse_host_port(raw: &str) -> Option<(String, Option<u16>)> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'@' || b == b'/' || b == b'?' || b == b'#')
    {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        if addr.is_empty() {
            return None;
        }
        let host = format!("[{}]", addr.to_ascii_lowercase());
        if tail.is_empty() {
            return Some((host, None));
        }
        let port_str = tail.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }
    match raw.split_once(':') {
        Some((h, p)) => {
            if h.is_empty() || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port = p.parse::<u16>().ok()?;
            Some((h.to_ascii_lowercase(), Some(port)))
        }
        None => Some((raw.to_ascii_lowercase(), None)),
    }
}

fn host_allowed(raw_host: &str, allowed_hosts: &[String]) -> bool {
    let Some((host, port)) = parse_host_port(raw_host) else {
        return false;
    };
    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
        return true;
    }
    allowed_hosts.iter().any(|allowed| {
        if let Some((ah, ap)) = parse_host_port(allowed) {
            ah == host && (ap.is_none() || ap == port)
        } else {
            false
        }
    })
}

fn has_json_content_type(headers: &axum::http::HeaderMap) -> bool {
    let Some(raw) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

fn origin_allowed(origin: &str, raw_host: Option<&str>, allowed_hosts: &[String]) -> bool {
    let (default_port, authority) = if let Some(rest) = origin.strip_prefix("http://") {
        (80u16, rest)
    } else if let Some(rest) = origin.strip_prefix("https://") {
        (443u16, rest)
    } else {
        return false;
    };
    let Some((origin_host, origin_port)) = parse_host_port(authority) else {
        return false;
    };
    if !host_allowed(authority, allowed_hosts) {
        return false;
    }
    let Some(req_host_raw) = raw_host else {
        return true;
    };
    let Some((req_host, req_port)) = parse_host_port(req_host_raw) else {
        return false;
    };
    let eff_origin_port = origin_port.unwrap_or(default_port);
    let eff_req_port = req_port.unwrap_or(default_port);
    origin_host == req_host && eff_origin_port == eff_req_port
}

fn bearer_authorized(headers: &axum::http::HeaderMap, expected: &str) -> bool {
    let Some(raw) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some((scheme, token)) = raw.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let token = token.trim();
    if token.is_empty() {
        return false;
    }
    crate::util::constant_time_eq(token.as_bytes(), expected.as_bytes())
}

async fn index() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn healthz() -> &'static str {
    "ok"
}

/// Prometheus metrics endpoint. Exposes the cloud forwarder's drop/fail/upload
/// counters so an operator can alert on event loss — the same counters the
/// console shows as JSON, in the text exposition format scrapers understand.
async fn metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut body = render_metrics(&state.cloud_status.snapshot(), &state.controller.status());
    let jvms = state.jvms.report(state.controller.snapshot().mode).counts;
    render_jvms(&jvms, &mut body);
    state.decision_broker.append_prometheus_metrics(&mut body);
    ([(CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)], body)
}

/// Render the cloud status as Prometheus text exposition format.
fn render_metrics(status: &CloudStatus, control: &ControlStatus) -> String {
    let mut out = String::with_capacity(1024);
    let mut gauge = |name: &str, help: &str, value: i64| {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} gauge");
        let _ = writeln!(out, "{name} {value}");
    };
    gauge(
        "ohmyrasp_cloud_enabled",
        "Whether the cloud uplink is enabled (1) or the daemon runs standalone (0).",
        status.enabled as i64,
    );
    gauge(
        "ohmyrasp_cloud_connected",
        "Whether the last cloud interaction succeeded (1) or failed (0).",
        status.connected as i64,
    );
    gauge(
        "ohmyrasp_cloud_registered",
        "Whether the daemon has registered an agent identity with the control plane.",
        status.registered as i64,
    );
    gauge(
        "ohmyrasp_cloud_policy_version",
        "Version of the cloud-assigned policy currently held.",
        status.policy_version,
    );
    gauge(
        "ohmyrasp_control_write_refused",
        "Whether a cloud policy or a console change is refused (1) or not (0): the control document would be larger than the agents read, or the daemon rejects a cloud policy's decision-model configuration.",
        (control.policy_refused.is_some() || control.write_refused.is_some()) as i64,
    );
    gauge(
        "ohmyrasp_events_pending",
        "Detection events buffered awaiting upload.",
        status.pending as i64,
    );
    gauge(
        "ohmyrasp_events_held",
        "Events found at start-up waiting for another deployment (or for none known), which this daemon does not upload.",
        status
            .held_events
            .iter()
            .map(|held| held.pending as i64)
            .sum(),
    );

    let mut counter = |name: &str, help: &str, value: u64| {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} counter");
        let _ = writeln!(out, "{name} {value}");
    };
    counter(
        "ohmyrasp_events_uploaded_total",
        "Detection events successfully uploaded to the cloud control plane.",
        status.uploaded_total,
    );
    counter(
        "ohmyrasp_events_failed_total",
        "Upload attempts that failed and were retried.",
        status.failed_total,
    );
    counter(
        "ohmyrasp_events_dropped_total",
        "Detection events dropped because the outbox retention limit was exceeded.",
        status.dropped_total,
    );
    counter(
        "ohmyrasp_events_dead_lettered_total",
        "Detection events permanently rejected by the control plane and written to deadletter.ndjson.",
        status.dead_lettered_total,
    );
    out
}

fn render_jvms(counts: &Counts, out: &mut String) {
    let name = "ohmyrasp_jvms";
    let _ = writeln!(
        out,
        "# HELP {name} JVMs the daemon sees on this host, by whether the agent protects them. See /api/jvms."
    );
    let _ = writeln!(out, "# TYPE {name} gauge");
    for (protection, count) in [
        ("protected", counts.protected),
        ("not_protected", counts.not_protected),
        ("unknown", counts.unknown),
    ] {
        let _ = writeln!(out, "{name}{{protection=\"{protection}\"}} {count}");
    }
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    limit: Option<usize>,
    hook: Option<String>,
    action: Option<String>,
}

async fn events(State(state): State<Arc<AppState>>, Query(q): Query<EventsQuery>) -> Json<Value> {
    let limit = q.limit.unwrap_or(200).clamp(1, 2000);
    let hook = q.hook.as_deref().filter(|s| !s.is_empty());
    let action = q.action.as_deref().filter(|s| !s.is_empty());
    let events = state.store.recent(limit, hook, action);
    Json(json!({ "events": events, "count": events.len() }))
}

async fn export_cases(
    State(state): State<Arc<AppState>>,
    Query(q): Query<crate::case_export::ExportCasesQuery>,
) -> Json<Value> {
    let limit = q.limit.unwrap_or(200).clamp(1, 2000);
    let hook = q.hook.as_deref().filter(|s| !s.is_empty());
    let events = state.store.recent(limit, hook, None);
    Json(crate::case_export::export_cases(&events, &q))
}

fn redact_control_for_console(state: ControlState) -> ControlState {
    // AgentDecisionControl in control.json never carries broker tokens or transport paths;
    // secrets live solely in decision-broker.json (mode <= 0640).
    state
}

async fn stats(State(state): State<Arc<AppState>>) -> Json<Value> {
    // The document and the status of its last write in one snapshot.
    let (control, control_status) = state.controller.view();
    let outside_request = control.outside_request_view();
    let control = redact_control_for_console(control);
    Json(json!({
        "stats": state.store.stats(),
        "cloud": state.cloud_status.snapshot(),
        "outside_request": outside_request,
        "control": control,
        "control_status": control_status,
        "spool_path": state.spool_path,
        "control_path": state.control_path,
        "version": state.version,
    }))
}

/// The JVMs of this host as the last look found them. A request never causes a look.
async fn jvms(State(state): State<Arc<AppState>>) -> Json<Report> {
    Json(state.jvms.report(state.controller.snapshot().mode))
}

async fn control_get(State(state): State<Arc<AppState>>) -> Json<ControlState> {
    Json(redact_control_for_console(state.controller.snapshot()))
}

#[derive(Debug, Deserialize)]
struct ControlUpdate {
    mode: Option<String>,
    /// The host's `outside_request`: absent leaves it, null clears it (the agents return to the
    /// cloud's value or their start-up value), `block` or `log` sets it; anything else is a 400.
    #[serde(default, deserialize_with = "present")]
    outside_request: Option<Value>,
    #[serde(default)]
    algorithms: Option<BTreeMap<String, bool>>,
    #[serde(default)]
    custom_rules: Option<Vec<Value>>,
}

/// A member that is present, null included: `Some(Value::Null)` for null, `None` only when absent
/// (the field's default).
fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

#[derive(Debug, Serialize)]
struct ApiError {
    error: String,
}

async fn control_post(
    State(state): State<Arc<AppState>>,
    Json(update): Json<ControlUpdate>,
) -> Result<Json<ControlState>, (StatusCode, Json<ApiError>)> {
    let mode = match &update.mode {
        Some(raw) => match Mode::parse(raw) {
            Some(m) => Some(m),
            None => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ApiError {
                        error: format!("invalid mode: {raw}"),
                    }),
                ));
            }
        },
        None => None,
    };
    let outside_request = match &update.outside_request {
        None => None,
        Some(Value::Null) => Some(None),
        Some(raw) => match raw.as_str().and_then(OutsideRequest::parse) {
            Some(value) => Some(Some(value)),
            None => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ApiError {
                        error: format!(
                            "invalid outside_request: {raw} (expected block, log, or null to clear the host's setting)"
                        ),
                    }),
                ));
            }
        },
    };
    if let Some(rules) = &update.custom_rules
        && let Err(err) = crate::declarative::validate_custom_rules(rules)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ApiError {
                error: err.to_string(),
            }),
        ));
    }
    let map_write_err = |err: anyhow::Error| {
        let status = if err.downcast_ref::<ControlTooLarge>().is_some() {
            StatusCode::CONFLICT
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        (
            status,
            Json(ApiError {
                error: err.to_string(),
            }),
        )
    };
    let updated = state
        .controller
        .update_with(
            mode,
            outside_request,
            update.algorithms,
            update.custom_rules,
        )
        .map_err(map_write_err)?;
    Ok(Json(redact_control_for_console(updated)))
}

async fn decision_config_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "config": state.decision_broker.masked_config(),
        "evaluate_endpoint": state.decision_broker.evaluate_endpoint(),
        "evaluate_unix_socket": state.decision_broker.evaluate_unix_socket(),
        "metrics": state.decision_broker.metrics_snapshot(),
    }))
}

async fn decision_config_post(
    State(state): State<Arc<AppState>>,
    Json(patch): Json<DecisionModelPatch>,
) -> Result<Json<Value>, (StatusCode, Json<ApiError>)> {
    let pending = state
        .decision_broker
        .prepare_local_update(patch)
        .map_err(|err| {
            (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: err.to_string(),
                }),
            )
        })?;
    let warning = match state.controller.set_decision_model(pending.agent_control()) {
        Ok(_) => None,
        // The file the agents read holds the new projection: the broker follows it.
        Err(err) if err.is::<ControlNotDurable>() => {
            tracing::warn!(%err, "decision-model update applied; a power loss can undo it");
            Some(err.to_string())
        }
        Err(err) => {
            let status = if err.is::<ControlTooLarge>() {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return Err((
                status,
                Json(ApiError {
                    error: err.to_string(),
                }),
            ));
        }
    };
    let view = pending.commit();
    let mut body = json!({
        "config": view,
        "evaluate_endpoint": state.decision_broker.evaluate_endpoint(),
        "evaluate_unix_socket": state.decision_broker.evaluate_unix_socket(),
        "metrics": state.decision_broker.metrics_snapshot(),
    });
    if let Some(warning) = warning {
        body["warning"] = json!(warning);
    }
    Ok(Json(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt; // for `oneshot`

    const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn render_metrics_emits_prometheus_lines() {
        let status = CloudStatus {
            enabled: true,
            connected: true,
            registered: true,
            policy_version: 4,
            pending: 5,
            uploaded_total: 12,
            failed_total: 2,
            dropped_total: 7,
            dead_lettered_total: 3,
            ..Default::default()
        };
        let refused = ControlStatus {
            oversized_file_replaced: None,
            write_refused: None,
            policy_refused: Some(crate::control::WriteRefused {
                change: "policy",
                size_bytes: 2_000_000,
                limit_bytes: crate::control::MAX_CONTROL_BYTES,
                at: "t".into(),
                message: "m".into(),
                agents_apply_state: true,
                policy: None,
            }),
        };
        let text = render_metrics(&status, &refused);
        assert!(text.contains("ohmyrasp_control_write_refused 1"));
        assert!(
            render_metrics(&status, &ControlStatus::default())
                .contains("ohmyrasp_control_write_refused 0")
        );
        assert!(text.contains("ohmyrasp_events_held 0"));
        let held = CloudStatus {
            held_events: vec![
                crate::deployment::HeldEvents {
                    deployment: None,
                    dir: "/b".into(),
                    pending: 2,
                },
                crate::deployment::HeldEvents {
                    deployment: None,
                    dir: "/b/deployments/x".into(),
                    pending: 5,
                },
            ],
            ..status.clone()
        };
        assert!(
            render_metrics(&held, &ControlStatus::default()).contains("ohmyrasp_events_held 7")
        );
        assert!(text.contains("# TYPE ohmyrasp_events_dropped_total counter"));
        assert!(text.contains("ohmyrasp_events_dropped_total 7"));
        assert!(text.contains("# TYPE ohmyrasp_events_dead_lettered_total counter"));
        assert!(text.contains("ohmyrasp_events_dead_lettered_total 3"));
        assert!(text.contains("ohmyrasp_events_uploaded_total 12"));
        assert!(text.contains("ohmyrasp_events_failed_total 2"));
        assert!(text.contains("ohmyrasp_events_pending 5"));
        assert!(text.contains("ohmyrasp_cloud_enabled 1"));
        assert!(text.contains("ohmyrasp_cloud_policy_version 4"));
    }

    fn test_state_with_security(security: ConsoleSecurity) -> (tempfile::TempDir, Arc<AppState>) {
        let dir = tempfile::tempdir().unwrap();
        let controller =
            Controller::load_or_init(&dir.path().join("control.json"), Mode::Monitor).unwrap();
        let state = Arc::new(AppState {
            store: Arc::new(EventStore::new(10)),
            controller: Arc::new(controller),
            cloud_status: CloudStatusHandle::new(true),
            decision_broker: Arc::new(DecisionBroker::disabled()),
            jvms: Arc::new(Jvms::new()),
            spool_path: "/tmp/spool".into(),
            control_path: "/tmp/control".into(),
            version: "test",
            security,
        });
        (dir, state)
    }

    fn test_state() -> (tempfile::TempDir, Arc<AppState>) {
        test_state_with_security(ConsoleSecurity {
            bearer_token: Some(TEST_TOKEN.into()),
            auth_metrics: false,
            require_host: true,
            allowed_hosts: vec!["console.internal".into()],
        })
    }

    #[tokio::test]
    async fn metrics_endpoint_returns_200_and_expected_metric() {
        let (_dir, state) = test_state();
        let app = router(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .header(HOST, "127.0.0.1:7070")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let content_type = resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(content_type.starts_with("text/plain"), "got {content_type}");

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(
            text.contains("ohmyrasp_events_dropped_total"),
            "metrics body missing drop counter: {text}"
        );
    }

    #[tokio::test]
    async fn the_jvms_of_the_host_are_listed_for_whoever_has_the_token() {
        let (_dir, mut state) = test_state();
        let host = crate::jvms::tests::host_after_a_look();
        Arc::get_mut(&mut state).unwrap().jvms = Arc::new(host.jvms);
        let app = router(state.clone());

        let asked = Request::builder()
            .uri("/api/jvms")
            .header(HOST, "localhost:7070");
        let refused = app.clone().oneshot(asked.body(Body::empty()).unwrap());
        assert_eq!(refused.await.unwrap().status(), StatusCode::UNAUTHORIZED);

        let list = get_json(app.clone(), "/api/jvms").await;
        assert_eq!(
            list["counts"],
            json!({"protected": 1, "not_protected": 1, "unknown": 0})
        );
        assert_eq!((&list["sees"], &list["note"]), (&json!("host"), &json!("")));
        let first = &list["jvms"][0];
        assert_eq!(first["pid"], 20, "what needs somebody comes first");
        assert_eq!(first["program"], "shop.jar");
        assert_eq!(first["protection"], "not_protected");
        assert_eq!(first["reason"], "no_agent");
        assert!(first["advice"].as_str().unwrap().contains("-javaagent:"));
        assert!(!list.to_string().contains("hunter2"), "{list}");

        let mut metrics = String::new();
        render_jvms(&state.jvms.report(Mode::Off).counts, &mut metrics);
        assert!(metrics.contains("ohmyrasp_jvms{protection=\"not_protected\"} 2\n"));
        assert!(metrics.contains("ohmyrasp_jvms{protection=\"protected\"} 0\n"));

        let rows = DASHBOARD_HTML.split_once("function renderJvms(").unwrap().1;
        let rows = rows.split_once("async function refreshJvms(").unwrap().0;
        assert!(!rows.contains("innerHTML"), "names of processes are text");
    }

    async fn get_json(app: Router, uri: &str) -> Value {
        let resp = app
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(HOST, "localhost:7070")
                    .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// A refused control write is visible where the daemon reports its control state, and a
    /// console change that cannot be written is a conflict, not a server fault.
    #[tokio::test]
    async fn a_refused_control_write_is_reported_in_the_status_and_answered_with_a_conflict() {
        let (_dir, state) = test_state();
        let app = router(state.clone());
        let stats = get_json(app.clone(), "/api/stats").await;
        assert_eq!(stats["control_status"]["write_refused"], Value::Null);

        state
            .controller
            .set_policy(Some("a".repeat(crate::control::MAX_CONTROL_BYTES - 300)))
            .unwrap();
        let body = json!({ "algorithms": { "s".repeat(300): false } }).to_string();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/control")
                    .header(HOST, "localhost:7070")
                    .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        let stats = get_json(app, "/api/stats").await;
        let refused = &stats["control_status"]["write_refused"];
        assert_eq!(refused["change"], "update");
        assert_eq!(
            refused["limit_bytes"],
            json!(crate::control::MAX_CONTROL_BYTES)
        );
        assert!(refused["size_bytes"].as_u64().unwrap() > refused["limit_bytes"].as_u64().unwrap());
    }

    #[tokio::test]
    async fn custom_rules_and_mode_commit_together() {
        let (_dir, state) = test_state();
        let app = router(state.clone());
        let before = get_json(app.clone(), "/api/control").await;
        let (status, _) = post_control(
            app.clone(),
            json!({"mode":"off","custom_rules":[{"id":"sample","hook":"request",
            "arg_contains":"x".repeat(crate::control::MAX_CONTROL_BYTES)}]}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(get_json(app.clone(), "/api/control").await, before);
        let rules = json!([{"id":"sample","hook":"request","arg_contains":"report"}]);
        let (status, after) =
            post_control(app.clone(), json!({"mode":"monitor","custom_rules":rules})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            after["revision"].as_u64().unwrap(),
            before["revision"].as_u64().unwrap() + 1
        );
        assert_eq!(get_json(app, "/api/control").await["custom_rules"], rules);
    }

    async fn post_control(app: Router, body: Value) -> (StatusCode, Value) {
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/control")
                    .header(HOST, "localhost:7070")
                    .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    /// The console sets the host's `outside_request` as it sets the mode, clears it with null,
    /// leaves it when the member is absent, and refuses anything else, a non-string included, with
    /// 400 instead of writing it. `/api/stats` says what the agents apply and who decides it.
    #[tokio::test]
    async fn the_console_sets_clears_and_refuses_outside_request() {
        let (_dir, state) = test_state();
        let app = router(state.clone());
        assert!(
            get_json(app.clone(), "/api/control")
                .await
                .get("outside_request")
                .is_none(),
            "no host setting until the host sets one"
        );
        assert_eq!(
            get_json(app.clone(), "/api/stats").await["outside_request"]["effective"],
            "start-up"
        );

        let (status, body) = post_control(app.clone(), json!({ "outside_request": "LOG" })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["outside_request"], "log");
        assert_eq!(body["mode"], "monitor", "the mode is left as it was");
        let view = get_json(app.clone(), "/api/stats").await["outside_request"].clone();
        assert_eq!(
            (view["host"].clone(), view["effective"].clone()),
            (json!("log"), json!("log"))
        );

        let (status, _) = post_control(app.clone(), json!({ "mode": "block" })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            state.controller.snapshot().host_outside_request(),
            crate::control::HostOutsideRequest::Set(OutsideRequest::Log),
            "absent: left as it was"
        );

        for refused in [json!("sometimes"), json!(true), json!(7), json!({})] {
            let (status, body) =
                post_control(app.clone(), json!({ "outside_request": refused })).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
            assert!(
                body["error"].as_str().unwrap().contains("outside_request"),
                "{refused}"
            );
        }
        assert_eq!(
            state.controller.snapshot().host_outside_request(),
            crate::control::HostOutsideRequest::Set(OutsideRequest::Log),
            "unchanged"
        );

        let (status, body) = post_control(app.clone(), json!({ "outside_request": null })).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.get("outside_request").is_none(), "cleared: {body}");
    }

    #[tokio::test]
    async fn api_requires_bearer_auth_while_healthz_and_shell_stay_open() {
        let (_dir, state) = test_state();
        let app = router(state);

        // /healthz stays open without Host allowlist or Bearer token.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(HOST, "10.0.0.5:7070")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // GET / HTML shell stays open on an allowlisted Host without Bearer token.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(HOST, "localhost:7070")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // /api/* rejects missing or wrong Bearer token with 401.
        for auth in [None, Some("Bearer wrong-token"), Some("Basic dXNlcjpwYXNz")] {
            let mut req = Request::builder()
                .uri("/api/control")
                .header(HOST, "localhost:7070");
            if let Some(hdr) = auth {
                req = req.header(AUTHORIZATION, hdr);
            }
            let resp = app
                .clone()
                .oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{auth:?}");
            assert!(resp.headers().contains_key(WWW_AUTHENTICATE));
        }

        // POST /api/control without token -> 401.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/control")
                    .header(HOST, "localhost:7070")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"mode":"off"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejects_forged_host_origin_sec_fetch_site_and_content_type_with_403() {
        let (_dir, state) = test_state();
        let app = router(state);

        // Forged Host header (DNS rebinding) -> 403 even with valid token.
        for bad_host in [
            "evil.com",
            "evil.com:7070",
            "localhost@evil.com",
            "127.0.0.1:abc",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/stats")
                        .header(HOST, bad_host)
                        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "host={bad_host}");
        }

        // Explicitly allowlisted host succeeds.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats")
                    .header(HOST, "console.internal:7070")
                    .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Forged Origin on POST /api/control -> 403.
        for bad_origin in [
            "http://evil.com",
            "https://evil.com:7070",
            "http://localhost:9999",
            "http://localhost:7070/evil",
            "null",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/control")
                        .header(HOST, "localhost:7070")
                        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                        .header(CONTENT_TYPE, "application/json")
                        .header(ORIGIN, bad_origin)
                        .body(Body::from(r#"{"mode":"off"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "origin={bad_origin}");
        }

        // Cross-site Sec-Fetch-Site -> 403.
        for bad_site in ["cross-site", "same-site"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/control")
                        .header(HOST, "localhost:7070")
                        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                        .header(CONTENT_TYPE, "application/json")
                        .header(&SEC_FETCH_SITE, bad_site)
                        .body(Body::from(r#"{"mode":"off"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "site={bad_site}");
        }

        // Non-JSON Content-Type on POST /api/control -> 403.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/control")
                    .header(HOST, "localhost:7070")
                    .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(CONTENT_TYPE, "text/plain")
                    .body(Body::from(r#"{"mode":"off"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Matching Origin + same-origin Sec-Fetch-Site + JSON Content-Type + Bearer -> 200.
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/control")
                    .header(HOST, "localhost:7070")
                    .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(CONTENT_TYPE, "application/json; charset=utf-8")
                    .header(ORIGIN, "http://localhost:7070")
                    .header(&SEC_FETCH_SITE, "same-origin")
                    .body(Body::from(r#"{"mode":"block"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn resolve_tcp_security_fails_closed_on_non_loopback_and_generates_0600_token_on_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let buf_dir = dir.path().join("state");

        // Non-loopback without auth -> fail closed.
        let cfg = ConsoleConfig::default();
        let err = resolve_tcp_security(&cfg, &buf_dir, "0.0.0.0:7070".parse().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("non-loopback"), "{err}");

        // Non-loopback with explicit --insecure-no-auth -> allowed (no token).
        let insecure_cfg = ConsoleConfig {
            insecure_no_auth: true,
            ..ConsoleConfig::default()
        };
        let resolved =
            resolve_tcp_security(&insecure_cfg, &buf_dir, "0.0.0.0:7070".parse().unwrap()).unwrap();
        assert!(resolved.security.bearer_token.is_none());

        // Non-loopback with explicit token -> allowed and protects /metrics too.
        let token_cfg = ConsoleConfig {
            auth_token: Some("explicit-secret".into()),
            ..ConsoleConfig::default()
        };
        let resolved =
            resolve_tcp_security(&token_cfg, &buf_dir, "0.0.0.0:7070".parse().unwrap()).unwrap();
        assert_eq!(
            resolved.security.bearer_token.as_deref(),
            Some("explicit-secret")
        );
        assert!(resolved.security.auth_metrics);

        // Loopback without explicit token -> auto-generates 32-byte (64 hex chars) 0600 token file.
        let resolved =
            resolve_tcp_security(&cfg, &buf_dir, "127.0.0.1:7070".parse().unwrap()).unwrap();
        let token = resolved.security.bearer_token.expect("generated token");
        assert_eq!(token.len(), 64);
        let token_path = resolved.generated_token_path.expect("token path");
        assert_eq!(std::fs::read_to_string(&token_path).unwrap().trim(), token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_domain_socket_serves_control_updates_without_tcp() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (dir, state) = test_state_with_security(ConsoleSecurity::for_uds(Vec::new()));
        let sock_path = dir.path().join("daemon.sock");
        let bound = bind_unix_socket(&sock_path, 0o600).unwrap();
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let listener = bound.listener;
        let cleanup = bound.cleanup;
        let app = router(state.clone());
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    while !*rx.borrow_and_update() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await
                .unwrap();
        });

        let mut stream = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        let body = r#"{"mode":"block"}"#;
        let req = format!(
            "POST /api/control HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "unexpected UDS response: {resp}"
        );
        assert!(resp.contains("\"mode\":\"block\""), "{resp}");
        assert_eq!(state.controller.snapshot().mode, Mode::Block);

        let _ = tx.send(true);
        let _ = server.await;
        cleanup.remove_if_owned();
        assert!(!sock_path.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_refuses_live_listener_replaces_stale_and_verifies_inode_on_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("daemon.sock");

        // 1. Live listener prevents a second daemon from unlinking its socket.
        let first = bind_unix_socket(&sock_path, 0o600).unwrap();
        let err = bind_unix_socket(&sock_path, 0o600)
            .err()
            .expect("second bind must refuse live listener");
        assert!(err.to_string().contains("live listener"), "{err:#}");
        assert!(sock_path.exists());

        // 2. Dropping the first listener leaves a stale socket; a new bind replaces it cleanly.
        let first_cleanup = first.cleanup;
        drop(first.listener);
        let second = bind_unix_socket(&sock_path, 0o600).unwrap();

        // 3. Stale cleanup token from the first socket must NOT unlink the second socket's inode!
        first_cleanup.remove_if_owned();
        assert!(
            sock_path.exists(),
            "old cleanup token must not remove a replaced socket inode"
        );

        // 4. Owner cleanup token removes its own socket inode.
        drop(second.listener);
        second.cleanup.remove_if_owned();
        assert!(!sock_path.exists());
    }

    #[test]
    fn dashboard_avoids_action_html_injection_and_other_toggle() {
        assert!(
            !DASHBOARD_HTML.contains(r#"class="act ${act}""#),
            "action must not be interpolated unescaped into HTML class attributes"
        );
        assert!(DASHBOARD_HTML.contains("function actClass("));
        assert!(DASHBOARD_HTML.contains("a.key === '(other)'"));
        let editor = DASHBOARD_HTML
            .split_once("async function editRules(")
            .unwrap()
            .1
            .split_once("async function postControl(")
            .unwrap()
            .0;
        assert!(editor.contains("consoleJson('/api/control', options)"));
        assert!(editor.contains("JSON.stringify({custom_rules:rules})"));
        assert!(editor.contains("editor.value = JSON.stringify"));
        assert!(!editor.contains("innerHTML"));
        assert!(DASHBOARD_HTML.contains("consoleJson('/api/events/export-cases?' + params)"));
        // Verify rule_timings panel renders via DOM createElement/textContent with zero innerHTML.
        let rt_fn_start = DASHBOARD_HTML
            .find("function renderRuleTimings(")
            .expect("renderRuleTimings present in dashboard.html");
        let rt_fn_end = DASHBOARD_HTML[rt_fn_start..]
            .find("async function tick(")
            .expect("tick follows renderRuleTimings");
        let rt_fn = &DASHBOARD_HTML[rt_fn_start..rt_fn_start + rt_fn_end];
        assert!(rt_fn.contains("document.createElement("));
        assert!(rt_fn.contains(".textContent"));
        assert!(
            !rt_fn.contains("innerHTML"),
            "renderRuleTimings must never interpolate untrusted rule strings into innerHTML"
        );
    }

    #[tokio::test]
    async fn api_stats_exposes_aggregated_rule_timings() {
        let (_dir, state) = test_state();
        state
            .store
            .record_rule_timing(&crate::model::RuleTimingBatch {
                window_ms: 30_000,
                bucket_start: None,
                rules: vec![crate::model::RuleTimingSample {
                    hook: "sql".into(),
                    algorithm: "<script>alert(1)</script>".into(),
                    executions: 250,
                    blocked: 2,
                    total_ns: 12_500_000,
                    max_ns: 300_000,
                }],
            });

        let app = router(state);
        let body = get_json(app, "/api/stats").await;
        let timings = body["stats"]["rule_timings"]
            .as_array()
            .expect("stats.rule_timings array");
        assert_eq!(timings.len(), 1);
        assert_eq!(timings[0]["hook"], json!("sql"));
        assert_eq!(timings[0]["algorithm"], json!("<script>alert(1)</script>"));
        assert_eq!(timings[0]["executions"], json!(250));
        assert_eq!(timings[0]["blocked"], json!(2));
        assert_eq!(timings[0]["total_ns"], json!(12_500_000));
        assert_eq!(timings[0]["max_ns"], json!(300_000));
        assert!((timings[0]["avg_us"].as_f64().unwrap() - 50.0).abs() < 1e-6);
    }

    /// A decision-model update whose control file is renamed into place but whose directory
    /// cannot be synced is applied: the agents read the new projection, so the broker follows
    /// it, and the answer says a power loss can undo it.
    #[tokio::test]
    async fn a_decision_model_update_the_control_file_holds_is_applied_even_unsynced() {
        use crate::util::crash::{self, Fate};
        let (_dir, state) = test_state();
        state
            .decision_broker
            .set_bound_addr("127.0.0.1:19801".parse().unwrap());
        let app = router(state.clone());
        crash::plan(|path, _| {
            if path.ends_with("control.json") {
                Fate::Unsynced
            } else {
                Fate::Made
            }
        });
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/decision/config")
                    .header(HOST, "127.0.0.1:7070")
                    .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "enabled": true, "provider": "jev", "api_key": "tsai_key" })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        crash::allow_writes(None);
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 65_536)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            body["warning"].as_str().is_some_and(|w| !w.is_empty()),
            "{body}"
        );
        assert!(state.controller.snapshot().decision_model.unwrap().enabled);
        assert!(state.decision_broker.config_snapshot().enabled);
    }

    #[tokio::test]
    async fn decision_config_masks_api_key_and_rejects_decision_token_on_admin_routes() {
        let (_dir, state) = test_state();
        state
            .decision_broker
            .set_bound_addr("127.0.0.1:19801".parse().unwrap());
        let decision_token = state.decision_broker.evaluate_token().to_string();
        let app = router(state.clone());

        // Evaluate-only decision_token MUST be rejected on admin /api/control and /api/decision/config.
        for path in ["/api/control", "/api/decision/config"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header(HOST, "127.0.0.1:7070")
                        .header(AUTHORIZATION, format!("Bearer {decision_token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "decision_token must never authenticate admin route {path}"
            );
        }

        // Admin token updates /api/decision/config; response masks api_key and control.json gets evaluate projection without upstream api_key.
        let post_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/decision/config")
                    .header(HOST, "127.0.0.1:7070")
                    .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_string(&json!({
                            "enabled": true,
                            "provider": "jev",
                            "api_key": "tsai_super_secret_token",
                            "block_threshold": 0.90,
                            "log_threshold": 0.55
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(post_resp.into_body(), 65_536)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!text.contains("tsai_super_secret_token"));
        let body: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(body["config"]["api_key_configured"], json!(true));
        assert_eq!(body["config"]["enabled"], json!(true));

        let ctrl = state.controller.snapshot();
        let dm = ctrl
            .decision_model
            .expect("decision_model published to control.json");
        assert!(dm.enabled);
        let dm_json = serde_json::to_string(&dm).unwrap();
        assert!(!dm_json.contains(&decision_token));
        assert!(!dm_json.contains("token"));
        assert!(!dm_json.contains("endpoint"));
        assert_ne!(decision_token, TEST_TOKEN);

        // /api/control and /api/stats MUST never leak the broker's decision_token.
        for path in ["/api/control", "/api/stats"] {
            let get_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(path)
                        .header(HOST, "127.0.0.1:7070")
                        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(get_resp.status(), StatusCode::OK);
            let get_bytes = axum::body::to_bytes(get_resp.into_body(), 65_536)
                .await
                .unwrap();
            let get_text = String::from_utf8(get_bytes.to_vec()).unwrap();
            assert!(
                !get_text.contains(&decision_token),
                "{path} must never expose broker decision_token: {get_text}"
            );
            assert!(
                !get_text.contains("\"token\""),
                "{path} must not contain a token field in control.decision_model: {get_text}"
            );
        }
    }

    #[tokio::test]
    async fn export_cases_requires_bearer_auth_and_redacts_secrets() {
        let (_dir, state) = test_state();
        let app = router(state.clone());
        let ev = crate::model::AgentEvent::parse_line(
            1,
            "2026-12-02T00:00:00Z".into(),
            r#"{"kind":"detection","hook":"sql","algorithm":"sql_userinput","action":"block","confidence":95,"message":"Blocked Bearer supersecret999","request":{"headers":{"cookie":"JSESSIONID=topsecret"}}}"#,
        )
        .unwrap();
        state.store.record(&ev);

        // Unauthenticated -> 401.
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/events/export-cases?kind=benign")
                    .header(HOST, "127.0.0.1:7070")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Authenticated -> 200 with redacted output.
        let authed = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/events/export-cases?kind=benign")
                    .header(HOST, "127.0.0.1:7070")
                    .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(authed.into_body(), 65_536)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!text.contains("supersecret999"));
        assert!(!text.contains("JSESSIONID=topsecret"));
        let body: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(body["count"], json!(1));
        assert_eq!(body["cases"][0]["kind"], json!("benign"));
    }
}
