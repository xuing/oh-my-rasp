//! Cloud control-plane HTTP client.
//!
//! This is the daemon's port of the Java agent's old `ControlPlaneClient`: the
//! daemon now owns the registration handshake, heartbeats, and policy pulls, and
//! is the only process that talks to the Go control plane. The agent no longer
//! phones home directly.

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::CloudConfig;
use crate::identity_store::PolicyDocument;
use crate::model::{BatchEventItem, CloudIdentity};

const APP_ID_HEADER: &str = "X-OhMyRasp-App-ID";
const APP_SECRET_HEADER: &str = "X-OhMyRasp-App-Secret";
const IDEMPOTENCY_KEY_HEADER: &str = "X-Idempotency-Key";

/// Minimum and maximum clamped `Retry-After` delay for HTTP `429`.
pub const MIN_RETRY_AFTER_SECS: u64 = 1;
pub const MAX_RETRY_AFTER_SECS: u64 = 300;

/// Typed HTTP/network failure classification for cloud requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadError {
    /// HTTP `400`, `413`, `422`: payload permanently rejected — move to dead-letter.
    PermanentReject { status: u16, body: String },
    /// HTTP `404` with `error == "agent_not_found"`: the control plane no longer knows the
    /// `agent_id` — clear the persisted identity and register again. A `404` without it (a
    /// proxy, a route) says nothing about the agent.
    AgentNotFound { body: String },
    /// HTTP `404` (without `agent_not_found`) or `405`: endpoint not supported by a legacy API.
    EndpointUnsupported { status: u16, body: String },
    /// HTTP `401`, `403`: invalid application credentials — retain events and backoff without
    /// dead-lettering or re-registering.
    AuthRejected { status: u16, body: String },
    /// HTTP `429`: rate-limited; honor `Retry-After` clamped to `1s..300s`.
    RateLimited {
        retry_after: Option<Duration>,
        body: String,
    },
    /// HTTP `408`, `5xx`, or network/timeout error — retry with full-jitter backoff.
    Transient {
        status: Option<u16>,
        message: String,
    },
}

impl UploadError {
    pub fn is_agent_not_found(&self) -> bool {
        matches!(self, Self::AgentNotFound { .. })
    }
}

impl fmt::Display for UploadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermanentReject { status, body } => {
                write!(f, "permanent reject HTTP {status}: {body}")
            }
            Self::AgentNotFound { body } => {
                write!(f, "agent not found HTTP 404: {body}")
            }
            Self::EndpointUnsupported { status, body } => {
                write!(f, "endpoint unsupported HTTP {status}: {body}")
            }
            Self::AuthRejected { status, body } => {
                write!(f, "auth rejected HTTP {status}: {body}")
            }
            Self::RateLimited { retry_after, body } => match retry_after {
                Some(d) => write!(
                    f,
                    "rate limited HTTP 429 (retry-after {}s): {body}",
                    d.as_secs()
                ),
                None => write!(f, "rate limited HTTP 429: {body}"),
            },
            Self::Transient {
                status: Some(code),
                message,
            } => write!(f, "transient HTTP {code}: {message}"),
            Self::Transient {
                status: None,
                message,
            } => write!(f, "transient network error: {message}"),
        }
    }
}

impl std::error::Error for UploadError {}

/// Return true when a JSON error body carries `{"error": "agent_not_found"}`.
pub fn is_agent_not_found_body(body: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(body) else {
        return false;
    };
    val.get("error")
        .and_then(Value::as_str)
        .is_some_and(|code| code.eq_ignore_ascii_case("agent_not_found"))
}

/// Classify a non-success HTTP response into a typed [`UploadError`].
pub fn classify_http_status(
    status: u16,
    retry_after_header: Option<&str>,
    body: String,
) -> UploadError {
    match status {
        400 | 413 | 422 => UploadError::PermanentReject { status, body },
        401 | 403 => UploadError::AuthRejected { status, body },
        404 if is_agent_not_found_body(&body) => UploadError::AgentNotFound { body },
        404 | 405 => UploadError::EndpointUnsupported { status, body },
        429 => UploadError::RateLimited {
            retry_after: retry_after_header.and_then(parse_retry_after),
            body,
        },
        408 | 500..=599 => UploadError::Transient {
            status: Some(status),
            message: body,
        },
        other => UploadError::Transient {
            status: Some(other),
            message: body,
        },
    }
}

/// Parse an integer `Retry-After` header value in seconds, clamped to `1s..=300s`.
pub fn parse_retry_after(raw: &str) -> Option<Duration> {
    let secs = raw.trim().parse::<u64>().ok()?;
    Some(Duration::from_secs(
        secs.clamp(MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS),
    ))
}

/// Optional runtime diagnostics reported on `POST /api/v1/agents/{id}/heartbeat`
/// (`AgentRuntimeReport` in `api/api/openapi.yaml`). Explicitly omits `agent_args`.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct AgentRuntimeReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outside_request: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_policy_version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_write_refused: Option<bool>,
    /// The hook-miss counters, clamped to `0..=i64::MAX` as the rule-overhead counters are: the
    /// API reads them as signed 64-bit integers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_misses_count: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_misses_suppressed: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_line: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub java_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
}

/// The body of `POST /api/v1/agents/register`.
pub fn registration_body(cfg: &CloudConfig) -> Value {
    serde_json::json!({
        "environment_id": cfg.environment_id,
        "hostname": cfg.hostname,
        "runtime": cfg.runtime,
        "version": cfg.version,
    })
}

/// The body of `POST /api/v1/agents/{agent_id}/heartbeat`.
pub fn heartbeat_body(runtime_state: Option<&AgentRuntimeReport>) -> Value {
    let mut payload = serde_json::json!({ "status": "online" });
    if let Some(rs) = runtime_state
        && let Ok(val) = serde_json::to_value(rs)
    {
        payload["runtime_state"] = val;
    }
    payload
}

/// Envelope for `POST /api/v1/events/batch` (`SecurityEventBatchRequest`).
#[derive(Debug, Serialize)]
pub struct BatchEventRequest<'a> {
    pub application_id: &'a str,
    pub environment_id: &'a str,
    pub agent_id: &'a str,
    pub events: &'a [BatchEventItem],
}

/// Per-item rejection reported inside `SecurityEventBatchResponse`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct BatchRejection {
    pub index: usize,
    #[serde(default)]
    pub client_event_id: Option<String>,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
}

/// `202` response from `POST /api/v1/events/batch` (`SecurityEventBatchResponse`).
/// All three fields are required per `api/api/openapi.yaml` so truncated or
/// malformed responses never pass as full acceptance.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct BatchUploadResponse {
    pub accepted: usize,
    pub deduplicated: usize,
    pub rejected: Vec<BatchRejection>,
}

/// Validate a parsed `SecurityEventBatchResponse` against the number of events
/// sent: `accepted + deduplicated + rejected.len() == sent_count` and every
/// `rejected[i].index < sent_count` is unique.
pub fn validate_batch_response(
    resp: &BatchUploadResponse,
    sent_count: usize,
) -> std::result::Result<(), String> {
    let mut seen = HashSet::with_capacity(resp.rejected.len());
    for rej in &resp.rejected {
        if rej.index >= sent_count {
            return Err(format!(
                "batch rejection index {} out of bounds for sent_count {sent_count}",
                rej.index
            ));
        }
        if !seen.insert(rej.index) {
            return Err(format!("duplicate batch rejection index {}", rej.index));
        }
    }
    let total = resp
        .accepted
        .checked_add(resp.deduplicated)
        .and_then(|n| n.checked_add(resp.rejected.len()));
    if total != Some(sent_count) {
        return Err(format!(
            "batch response accounting mismatch: accepted({}) + deduplicated({}) + rejected({}) != sent({sent_count})",
            resp.accepted,
            resp.deduplicated,
            resp.rejected.len()
        ));
    }
    Ok(())
}

/// Clamp a non-negative `u64` telemetry counter into signed `int64` (`0..=i64::MAX`)
/// to match OpenAPI `integer` / `int64` bounds.
pub fn clamp_nonneg_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

/// One aggregated sample for `POST /api/v1/telemetry/rule-overhead`
/// (`RuleOverheadTelemetrySample` in `api/api/openapi.yaml`).
/// Counters are clamped to `0..=i64::MAX` to match OpenAPI signed `int64`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RuleOverheadSamplePayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<i64>,
    pub rule_id: String,
    pub hook: String,
    pub executions: i64,
    pub blocked: i64,
    pub total_ns: i64,
    pub max_ns: i64,
}

/// Envelope for `POST /api/v1/telemetry/rule-overhead`
/// (`RuleOverheadTelemetryRequest` in `api/api/openapi.yaml`).
#[derive(Debug, Serialize)]
pub struct RuleOverheadTelemetryRequest<'a> {
    pub application_id: &'a str,
    pub environment_id: &'a str,
    pub agent_id: &'a str,
    pub samples: &'a [RuleOverheadSamplePayload],
}

/// `202` response from `POST /api/v1/telemetry/rule-overhead`
/// (`RuleOverheadTelemetryResponse` in `api/api/openapi.yaml`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct RuleOverheadTelemetryResponse {
    #[serde(default)]
    pub accepted: usize,
}

/// Result of a registration or heartbeat: the assigned identity slice.
#[derive(Debug, Clone, Default)]
pub struct Assignment {
    pub agent_id: Option<String>,
    pub policy_id: Option<String>,
    pub policy_version: i64,
}

pub struct CloudClient {
    http: reqwest::Client,
    base: String,
    cfg: CloudConfig,
}

impl CloudClient {
    pub fn new(cfg: CloudConfig) -> Result<Self> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Ok(v) = HeaderValue::from_str(&cfg.app_id) {
            headers.insert(APP_ID_HEADER, v);
        }
        if let Ok(v) = HeaderValue::from_str(&cfg.app_secret) {
            headers.insert(APP_SECRET_HEADER, v);
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.request_timeout_s.max(1)))
            .connect_timeout(Duration::from_secs(3))
            .default_headers(headers)
            .user_agent("ohmyrasp-daemon")
            .build()
            .context("building HTTP client")?;
        Ok(Self {
            http,
            base: normalize_base(&cfg.backend_url),
            cfg,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    /// Register the host with the control plane and return its assigned identity.
    pub async fn register(&self) -> Result<Assignment> {
        let body = registration_body(&self.cfg);
        let resp = self
            .http
            .post(self.url("/agents/register"))
            .json(&body)
            .send()
            .await
            .context("register request")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("register returned {status}: {text}");
        }
        let value: Value = serde_json::from_str(&text).context("parsing register response")?;
        let agent_id = value.get("id").and_then(Value::as_str).map(str::to_string);
        if agent_id.as_deref().unwrap_or("").is_empty() {
            bail!("register response did not include id");
        }
        Ok(assignment_from(agent_id, &value))
    }

    /// Heartbeat for an already-registered agent; returns any updated assignment
    /// or a typed [`UploadError`] (returning [`UploadError::AgentNotFound`] on
    /// HTTP `404` so the caller clears persisted identity and re-registers).
    pub async fn heartbeat(
        &self,
        agent_id: &str,
        runtime_state: Option<&AgentRuntimeReport>,
    ) -> std::result::Result<Assignment, UploadError> {
        let payload = heartbeat_body(runtime_state);
        let resp = self
            .http
            .post(self.url(&format!("/agents/{}/heartbeat", encode_segment(agent_id))))
            .json(&payload)
            .send()
            .await
            .map_err(|err| UploadError::Transient {
                status: None,
                message: format!("heartbeat request: {err}"),
            })?;
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(classify_http_status(
                status.as_u16(),
                retry_after.as_deref(),
                text,
            ));
        }
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok(assignment_from(Some(agent_id.to_string()), &value))
    }

    /// Pull the policy document assigned to `agent_id`. A document is the only answer that
    /// replaces what is installed, and a `status: empty` document the only withdrawal; `404
    /// agent_not_found` is [`UploadError::AgentNotFound`] (register again). Every other answer
    /// is a failure and the daemon keeps what it installed: a bare `404`, a `200` that is no
    /// JSON object, or another `2xx`, can come from a proxy or a route as well as the control
    /// plane, and is no evidence that anything was withdrawn.
    pub async fn pull_policy(
        &self,
        agent_id: &str,
    ) -> std::result::Result<PolicyDocument, UploadError> {
        let resp = self
            .http
            .get(self.url(&format!("/agents/{}/policy", encode_segment(agent_id))))
            .send()
            .await
            .map_err(|err| UploadError::Transient {
                status: None,
                message: format!("policy request: {err}"),
            })?;
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let text = resp.text().await.map_err(|err| UploadError::Transient {
            status: Some(status.as_u16()),
            message: format!("policy response body read failed: {err}"),
        })?;
        if !status.is_success() {
            return Err(classify_http_status(
                status.as_u16(),
                retry_after.as_deref(),
                text,
            ));
        }
        if status != reqwest::StatusCode::OK {
            return Err(UploadError::Transient {
                status: Some(status.as_u16()),
                message: format!("a {status} answer to a policy pull serves no document"),
            });
        }
        PolicyDocument::parse(text).ok_or_else(|| UploadError::Transient {
            status: Some(status.as_u16()),
            message: "the policy response is not a JSON object".into(),
        })
    }

    /// Upload a batch of events (`<= 200` items, `< 2 MiB`) to `POST /api/v1/events/batch`.
    pub async fn upload_batch(
        &self,
        ident: &CloudIdentity,
        events: &[BatchEventItem],
    ) -> std::result::Result<BatchUploadResponse, UploadError> {
        let envelope = BatchEventRequest {
            application_id: &ident.app_id,
            environment_id: &ident.environment_id,
            agent_id: &ident.agent_id,
            events,
        };
        let resp = self
            .http
            .post(self.url("/events/batch"))
            .json(&envelope)
            .send()
            .await
            .map_err(|err| UploadError::Transient {
                status: None,
                message: format!("upload batch request: {err}"),
            })?;
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(classify_http_status(
                status.as_u16(),
                retry_after.as_deref(),
                text,
            ));
        }
        let text = resp.text().await.map_err(|err| UploadError::Transient {
            status: Some(status.as_u16()),
            message: format!("reading batch response body: {err}"),
        })?;
        let parsed: BatchUploadResponse =
            serde_json::from_str(&text).map_err(|err| UploadError::Transient {
                status: Some(status.as_u16()),
                message: format!("invalid batch response JSON: {err}"),
            })?;
        if let Err(reason) = validate_batch_response(&parsed, events.len()) {
            return Err(UploadError::Transient {
                status: Some(status.as_u16()),
                message: reason,
            });
        }
        Ok(parsed)
    }

    /// Upload one enriched event to `POST /api/v1/events/{event_type}` (used as
    /// legacy fallback when `/api/v1/events/batch` returns `404`/`405`).
    pub async fn upload_event(
        &self,
        event_type: &str,
        body: &Value,
        client_event_id: Option<&str>,
    ) -> std::result::Result<(), UploadError> {
        let mut req = self
            .http
            .post(self.url(&format!("/events/{}", encode_segment(event_type))))
            .json(body);
        if let Some(id) = client_event_id
            && let Ok(val) = HeaderValue::from_str(id)
        {
            req = req.header(IDEMPOTENCY_KEY_HEADER, val);
        }
        let resp = req.send().await.map_err(|err| UploadError::Transient {
            status: None,
            message: format!("upload {event_type} request: {err}"),
        })?;
        let status = resp.status();
        if !status.is_success() {
            let retry_after = resp
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let text = resp.text().await.unwrap_or_default();
            return Err(classify_http_status(
                status.as_u16(),
                retry_after.as_deref(),
                text,
            ));
        }
        Ok(())
    }

    /// Upload aggregated per-rule timing rollups to `POST /api/v1/telemetry/rule-overhead`
    /// (bypassing security event / PG outbox pipelines).
    pub async fn upload_rule_overhead(
        &self,
        ident: &CloudIdentity,
        samples: &[RuleOverheadSamplePayload],
    ) -> std::result::Result<RuleOverheadTelemetryResponse, UploadError> {
        let body = RuleOverheadTelemetryRequest {
            application_id: &ident.app_id,
            environment_id: &ident.environment_id,
            agent_id: &ident.agent_id,
            samples,
        };
        let resp = self
            .http
            .post(self.url("/telemetry/rule-overhead"))
            .json(&body)
            .send()
            .await
            .map_err(|err| UploadError::Transient {
                status: None,
                message: format!("upload rule-overhead telemetry request: {err}"),
            })?;
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(classify_http_status(
                status.as_u16(),
                retry_after.as_deref(),
                text,
            ));
        }
        let parsed: RuleOverheadTelemetryResponse =
            serde_json::from_str(&text).unwrap_or(RuleOverheadTelemetryResponse {
                accepted: samples.len(),
            });
        Ok(parsed)
    }
}

fn assignment_from(agent_id: Option<String>, value: &Value) -> Assignment {
    Assignment {
        agent_id,
        policy_id: value
            .get("policy_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        policy_version: value
            .get("policy_version")
            .and_then(Value::as_i64)
            .unwrap_or(0),
    }
}

/// Normalize a base URL to always end in `/api/v1` with no trailing slash,
/// matching the Java client's `endpoint()` behaviour.
pub fn normalize_base(raw: &str) -> String {
    let mut base = raw.trim().trim_end_matches('/').to_string();
    if !base.ends_with("/api/v1") {
        base.push_str("/api/v1");
    }
    base
}

/// Percent-encode a path segment's slashes, matching the Java `encodePath`.
fn encode_segment(value: &str) -> String {
    value.replace('/', "%2F")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_normalization() {
        assert_eq!(normalize_base("http://h:1/"), "http://h:1/api/v1");
        assert_eq!(normalize_base("http://h:1/api/v1"), "http://h:1/api/v1");
        assert_eq!(normalize_base("http://h:1/api/v1/"), "http://h:1/api/v1");
    }

    #[test]
    fn assignment_extraction() {
        let v = serde_json::json!({"policy_id": "p1", "policy_version": 4});
        let a = assignment_from(Some("a1".into()), &v);
        assert_eq!(a.agent_id.as_deref(), Some("a1"));
        assert_eq!(a.policy_id.as_deref(), Some("p1"));
        assert_eq!(a.policy_version, 4);
    }

    #[test]
    fn assignment_ignores_blank_policy_id() {
        let v = serde_json::json!({"policy_id": "", "policy_version": 0});
        let a = assignment_from(Some("a1".into()), &v);
        assert_eq!(a.policy_id, None);
        assert_eq!(a.policy_version, 0);
    }

    #[test]
    fn encode_segment_escapes_slashes() {
        assert_eq!(encode_segment("agent-123"), "agent-123");
        assert_eq!(encode_segment("a/b/c"), "a%2Fb%2Fc");
    }

    #[test]
    fn classifies_http_errors_and_clamps_retry_after() {
        for code in [400, 413, 422] {
            assert!(matches!(
                classify_http_status(code, None, "bad".into()),
                UploadError::PermanentReject { status, .. } if status == code
            ));
        }
        for code in [401, 403] {
            assert!(matches!(
                classify_http_status(code, None, "auth".into()),
                UploadError::AuthRejected { status, .. } if status == code
            ));
        }
        assert!(matches!(
            classify_http_status(
                404,
                None,
                r#"{"error":"agent_not_found","message":"agent not found"}"#.into()
            ),
            UploadError::AgentNotFound { .. }
        ));
        for (code, body) in [
            (404, "404 page not found"),
            (404, r#"{"error":"not_found"}"#),
            (405, "method not allowed"),
        ] {
            assert!(matches!(
                classify_http_status(code, None, body.into()),
                UploadError::EndpointUnsupported { status, .. } if status == code
            ));
        }
        assert_eq!(
            classify_http_status(429, Some("0"), "slow".into()),
            UploadError::RateLimited {
                retry_after: Some(Duration::from_secs(1)),
                body: "slow".into(),
            }
        );
        assert_eq!(
            classify_http_status(429, Some("42"), "slow".into()),
            UploadError::RateLimited {
                retry_after: Some(Duration::from_secs(42)),
                body: "slow".into(),
            }
        );
        assert_eq!(
            classify_http_status(429, Some("9999"), "slow".into()),
            UploadError::RateLimited {
                retry_after: Some(Duration::from_secs(300)),
                body: "slow".into(),
            }
        );
        for code in [408, 500, 502, 503, 504] {
            assert!(matches!(
                classify_http_status(code, None, "err".into()),
                UploadError::Transient { status: Some(s), .. } if s == code
            ));
        }
    }

    #[test]
    fn validate_batch_response_enforces_accounting_and_unique_in_bounds_indices() {
        // Exact match passes.
        let ok = BatchUploadResponse {
            accepted: 2,
            deduplicated: 1,
            rejected: vec![BatchRejection {
                index: 1,
                client_event_id: Some("evt_1".into()),
                code: "invalid".into(),
                message: "bad".into(),
            }],
        };
        assert!(validate_batch_response(&ok, 4).is_ok());

        // Mismatched total fails.
        let mismatch = BatchUploadResponse {
            accepted: 1,
            deduplicated: 0,
            rejected: vec![],
        };
        assert!(validate_batch_response(&mismatch, 2).is_err());

        // Out-of-bounds rejection index fails.
        let oob = BatchUploadResponse {
            accepted: 1,
            deduplicated: 0,
            rejected: vec![BatchRejection {
                index: 2,
                client_event_id: None,
                code: "invalid".into(),
                message: "oob".into(),
            }],
        };
        assert!(validate_batch_response(&oob, 2).is_err());

        // Duplicate rejection index fails.
        let dup = BatchUploadResponse {
            accepted: 0,
            deduplicated: 0,
            rejected: vec![
                BatchRejection {
                    index: 0,
                    client_event_id: None,
                    code: "a".into(),
                    message: "a".into(),
                },
                BatchRejection {
                    index: 0,
                    client_event_id: None,
                    code: "b".into(),
                    message: "b".into(),
                },
            ],
        };
        assert!(validate_batch_response(&dup, 2).is_err());

        // Missing required fields fail JSON deserialization.
        assert!(serde_json::from_str::<BatchUploadResponse>("{}").is_err());
        assert!(serde_json::from_str::<BatchUploadResponse>(r#"{"accepted":1}"#).is_err());
        assert!(
            serde_json::from_str::<BatchUploadResponse>(r#"{"accepted":1,"deduplicated":0"#)
                .is_err()
        );

        // Signed int64 counter clamping matches OpenAPI bounds.
        assert_eq!(clamp_nonneg_i64(0), 0);
        assert_eq!(clamp_nonneg_i64(42), 42);
        assert_eq!(clamp_nonneg_i64(i64::MAX as u64), i64::MAX);
        assert_eq!(clamp_nonneg_i64(u64::MAX), i64::MAX);
    }
}
