//! Cloud control-plane HTTP client.
//!
//! This is the daemon's port of the Java agent's old `ControlPlaneClient`: the
//! daemon now owns the registration handshake, heartbeats, and policy pulls, and
//! is the only process that talks to the Go control plane. The agent no longer
//! phones home directly.

use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER};
use serde_json::Value;

use crate::config::CloudConfig;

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
    /// HTTP `401`, `403`, `404`: auth failure or unknown agent identity.
    /// Re-register on `404`; backoff + warn on `401`/`403` without dead-lettering.
    AuthOrIdentity { status: u16, body: String },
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
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::AuthOrIdentity { status: 404, .. })
    }
}

impl fmt::Display for UploadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermanentReject { status, body } => {
                write!(f, "permanent reject HTTP {status}: {body}")
            }
            Self::AuthOrIdentity { status, body } => {
                write!(f, "auth/identity HTTP {status}: {body}")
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

/// Classify a non-success HTTP response into a typed [`UploadError`].
pub fn classify_http_status(
    status: u16,
    retry_after_header: Option<&str>,
    body: String,
) -> UploadError {
    match status {
        400 | 413 | 422 => UploadError::PermanentReject { status, body },
        401 | 403 | 404 => UploadError::AuthOrIdentity { status, body },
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
        let body = serde_json::json!({
            "environment_id": self.cfg.environment_id,
            "hostname": self.cfg.hostname,
            "runtime": self.cfg.runtime,
            "version": self.cfg.version,
        });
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
    /// or a typed [`UploadError`] (including `404` when the server no longer
    /// recognizes `agent_id`).
    pub async fn heartbeat(&self, agent_id: &str) -> std::result::Result<Assignment, UploadError> {
        let resp = self
            .http
            .post(self.url(&format!("/agents/{}/heartbeat", encode_segment(agent_id))))
            .json(&serde_json::json!({ "status": "online" }))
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

    /// Pull the assigned policy document, if any. Returns `None` on 404.
    /// The daemon distributes it to the agent via the control file.
    pub async fn pull_policy(&self, agent_id: &str) -> Result<Option<String>> {
        let resp = self
            .http
            .get(self.url(&format!("/agents/{}/policy", encode_segment(agent_id))))
            .send()
            .await
            .context("policy request")?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("pull policy returned {status}: {text}");
        }
        Ok(Some(text))
    }

    /// Upload one enriched attack event, classifying non-2xx and network
    /// failures into typed [`UploadError`] variants.
    pub async fn upload_attack(
        &self,
        body: &Value,
        client_event_id: Option<&str>,
    ) -> std::result::Result<(), UploadError> {
        let mut req = self.http.post(self.url("/events/attack")).json(body);
        if let Some(id) = client_event_id
            && let Ok(val) = HeaderValue::from_str(id)
        {
            req = req.header(IDEMPOTENCY_KEY_HEADER, val);
        }
        let resp = req.send().await.map_err(|err| UploadError::Transient {
            status: None,
            message: format!("upload attack request: {err}"),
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
        for code in [401, 403, 404] {
            assert!(matches!(
                classify_http_status(code, None, "auth".into()),
                UploadError::AuthOrIdentity { status, .. } if status == code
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
}
