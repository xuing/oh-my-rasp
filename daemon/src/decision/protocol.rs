//! Agent <-> daemon decision wire DTOs and HMAC-CTR-v2 authenticated encryption protocol.

use std::collections::BTreeMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, HeaderName};
use serde::{Deserialize, Serialize};

use crate::util::{hmac_sha256, hmac_sha256_hex, sha256_hex};

use super::DECISION_SCHEMA_VERSION;

pub(super) const HELLO_TIMESTAMP_SKEW_SECS: i64 = 60;
pub(super) const HEADER_CLIENT_NONCE: HeaderName =
    HeaderName::from_static("x-ohmyrasp-client-nonce");
pub(super) const HEADER_TIMESTAMP: HeaderName = HeaderName::from_static("x-ohmyrasp-timestamp");
pub(super) const HEADER_CLIENT_PROOF: HeaderName =
    HeaderName::from_static("x-ohmyrasp-client-proof");
pub(super) const HEADER_SERVER_NONCE: HeaderName =
    HeaderName::from_static("x-ohmyrasp-server-nonce");
pub(super) const HEADER_SERVER_PROOF: HeaderName =
    HeaderName::from_static("x-ohmyrasp-server-proof");
pub(super) const HEADER_CAPABILITIES: HeaderName =
    HeaderName::from_static("x-ohmyrasp-capabilities");
pub(super) const HEADER_REQUEST_PROOF: HeaderName =
    HeaderName::from_static("x-ohmyrasp-request-proof");
pub(super) const HEADER_RESPONSE_PROOF: HeaderName =
    HeaderName::from_static("x-ohmyrasp-response-proof");
pub(super) const HEADER_ENC: HeaderName = HeaderName::from_static("x-ohmyrasp-enc");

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
/// block (monitor mode or advisory-only scope). What stands beside `eval` is for the event the daemon
/// writes: it stays on the host, outside the scoring cache key and what the model is told.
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
    /// The peer of the request; empty outside one, or from an agent that does not send it.
    #[serde(default)]
    pub remote_addr: String,
}

/// Encrypted acknowledgement returned by `POST /api/decision/observe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionObserveAck {
    pub schema_version: u32,
    pub accepted: bool,
    pub observation_id: String,
    pub reason: String,
}

fn default_schema_version() -> u32 {
    DECISION_SCHEMA_VERSION
}

fn default_phase() -> String {
    "suspicious_miss".into()
}

/// What the decision model is told of the request. Not who sent it: the model judges what a call
/// does, and its provider is a third party. A `remote_addr` that an older agent sends is ignored.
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
    #[serde(default, deserialize_with = "crate::peer::without")]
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

#[derive(Debug, Clone)]
pub(super) struct ChallengeEntry {
    pub(super) client_nonce: String,
    pub(super) expires_at: Instant,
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

pub(super) fn single_nonce_header<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> Option<&'a str> {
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

pub(super) fn single_header_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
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

pub(super) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Validate caller-supplied `observation_id` at ingress (pure ASCII prevents UTF-8 truncation panics).
pub(super) fn is_valid_observation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
