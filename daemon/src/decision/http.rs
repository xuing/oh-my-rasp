//! Loopback HTTP and peer-credential-checked Unix socket server for local Java agents.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::util::{constant_time_eq, hmac_ctr_xor};

use super::protocol::{
    DecisionEvaluateRequest, DecisionObserveRequest, HEADER_CAPABILITIES, HEADER_CLIENT_NONCE,
    HEADER_CLIENT_PROOF, HEADER_ENC, HEADER_REQUEST_PROOF, HEADER_RESPONSE_PROOF,
    HEADER_SERVER_NONCE, HEADER_SERVER_PROOF, HEADER_TIMESTAMP, HELLO_TIMESTAMP_SKEW_SECS,
    compute_challenge_proof, compute_hello_proof, compute_request_proof, compute_response_proof,
    derive_exchange_keys, is_valid_observation_id, now_unix_secs, single_header_str,
    single_nonce_header,
};
use super::{
    BROKER_CAPABILITIES, DECISION_SCHEMA_VERSION, DecisionBroker, MAX_EVALUATE_BODY_BYTES,
    PROTOCOL_ENC_V2,
};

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

async fn challenge_handler(
    State(broker): State<Arc<DecisionBroker>>,
    headers: HeaderMap,
) -> Response {
    let Some(client_nonce) = single_nonce_header(&headers, &HEADER_CLIENT_NONCE) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing or invalid X-OhMyRasp-Client-Nonce" })),
        )
            .into_response();
    };
    let Some(ts_raw) = single_header_str(&headers, &HEADER_TIMESTAMP) else {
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
    let Some(client_proof) = single_nonce_header(&headers, &HEADER_CLIENT_PROOF) else {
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
        resp_headers.insert(HEADER_SERVER_NONCE, val);
    }
    if let Ok(val) = HeaderValue::from_str(&proof) {
        resp_headers.insert(HEADER_SERVER_PROOF, val);
    }
    resp_headers.insert(
        HEADER_CAPABILITIES,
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
    let enc = single_header_str(&headers, &HEADER_ENC);
    let client_nonce = single_nonce_header(&headers, &HEADER_CLIENT_NONCE);
    let server_nonce = single_nonce_header(&headers, &HEADER_SERVER_NONCE);
    let req_proof = single_nonce_header(&headers, &HEADER_REQUEST_PROOF);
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
    resp_headers.insert(HEADER_ENC, HeaderValue::from_static(PROTOCOL_ENC_V2));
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
    let enc = single_header_str(&headers, &HEADER_ENC);
    let client_nonce = single_nonce_header(&headers, &HEADER_CLIENT_NONCE);
    let server_nonce = single_nonce_header(&headers, &HEADER_SERVER_NONCE);
    let req_proof = single_nonce_header(&headers, &HEADER_REQUEST_PROOF);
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
    resp_headers.insert(HEADER_ENC, HeaderValue::from_static(PROTOCOL_ENC_V2));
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
