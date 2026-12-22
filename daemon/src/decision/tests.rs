use super::circuit::*;
use super::config::*;
use super::endpoint::*;
use super::http::*;
use super::observe::*;
use super::protocol::*;
use super::provider::*;
use super::*;
use crate::outbox::Outbox;
use crate::store::EventStore;
use crate::util::hmac_ctr_xor;
use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_LENGTH};
use axum::http::{HeaderMap, Request as HttpRequest};
use axum::response::Json;
use axum::routing::post;
use serde_json::json;
use tokio::net::TcpListener;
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
        .insert("referer".into(), "https://app.example/admin".into());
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

/// The model judges what a call does. Who sent the request stays on the host, whichever agent, of
/// whichever version, wrote the body the broker reads.
#[tokio::test]
async fn the_provider_is_not_told_who_sent_the_request() {
    let seen = Arc::new(std::sync::Mutex::new(String::new()));
    let upstream = seen.clone();
    let (addr, server) = spawn_mock_upstream(move |body, _| {
        *upstream.lock().unwrap() = body.to_string();
        (StatusCode::OK, json!({ "probability": 0.1 }))
    })
    .await;
    let broker = DecisionBroker::new(DecisionModelConfig {
        enabled: true,
        provider: "generic_http".into(),
        endpoint: format!("http://{addr}/score"),
        ..Default::default()
    })
    .expect("broker");
    let from_agent = json!({
        "hook": "sql",
        "sink_payload": "SELECT 1",
        "request": {
            "method": "GET",
            "uri": "/api/users",
            "remote_addr": "203.0.113.7",
            "headers": {
                "X-Forwarded-For": "203.0.113.7, 10.0.0.1",
                "forwarded": "for=203.0.113.7",
                "x-real-ip": "203.0.113.7",
                "user-agent": "curl/8.0"
            }
        }
    });
    broker
        .evaluate(serde_json::from_value(from_agent).unwrap())
        .await;
    server.abort();

    let sent = seen.lock().unwrap().clone();
    assert!(sent.contains("curl/8.0"), "{sent}");
    assert!(!sent.contains("203.0.113.7"), "{sent}");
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
        .get(&HEADER_SERVER_NONCE)
        .and_then(|v| v.to_str().ok())
        .expect("server nonce header")
        .to_string();
    let server_proof = challenge
        .headers()
        .get(&HEADER_SERVER_PROOF)
        .and_then(|v| v.to_str().ok())
        .expect("server proof header")
        .to_string();
    let caps = challenge
        .headers()
        .get(&HEADER_CAPABILITIES)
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
            .get(&HEADER_ENC)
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
    let told = Arc::new(std::sync::Mutex::new(String::new()));
    let told_upstream = told.clone();
    let (addr, server) = spawn_mock_upstream(move |body, _auth| {
        *told_upstream.lock().unwrap() = body.to_string();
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
        installed: Arc::new(crate::installed_policy::InstalledPolicy::standalone_under(
            crate::identity_store::PolicyRef {
                id: Some("pol_a".into()),
                version: 4,
            },
        )),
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
        .get(&HEADER_CAPABILITIES)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(caps.contains("observe-v1"));
    let sn = chal
        .headers()
        .get(&HEADER_SERVER_NONCE)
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
        remote_addr: "203.0.113.7".into(),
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
    // The event names who sent the request, as every event inside one does. The model is not told.
    assert_eq!(
        wal_items[0].record.raw["request"]["remote_addr"],
        "203.0.113.7"
    );
    let told = told.lock().unwrap().clone();
    assert!(told.contains("OR 1=1"), "{told}");
    assert!(!told.contains("203.0.113.7"), "{told}");
    // Recorded under the policy installed at the time, whatever is installed when it ships.
    assert_eq!(
        wal_items[0].record.policy,
        Some(crate::identity_store::PolicyRef {
            id: Some("pol_a".into()),
            version: 4,
        })
    );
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
    *broker.observe.tx.lock().unwrap() = Some((
        tx,
        Arc::new(crate::installed_policy::InstalledPolicy::standalone()),
    ));
    let (s1, a1) = broker.enqueue_observe(obs_req.clone());
    assert_eq!(s1, StatusCode::ACCEPTED);
    assert!(a1.accepted);
    let (s2, a2) = broker.enqueue_observe(obs_req);
    assert_eq!(s2, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(a2.reason, "queue_full");
    assert_eq!(broker.metrics_snapshot().observe_dropped_full_total, 1);

    server.abort();
}

/// An observation is admitted while policy A is installed and scored after B has replaced it.
/// Only the rules change, so the decision model's settings (and the broker's generation) stay
/// as they were and the observation is not dropped as stale: it is recorded, under A.
#[tokio::test]
async fn an_observation_is_recorded_under_the_policy_installed_when_it_was_admitted() {
    let scoring = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let upstream = Router::new().fallback(post({
        let (scoring, release) = (scoring.clone(), release.clone());
        move || async move {
            scoring.notify_one();
            release.notified().await;
            Json(json!({ "answers": { "should_block": { "noul": 0.96 } } }))
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, upstream).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let controller = Arc::new(
        crate::control::Controller::load_or_init(
            &dir.path().join("control.json"),
            crate::control::Mode::Monitor,
        )
        .unwrap(),
    );
    let broker = Arc::new(
        DecisionBroker::new(DecisionModelConfig {
            enabled: true,
            provider: "jev".into(),
            endpoint: format!("http://{addr}/v1/systemone"),
            model: "jev-latest".into(),
            api_key: Some("k".into()),
            block_threshold: 0.85,
            log_threshold: 0.50,
            ..Default::default()
        })
        .unwrap(),
    );
    controller.attach_decision_broker(broker.clone());
    let installed = Arc::new(crate::installed_policy::InstalledPolicy::recover(
        crate::installed_policy::record_path(dir.path()),
        None,
    ));
    let policy = |id: &str, version: i64, rule: &str| {
        (
            crate::identity_store::PolicyDocument::parse(
                json!({ "policy_id": id, "version": version, "status": "active", "rules": [{ "id": rule }] })
                    .to_string(),
            )
            .unwrap(),
            crate::identity_store::PolicyRef {
                id: Some(id.into()),
                version,
            },
        )
    };
    let (a_doc, a) = policy("pol_a", 1, "r1");
    let (b_doc, b) = policy("pol_b", 2, "r2");
    installed.install(&controller, a_doc, &a).unwrap();

    let outbox = Arc::new(
        Outbox::open(&crate::config::BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 1000,
            max_pending_bytes: 4 * 1024 * 1024,
        })
        .unwrap(),
    );
    broker.start_observe_workers(ObserveEventSink {
        hostname: "host-a".into(),
        outbox: outbox.clone(),
        store: Arc::new(EventStore::new(16)),
        wal_notify: Arc::new(tokio::sync::Notify::new()),
        next_seq: Arc::new(AtomicU64::new(1)),
        installed: installed.clone(),
    });
    let (status, _) = broker.enqueue_observe(DecisionObserveRequest {
        eval: sample_sql_request(),
        observation_id: "obs_admitted_under_a".into(),
        observed_at: "2026-12-01T00:00:00Z".into(),
        request_seq: 1,
        remote_addr: String::new(),
    });
    assert_eq!(status, StatusCode::ACCEPTED);

    scoring.notified().await;
    installed.install(&controller, b_doc, &b).unwrap();
    assert_eq!(installed.current(), Some(b));
    release.notify_one();
    broker.shutdown_observe_queue().await;

    let recorded: Vec<_> = outbox
        .peek_batch(10)
        .unwrap()
        .into_iter()
        .map(|item| item.record.policy)
        .collect();
    assert_eq!(recorded, vec![Some(a)]);
    server.abort();
}
