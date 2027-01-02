use std::collections::VecDeque;
use std::path::Path;
use std::time::Instant;

use super::heartbeat::*;
use super::shipper::*;
use super::telemetry::*;
use super::*;
use crate::cloud::CloudClient;
use crate::config::BufferConfig;
use crate::identity_store::*;
use crate::installed_policy::InstalledPolicy;
use crate::model::AgentEvent;
use crate::openapi;
use crate::outbox::{WalRecord, client_event_id};
use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};

/// A record the daemon received while `installed` held the policy it holds now.
fn wal_event_under(installed: &InstalledPolicy, seq: u64, tag: &str) -> WalRecord {
    WalRecord {
        policy: installed.current(),
        ..wal_event(seq, tag)
    }
}

/// What `main` opens at start-up for a daemon configured with `cfg`: `dir` is its buffer
/// directory, `controller` its control file (a daemon without one gets an unused one beside).
fn open_state(
    dir: &Path,
    cfg: &CloudConfig,
    client: &CloudClient,
    controller: Option<&Controller>,
) -> crate::Persisted {
    let unused;
    let controller = match controller {
        Some(controller) => controller,
        None => {
            unused = Controller::load_or_init(
                &dir.join("unused-control.json"),
                crate::control::Mode::Monitor,
            )
            .unwrap();
            &unused
        }
    };
    crate::open_persisted(
        &BufferConfig {
            dir: dir.to_path_buf(),
            max_pending: 1000,
            max_pending_bytes: 16 * 1024 * 1024,
        },
        Some(&Deployment::of(client.base_url(), cfg)),
        controller,
        &crate::decision::DecisionBroker::disabled(),
    )
    .unwrap()
}

/// The directory the daemon these tests configure (app `app`, environment `env`) for the control
/// plane at `addr` keeps its deployment's state in, under the buffer directory `dir`.
fn deployment_dir_at(dir: &Path, addr: std::net::SocketAddr) -> std::path::PathBuf {
    let cfg = CloudConfig {
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        environment_id: "env".into(),
        ..CloudConfig::default()
    };
    let client = CloudClient::new(cfg.clone()).unwrap();
    crate::deployment::dir_of(dir, &Deployment::of(client.base_url(), &cfg))
}

fn assignment(id: &str, version: i64) -> PolicyRef {
    PolicyRef {
        id: Some(id.into()),
        version,
    }
}

fn wal_event(seq: u64, tag: &str) -> WalRecord {
    WalRecord {
        client_event_id: client_event_id("host-test", 1, 2, seq * 100, ""),
        received_at: "2026-06-06T00:00:00Z".into(),
        raw: json!({
            "hook": "sql",
            "algorithm": "sqli",
            "action": "block",
            "message": tag,
            "seq": seq,
        }),
        policy: None,
        received_to: None,
    }
}

#[test]
fn the_reported_policy_is_the_installed_one_whatever_is_assigned() {
    let installed = assignment("p1", 1);
    assert_eq!(
        reported_policy(assignment("p2", 2), Some(&installed), true),
        installed
    );
    assert_eq!(
        reported_policy(assignment("p2", 2), None, true),
        PolicyRef::default()
    );
    assert_eq!(
        reported_policy(assignment("p2", 2), None, false),
        assignment("p2", 2)
    );
}

#[derive(Clone)]
enum ScriptedUpload {
    Ok,
    Status(u16, Option<String>),
    DelayMs(u64),
}

struct Mock {
    next_agent_seq: u64,
    version: i64,
    policy: String,
    fail_policy: bool,
    heartbeat_404_once: bool,
    heartbeat_500: bool,
    register_calls: usize,
    heartbeat_calls: Vec<String>,
    upload_attempts: usize,
    uploads: Vec<(Option<String>, Value)>,
    upload_script: VecDeque<ScriptedUpload>,
}

impl Default for Mock {
    fn default() -> Self {
        Self {
            next_agent_seq: 1,
            version: 1,
            policy: "{\"version\":1}".into(),
            fail_policy: false,
            heartbeat_404_once: false,
            heartbeat_500: false,
            register_calls: 0,
            heartbeat_calls: Vec::new(),
            upload_attempts: 0,
            uploads: Vec::new(),
            upload_script: VecDeque::new(),
        }
    }
}

async fn mock_control_plane(mock: Arc<Mutex<Mock>>) -> std::net::SocketAddr {
    use axum::extract::{Path as AxumPath, State};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    type Shared = State<Arc<Mutex<Mock>>>;

    let app = Router::new()
        .route(
            "/api/v1/agents/register",
            post(move |State(state): Shared| async move {
                let mut m = state.lock().unwrap();
                m.register_calls += 1;
                let id = format!("a{}", m.next_agent_seq);
                m.next_agent_seq += 1;
                Json(json!({
                    "id": id,
                    "policy_id": format!("p{}", m.version),
                    "policy_version": m.version,
                }))
            }),
        )
        .route(
            "/api/v1/agents/{id}/heartbeat",
            post(
                move |State(state): Shared, AxumPath(id): AxumPath<String>| async move {
                    let mut m = state.lock().unwrap();
                    m.heartbeat_calls.push(id.clone());
                    if m.heartbeat_404_once {
                        m.heartbeat_404_once = false;
                        return (
                            StatusCode::NOT_FOUND,
                            Json(
                                json!({ "error": "agent_not_found", "message": "agent not found" }),
                            ),
                        );
                    }
                    if m.heartbeat_500 {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({ "error": "offline" })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": id,
                            "policy_id": format!("p{}", m.version),
                            "policy_version": m.version,
                        })),
                    )
                },
            ),
        )
        .route(
            "/api/v1/agents/{id}/policy",
            get(|State(state): Shared| async move {
                let m = state.lock().unwrap();
                if m.fail_policy {
                    (StatusCode::INTERNAL_SERVER_ERROR, String::new())
                } else {
                    (StatusCode::OK, m.policy.clone())
                }
            }),
        )
        .route(
            "/api/v1/events/attack",
            post(
                |State(state): Shared, headers: HeaderMap, Json(body): Json<Value>| async move {
                    let idem = headers
                        .get("x-idempotency-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let action = {
                        let mut m = state.lock().unwrap();
                        m.upload_attempts += 1;
                        m.upload_script.pop_front().unwrap_or(ScriptedUpload::Ok)
                    };
                    match action {
                        ScriptedUpload::Ok => {
                            state.lock().unwrap().uploads.push((idem, body));
                            (StatusCode::ACCEPTED, HeaderMap::new(), "ok".to_string())
                        }
                        ScriptedUpload::DelayMs(ms) => {
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                            state.lock().unwrap().uploads.push((idem, body));
                            (StatusCode::ACCEPTED, HeaderMap::new(), "ok".to_string())
                        }
                        ScriptedUpload::Status(code, retry_after) => {
                            let mut resp_headers = HeaderMap::new();
                            if let Some(ra) = retry_after {
                                resp_headers
                                    .insert(axum::http::header::RETRY_AFTER, ra.parse().unwrap());
                            }
                            (
                                StatusCode::from_u16(code).unwrap(),
                                resp_headers,
                                format!("scripted {code}"),
                            )
                        }
                    }
                },
            ),
        )
        .with_state(mock);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn make_harness(
    dir: &Path,
    addr: std::net::SocketAddr,
    controller: Option<Arc<Controller>>,
) -> (
    ControlHeartbeatTask,
    HttpShipperTask,
    Arc<Outbox>,
    CloudStatusHandle,
) {
    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        app_secret: "secret".into(),
        environment_id: "env".into(),
        ..CloudConfig::default()
    };
    let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
    let state = open_state(dir, &cfg, &client, controller.as_deref());
    let outbox = state.outbox.clone();
    let status = CloudStatusHandle::with_outbox(true, outbox.clone());
    let (id_tx, id_rx) = watch::channel(None);
    let (_sd_tx, sd_rx) = watch::channel(false);
    let wal_notify = Arc::new(Notify::new());
    let rereg_signal = ReregisterSignal::default();

    let mut control = ControlHeartbeatTask::new(
        cfg.clone(),
        identity_path(&state.dir),
        client.clone(),
        state.installed.clone(),
        controller,
        None,
        id_tx,
        rereg_signal.clone(),
        status.clone(),
        sd_rx.clone(),
    );
    control.backoff = BackoffPolicy::new(Duration::from_millis(10), Duration::from_millis(50));

    let mut shipper = HttpShipperTask::new(
        cfg,
        client,
        outbox.clone(),
        wal_notify,
        id_rx,
        rereg_signal,
        status.clone(),
        sd_rx,
    );
    shipper.backoff = BackoffPolicy::new(Duration::from_millis(10), Duration::from_millis(50));

    (control, shipper, outbox, status)
}

#[tokio::test]
async fn a_refused_policy_is_not_reported_as_the_active_version() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = Arc::new(
        Controller::load_or_init(
            &dir.path().join("control.json"),
            crate::control::Mode::Monitor,
        )
        .unwrap(),
    );
    let (mut control, mut shipper, outbox, status) =
        make_harness(dir.path(), addr, Some(controller.clone()));

    control.ensure_registered().await;
    assert_eq!(status.snapshot().policy_version, 1);
    assert_eq!(
        controller.snapshot().policy.as_deref(),
        Some("{\"version\":1}")
    );

    {
        let mut m = mock.lock().unwrap();
        m.version = 2;
        m.policy = too_large_policy_doc("p2", 2);
    }
    control.heartbeat().await;
    assert_eq!(status.snapshot().policy_version, 1);
    assert_eq!(status.snapshot().policy_id.as_deref(), Some("p1"));
    assert!(controller.policy_refused());

    outbox
        .append_batch(&[wal_event_under(&control.installed, 1, "ev1")])
        .unwrap();
    let ident = control.identity.clone();
    let _ = shipper.flush_once(&ident).await;
    let (_, body) = mock.lock().unwrap().uploads.pop().expect("upload");
    assert_eq!(body["policy_version"], json!(1));
    assert_eq!(body["policy_id"], json!("p1"));

    {
        let mut m = mock.lock().unwrap();
        m.version = 1;
        m.policy = "{\"version\":1}".into();
    }
    control.heartbeat().await;
    assert!(!controller.policy_refused());
    assert!(controller.status().write_refused.is_none());
}

#[tokio::test]
async fn a_failed_policy_pull_after_a_new_assignment_still_reports_the_installed_version() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = Arc::new(
        Controller::load_or_init(
            &dir.path().join("control.json"),
            crate::control::Mode::Monitor,
        )
        .unwrap(),
    );
    let (mut control, mut shipper, outbox, status) =
        make_harness(dir.path(), addr, Some(controller.clone()));

    control.ensure_registered().await;
    {
        let mut m = mock.lock().unwrap();
        m.version = 2;
        m.fail_policy = true;
    }
    control.heartbeat().await;
    assert_eq!(status.snapshot().policy_version, 1);
    assert_eq!(status.snapshot().policy_id.as_deref(), Some("p1"));

    outbox
        .append_batch(&[wal_event_under(&control.installed, 1, "ev1")])
        .unwrap();
    let ident = control.identity.clone();
    let _ = shipper.flush_once(&ident).await;
    let (_, body) = mock.lock().unwrap().uploads.pop().expect("upload");
    assert_eq!(body["policy_id"], json!("p1"));
    assert_eq!(body["policy_version"], json!(1));
}

#[tokio::test]
async fn a_console_write_after_a_refusal_neither_ends_it_nor_makes_the_refused_version_active() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = Arc::new(
        Controller::load_or_init(
            &dir.path().join("control.json"),
            crate::control::Mode::Monitor,
        )
        .unwrap(),
    );
    let (mut control, mut shipper, outbox, status) =
        make_harness(dir.path(), addr, Some(controller.clone()));

    control.ensure_registered().await;
    {
        let mut m = mock.lock().unwrap();
        m.version = 2;
        m.policy = too_large_policy_doc("p2", 2);
    }
    control.heartbeat().await;
    assert!(controller.policy_refused());

    controller
        .update(Some(crate::control::Mode::Block), None)
        .unwrap();
    assert!(controller.policy_refused());

    mock.lock().unwrap().fail_policy = true;
    control.heartbeat().await;
    assert_eq!(status.snapshot().policy_version, 1);
    outbox
        .append_batch(&[wal_event_under(&control.installed, 1, "ev1")])
        .unwrap();
    let ident = control.identity.clone();
    let _ = shipper.flush_once(&ident).await;
    let (_, body) = mock.lock().unwrap().uploads.pop().expect("upload");
    assert_eq!(body["policy_id"], json!("p1"));
    assert_eq!(body["policy_version"], json!(1));
}

/// The document the control plane serves for an assigned agent.
fn policy_doc(id: &str, version: i64) -> String {
    json!({
        "policy_id": id,
        "version": version,
        "status": "active",
        "canary_percent": 100,
        "rules": [],
    })
    .to_string()
}

/// A policy document that makes the control file larger than the agents read.
fn too_large_policy_doc(id: &str, version: i64) -> String {
    json!({
        "policy_id": id,
        "version": version,
        "status": "active",
        "rules": [{ "pad": "a".repeat(crate::control::MAX_CONTROL_BYTES) }],
    })
    .to_string()
}

/// The document the control plane serves when nothing is assigned.
fn empty_policy_doc() -> String {
    json!({ "version": 0, "status": "empty", "rules": [], "canary_percent": 0 }).to_string()
}

fn queue_policy(mock: &Arc<Mutex<BatchMock>>, docs: &[String]) {
    let mut m = mock.lock().unwrap();
    for doc in docs {
        m.policy_script.push_back((StatusCode::OK, doc.clone()));
    }
}

fn fleet_controller(dir: &Path) -> Arc<Controller> {
    Arc::new(
        Controller::load_or_init(&dir.join("control.json"), crate::control::Mode::Monitor).unwrap(),
    )
}

/// What one answer to a policy pull did to the policy installed in the control file.
#[derive(Debug, PartialEq, Eq)]
enum PullEffect {
    /// The installed policy stays, and so does the agent's identity.
    Keeps,
    /// The document says nothing is assigned: it replaces the policy.
    Withdraws,
    /// The control plane no longer knows the agent: it registers again, keeping the policy.
    Registers,
    Other(String),
}

/// Installs `pol_a@4`, then answers the next pull with `status` and `body` (and any pull after
/// it with a failure) and says what became of the installed policy.
async fn effect_of_pull_answer(status: StatusCode, body: &str) -> PullEffect {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = fleet_controller(dir.path());
    let (mut control, _shipper, _outbox, _status) =
        make_harness(dir.path(), addr, Some(controller.clone()));
    queue_policy(&mock, &[policy_doc("pol_a", 4)]);
    control.ensure_registered().await;
    let installed = controller.snapshot().policy;
    assert_eq!(installed, Some(policy_doc("pol_a", 4)));

    {
        let mut m = mock.lock().unwrap();
        m.policy_script.push_back((status, body.to_string()));
        m.policy_script
            .push_back((StatusCode::INTERNAL_SERVER_ERROR, String::new()));
    }
    control.heartbeat().await;
    let registered_again = mock.lock().unwrap().register_calls > 1;
    let held = controller.snapshot().policy;
    let current = control.installed.current();
    let a4 = Some(assignment("pol_a", 4));
    match (registered_again, held, current) {
        (false, held, current) if held == installed && current == a4 => PullEffect::Keeps,
        (true, held, current) if held == installed && current == a4 => PullEffect::Registers,
        (false, Some(text), None) if text == body => PullEffect::Withdraws,
        (again, held, current) => PullEffect::Other(format!(
            "registered again: {again}, control file policy: {held:?}, installed: {current:?}"
        )),
    }
}

/// The answers the API records as its agent contract (`api/internal/httpapi/testdata/
/// agent_contract`) do what the contract says: its empty document withdraws the policy, and its
/// `agent_not_found` makes the agent register again.
#[tokio::test]
async fn the_apis_recorded_pull_answers_withdraw_and_register_as_the_contract_says() {
    let recorded = |name: &str| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../api/internal/httpapi/testdata/agent_contract")
            .join(format!("{name}.json"));
        let golden: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let status = StatusCode::from_u16(golden["status"].as_u64().unwrap() as u16).unwrap();
        (status, golden["body"].to_string())
    };
    let (status, body) = recorded("policy_empty");
    assert_eq!(
        effect_of_pull_answer(status, &body).await,
        PullEffect::Withdraws
    );
    let (status, body) = recorded("policy_agent_not_found");
    assert_eq!(
        effect_of_pull_answer(status, &body).await,
        PullEffect::Registers
    );
}

/// Only an explicit empty document withdraws the policy, and only `agent_not_found` makes the
/// agent register again. Anything else is a failed pull: the daemon keeps what it installed.
#[tokio::test]
async fn only_an_explicit_empty_document_withdraws_the_installed_policy() {
    let agent_not_found = r#"{"error":"agent_not_found","message":"agent not found"}"#;
    let answers = [
        (
            StatusCode::NOT_FOUND,
            r#"{"error":"not_found","message":"no policy"}"#,
            PullEffect::Keeps,
        ),
        (
            StatusCode::NOT_FOUND,
            "<html><body><h1>404 Not Found</h1></body></html>",
            PullEffect::Keeps,
        ),
        (
            StatusCode::NOT_FOUND,
            "404 page not found",
            PullEffect::Keeps,
        ),
        (StatusCode::NOT_FOUND, "", PullEffect::Keeps),
        (
            StatusCode::OK,
            "<html><body>maintenance</body></html>",
            PullEffect::Keeps,
        ),
        (StatusCode::OK, "[]", PullEffect::Keeps),
        (
            StatusCode::CONFLICT,
            r#"{"error":"conflict"}"#,
            PullEffect::Keeps,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"unavailable"}"#,
            PullEffect::Keeps,
        ),
        (
            StatusCode::NOT_FOUND,
            agent_not_found,
            PullEffect::Registers,
        ),
    ];
    let mut wrong = Vec::new();
    for (status, body, expected) in answers {
        let effect = effect_of_pull_answer(status, body).await;
        if effect != expected {
            wrong.push(format!(
                "{status} {body:?}: expected {expected:?}, got {effect:?}"
            ));
        }
    }
    let empty = empty_policy_doc();
    // Only a 200 serves a document: another 2xx carrying one is no answer of the control plane.
    for status in [
        StatusCode::CREATED,
        StatusCode::ACCEPTED,
        StatusCode::PARTIAL_CONTENT,
    ] {
        let effect = effect_of_pull_answer(status, &empty).await;
        if effect != PullEffect::Keeps {
            wrong.push(format!("{status} {empty}: expected Keeps, got {effect:?}"));
        }
    }
    let effect = effect_of_pull_answer(StatusCode::OK, &empty).await;
    if effect != PullEffect::Withdraws {
        wrong.push(format!("200 {empty}: expected Withdraws, got {effect:?}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A heartbeat answered by something other than the control plane (a proxy's error page) does
/// not make the agent register again: only `agent_not_found` says the agent is gone.
#[tokio::test]
async fn a_heartbeat_404_without_agent_not_found_keeps_the_agent_identity() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, _shipper, _outbox, status) = make_harness(dir.path(), addr, None);
    control.ensure_registered().await;
    assert_eq!(control.identity.agent_id, "ag_1");

    mock.lock().unwrap().heartbeat_raw_script.push_back((
        StatusCode::NOT_FOUND,
        "<html><body><h1>404 Not Found</h1></body></html>".into(),
    ));
    control.heartbeat().await;
    assert_eq!(control.identity.agent_id, "ag_1");
    assert_eq!(mock.lock().unwrap().register_calls, 1);
    assert!(status.snapshot().registered);
    assert!(!status.snapshot().connected);
}

/// The control plane can forget an agent between its registration and the first pull. That
/// enrollment is never kept, persisted or published; the next attempt registers again.
#[tokio::test]
async fn a_registration_whose_first_pull_says_agent_not_found_is_not_kept() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, _shipper, _outbox, status) =
        make_harness(dir.path(), addr, Some(fleet_controller(dir.path())));
    mock.lock().unwrap().policy_script.push_back((
        StatusCode::NOT_FOUND,
        r#"{"error":"agent_not_found","message":"agent not found"}"#.into(),
    ));
    control.ensure_registered().await;
    assert_eq!(
        control.identity.agent_id, "",
        "the rejected enrollment is kept"
    );
    assert!(!status.snapshot().registered);
    assert!(
        !control.identity_path.exists(),
        "the rejected enrollment is persisted"
    );

    control.ensure_registered().await;
    assert_eq!(control.identity.agent_id, "ag_2");
    assert!(status.snapshot().registered);
}

/// A policy refused for its size stays reported to the control plane while the cloud still
/// wants it, whatever the console writes meanwhile.
#[tokio::test]
async fn a_refused_policy_is_reported_by_the_next_heartbeat_after_an_unrelated_console_write() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = fleet_controller(dir.path());
    let (mut control, _shipper, _outbox, _status) =
        make_harness(dir.path(), addr, Some(controller.clone()));
    queue_policy(&mock, &[policy_doc("pol_a", 1)]);
    control.ensure_registered().await;

    queue_policy(&mock, &[too_large_policy_doc("pol_big", 2)]);
    control.heartbeat().await;
    assert!(controller.policy_refused());

    controller
        .update(Some(crate::control::Mode::Block), None)
        .unwrap();
    mock.lock().unwrap().policy_down = true;
    control.heartbeat().await;
    let m = mock.lock().unwrap();
    let state = &m.heartbeat_bodies.last().unwrap().1["runtime_state"];
    assert_eq!(state["control_write_refused"], json!(true), "{state}");
    assert_eq!(state["installed_policy_id"], json!("pol_a"), "{state}");
}

/// The console shows what the agent does, not what the daemon wrote for it.
#[tokio::test]
async fn an_agent_that_does_not_follow_its_control_file_is_reported_with_the_mode_it_keeps() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = fleet_controller(dir.path());
    controller
        .update(Some(crate::control::Mode::Block), None)
        .unwrap();
    let (mut control, _shipper, _outbox, _status) =
        make_harness(dir.path(), addr, Some(controller));
    let store = Arc::new(EventStore::new(10));
    control.store = Some(store.clone());
    control.ensure_registered().await;
    let reported =
        || mock.lock().unwrap().heartbeat_bodies.last().unwrap().1["runtime_state"].clone();

    control.heartbeat().await;
    assert_eq!(reported()["mode"], json!("block"));
    assert_eq!(reported()["control_write_refused"], json!(false));

    let line = std::fs::read_to_string(
        "../java-agent/contracts/agent-daemon/events/primary/diagnostic-control-refused.json",
    )
    .unwrap();
    store.record_diagnostic(&AgentEvent::parse_line(1, "t".into(), &line).unwrap());
    control.heartbeat().await;
    assert_eq!(reported()["mode"], json!("monitor"));
    assert_eq!(reported()["control_write_refused"], json!(true));
}

#[test]
fn a_policy_document_names_its_own_identity() {
    let named = |id: &str, version| DocumentPolicy::Named(assignment(id, version));
    assert_eq!(document_policy(&policy_doc("pol_x", 3)), named("pol_x", 3));
    assert_eq!(document_policy(&empty_policy_doc()), DocumentPolicy::Empty);
    // `empty` wins over a stray `policy_id`.
    assert_eq!(
        document_policy(r#"{"policy_id":"pol_x","version":3,"status":"empty"}"#),
        DocumentPolicy::Empty
    );
    for legacy in [
        r#"{"version":3}"#,
        r#"{"policy_id":"","version":3}"#,
        r#"{"policy_id":7,"version":3}"#,
        r#"{"policy_id":"pol_x"}"#,
        r#"{"policy_id":"pol_x","version":"3"}"#,
        r#"[]"#,
        "not json",
    ] {
        assert_eq!(document_policy(legacy), DocumentPolicy::Unnamed, "{legacy}");
    }
}

#[tokio::test]
async fn the_pulled_document_not_the_heartbeat_names_the_installed_policy() {
    // Registration and every heartbeat say pol_1@1, but the assignment moved to pol_2@2 before
    // each pull: the daemon wrote pol_2@2 and must report pol_2@2.
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    queue_policy(&mock, &[policy_doc("pol_2", 2), policy_doc("pol_2", 2)]);
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = fleet_controller(dir.path());
    let (mut control, _shipper, _outbox, status) =
        make_harness(dir.path(), addr, Some(controller.clone()));

    control.ensure_registered().await;

    let snapshot = status.snapshot();
    assert_eq!(snapshot.policy_id.as_deref(), Some("pol_2"));
    assert_eq!(snapshot.policy_version, 2);
    assert_eq!(control.installed.current(), Some(assignment("pol_2", 2)));

    control.heartbeat().await;
    let bodies = mock.lock().unwrap().heartbeat_bodies.clone();
    let runtime_state = &bodies[0].1["runtime_state"];
    assert_eq!(runtime_state["installed_policy_id"], json!("pol_2"));
    assert_eq!(runtime_state["installed_policy_version"], json!(2));
    assert_eq!(status.snapshot().policy_id.as_deref(), Some("pol_2"));
}

#[tokio::test]
async fn a_refused_document_is_named_by_its_own_identity_and_keeps_the_installed_one() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    queue_policy(&mock, &[policy_doc("pol_1", 1)]);
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = fleet_controller(dir.path());
    let (mut control, _shipper, _outbox, status) =
        make_harness(dir.path(), addr, Some(controller.clone()));
    control.ensure_registered().await;
    assert_eq!(status.snapshot().policy_id.as_deref(), Some("pol_1"));

    // The heartbeat still says pol_1@1; the document pulled is pol_2@2 and too large to write.
    let oversized = json!({
        "policy_id": "pol_2",
        "version": 2,
        "pad": "a".repeat(crate::control::MAX_CONTROL_BYTES),
    })
    .to_string();
    queue_policy(&mock, &[oversized]);
    control.heartbeat().await;

    let refused = controller.status().policy_refused.expect("refusal");
    assert_eq!(refused.policy.as_deref(), Some("pol_2@2"));
    // `/api/stats` shows it as `control_status`.
    assert_eq!(
        serde_json::to_value(controller.status()).unwrap()["policy_refused"]["policy"],
        json!("pol_2@2")
    );
    assert_eq!(control.installed.current(), Some(assignment("pol_1", 1)));
    assert_eq!(status.snapshot().policy_id.as_deref(), Some("pol_1"));
    assert_eq!(status.snapshot().policy_version, 1);
}

#[tokio::test]
async fn a_decision_model_refusal_keeps_the_installed_identity() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    queue_policy(&mock, &[policy_doc("pol_1", 1)]);
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = fleet_controller(dir.path());
    controller.attach_decision_broker(Arc::new(
        crate::decision::DecisionBroker::new(Default::default()).unwrap(),
    ));
    let (mut control, _shipper, _outbox, status) =
        make_harness(dir.path(), addr, Some(controller.clone()));
    control.ensure_registered().await;

    let refused_doc = json!({
        "policy_id": "pol_2",
        "version": 2,
        "config": { "decision_model": "not an object" },
    })
    .to_string();
    queue_policy(&mock, &[refused_doc]);
    control.heartbeat().await;

    assert!(controller.policy_refused());
    assert_eq!(control.installed.current(), Some(assignment("pol_1", 1)));
    assert_eq!(status.snapshot().policy_id.as_deref(), Some("pol_1"));
}

#[tokio::test]
async fn an_empty_document_clears_the_installed_identity_and_is_still_written() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    // Registration installs pol_1@1; the next two pulls find nothing assigned although the
    // heartbeat still names pol_1@1.
    queue_policy(
        &mock,
        &[
            policy_doc("pol_1", 1),
            empty_policy_doc(),
            empty_policy_doc(),
        ],
    );
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = fleet_controller(dir.path());
    let (mut control, _shipper, _outbox, status) =
        make_harness(dir.path(), addr, Some(controller.clone()));
    control.ensure_registered().await;
    assert_eq!(control.installed.current(), Some(assignment("pol_1", 1)));

    control.heartbeat().await;
    assert_eq!(control.installed.current(), None);
    assert_eq!(status.snapshot().policy_id, None);
    assert_eq!(status.snapshot().policy_version, 0);
    assert_eq!(
        controller.snapshot().policy.as_deref(),
        Some(empty_policy_doc().as_str())
    );

    control.heartbeat().await;
    let bodies = mock.lock().unwrap().heartbeat_bodies.clone();
    let runtime_state = bodies[1].1["runtime_state"].as_object().unwrap();
    assert!(!runtime_state.contains_key("installed_policy_id"));
    assert!(!runtime_state.contains_key("installed_policy_version"));
}

#[tokio::test]
async fn a_document_without_policy_id_is_installed_as_the_heartbeat_assignment() {
    // An older control plane: the document carries no identity, so the assignment stands.
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    queue_policy(&mock, &[r#"{"version":7}"#.to_string()]);
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = fleet_controller(dir.path());
    let (mut control, _shipper, _outbox, status) =
        make_harness(dir.path(), addr, Some(controller.clone()));

    control.ensure_registered().await;

    assert_eq!(control.installed.current(), Some(assignment("pol_1", 1)));
    assert_eq!(status.snapshot().policy_id.as_deref(), Some("pol_1"));
    assert_eq!(status.snapshot().policy_version, 1);
}

#[tokio::test]
async fn a_restart_prefers_the_identity_of_the_document_in_the_control_file() {
    let published = identity_after_restart_with(policy_doc("pol_2", 2)).await;
    assert_eq!(published.policy_id.as_deref(), Some("pol_2"));
    assert_eq!(published.policy_version, 2);
}

#[tokio::test]
async fn a_restart_with_an_empty_document_in_the_control_file_reports_no_policy() {
    let published = identity_after_restart_with(empty_policy_doc()).await;
    assert_eq!(published.policy_id, None);
    assert_eq!(published.policy_version, 0);
}

/// Registers a daemon (persisted identity pol_1@1), writes `document` to its control file, and
/// restarts it with the control plane unreachable: the identity it publishes is the one it read
/// at startup.
async fn identity_after_restart_with(document: String) -> CloudIdentity {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = fleet_controller(dir.path());
    let (mut first, _shipper, _outbox, _status) =
        make_harness(dir.path(), addr, Some(controller.clone()));
    first.ensure_registered().await;

    // The daemon installs `document` itself, as it does what a pull brings.
    first
        .installed
        .install(
            &controller,
            PolicyDocument::parse(document.clone()).unwrap(),
            &assignment("pol_1", 1),
        )
        .unwrap();
    // The restart reads the control file back from disk: nothing of the first run's
    // controller survives it.
    drop(first);
    drop(controller);
    let controller = fleet_controller(dir.path());
    assert_eq!(
        controller.snapshot().policy.as_deref(),
        Some(document.as_str())
    );
    mock.lock().unwrap().heartbeat_script.push_back((
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({ "error": "offline" }),
    ));
    let calls_before = mock.lock().unwrap().calls.len();
    let published = restart_daemon(dir.path(), addr, controller).await;
    // The saved identity is reused: one heartbeat, refused, and no pull after it.
    assert_eq!(mock.lock().unwrap().calls[calls_before..], ["heartbeat"]);
    published
}

/// Starts the heartbeat task as a fresh process would and returns the identity it publishes.
async fn restart_daemon(
    dir: &Path,
    addr: std::net::SocketAddr,
    controller: Arc<Controller>,
) -> CloudIdentity {
    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        app_secret: "secret".into(),
        environment_id: "env".into(),
        ..CloudConfig::default()
    };
    let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
    let (id_tx, mut id_rx) = watch::channel(None);
    let (sd_tx, sd_rx) = watch::channel(false);
    let state = open_state(dir, &cfg, &client, Some(&controller));
    let task = ControlHeartbeatTask::new(
        cfg.clone(),
        identity_path(&state.dir),
        client.clone(),
        state.installed.clone(),
        Some(controller),
        None,
        id_tx,
        ReregisterSignal::default(),
        CloudStatusHandle::new(true),
        sd_rx,
    );
    let join = tokio::spawn(task.run());
    tokio::time::timeout(Duration::from_secs(2), id_rx.changed())
        .await
        .expect("the daemon published an identity within 2s")
        .expect("the identity channel stayed open");
    let published = id_rx.borrow().clone().expect("identity published");
    let _ = sd_tx.send(true);
    join.await.unwrap();
    published
}

/// Runs a daemon that installs pol_a@4 (the heartbeat says pol_1@1), applies `lose` to its agent
/// identity file, and restarts it with the control file reloaded from disk. Every policy pull of the
/// restart fails, so the identity it publishes is what it believes is installed. With
/// `other_deployment` the restart talks to a different control plane.
async fn restart_with_failing_pulls(
    lose: impl FnOnce(&Path),
    other_deployment: bool,
) -> CloudIdentity {
    let offline = || (StatusCode::INTERNAL_SERVER_ERROR, String::new());
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    mock.lock().unwrap().policy_script = VecDeque::from([
        (StatusCode::OK, policy_doc("pol_a", 4)),
        offline(),
        offline(),
    ]);
    let first_addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    {
        let (mut first, _shipper, _outbox, _status) =
            make_harness(dir.path(), first_addr, Some(fleet_controller(dir.path())));
        first.ensure_registered().await;
        assert_eq!(first.installed.current(), Some(assignment("pol_a", 4)));
        lose(&first.identity_path);
    }

    let (addr, restarted) = if other_deployment {
        let other = Arc::new(Mutex::new(BatchMock::default()));
        other.lock().unwrap().policy_script = VecDeque::from([offline(), offline()]);
        (mock_batch_control_plane(other.clone()).await, other)
    } else {
        (first_addr, mock)
    };
    let calls_before = restarted.lock().unwrap().calls.len();
    let published = restart_daemon(dir.path(), addr, fleet_controller(dir.path())).await;
    // Whatever was lost, the restart asked the control plane for the policy and was refused.
    let calls = restarted.lock().unwrap().calls[calls_before..].to_vec();
    assert_eq!(calls.last(), Some(&"pull"), "{calls:?}");
    published
}

#[tokio::test]
async fn a_lost_agent_identity_file_does_not_lose_the_installed_policy() {
    let published =
        restart_with_failing_pulls(|identity| std::fs::remove_file(identity).unwrap(), false).await;
    assert_eq!(published.policy_id.as_deref(), Some("pol_a"));
    assert_eq!(published.policy_version, 4);
}

#[tokio::test]
async fn a_corrupt_agent_identity_file_does_not_lose_the_installed_policy() {
    let published = restart_with_failing_pulls(
        |identity| std::fs::write(identity, "{not json").unwrap(),
        false,
    )
    .await;
    assert_eq!(published.policy_id.as_deref(), Some("pol_a"));
    assert_eq!(published.policy_version, 4);
}

#[tokio::test]
async fn a_control_file_from_another_deployment_is_not_trusted() {
    let published =
        restart_with_failing_pulls(|identity| std::fs::remove_file(identity).unwrap(), true).await;
    assert_eq!(published.policy_id, None);
    assert_eq!(published.policy_version, 0);
}

#[tokio::test]
async fn wal_crash_recovery_replays_unacked_events_across_restart() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    mock.lock().unwrap().upload_script = VecDeque::from([
        ScriptedUpload::Ok,
        ScriptedUpload::Status(503, None), // fails on #2 before simulated crash
    ]);
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();

    // Run 1: append 3 events, upload #1, fail on #2, then drop abruptly (hard crash).
    let rec1 = wal_event(1, "first");
    let rec2 = wal_event(2, "second");
    let rec3 = wal_event(3, "third");
    {
        let (mut control, mut shipper, outbox, _) = make_harness(dir.path(), addr, None);
        control.ensure_registered().await;
        outbox
            .append_batch(&[rec1.clone(), rec2.clone(), rec3.clone()])
            .unwrap();
        let ident = control.identity.clone();
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Backoff(_)
        ));
        assert_eq!(outbox.stats().pending, 2);
    }

    // Run 2 (restart): remaining 2 events recover from WAL without duplicating #1.
    let (mut control2, mut shipper2, outbox2, status2) = make_harness(dir.path(), addr, None);
    assert_eq!(outbox2.stats().pending, 2);
    control2.ensure_registered().await;
    let ident = control2.identity.clone();
    let _ = shipper2.flush_once(&ident).await;
    assert_eq!(outbox2.stats().pending, 0);
    assert_eq!(status2.snapshot().uploaded_total, 2);

    let uploads = mock.lock().unwrap().uploads.clone();
    let msgs: Vec<&str> = uploads
        .iter()
        .map(|(_, b)| b["message"].as_str().unwrap())
        .collect();
    assert_eq!(msgs, vec!["first", "second", "third"]);
    assert_eq!(uploads[0].0.as_deref(), Some(rec1.client_event_id.as_str()));
    assert_eq!(uploads[1].0.as_deref(), Some(rec2.client_event_id.as_str()));
    assert_eq!(uploads[2].0.as_deref(), Some(rec3.client_event_id.as_str()));
}

#[tokio::test]
async fn http_400_poison_pill_is_dead_lettered_while_later_events_succeed() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    mock.lock().unwrap().upload_script = VecDeque::from([
        ScriptedUpload::Status(400, None),
        ScriptedUpload::Ok,
        ScriptedUpload::Status(422, None),
        ScriptedUpload::Ok,
    ]);
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
    control.ensure_registered().await;

    outbox
        .append_batch(&[
            wal_event(1, "poison-400"),
            wal_event(2, "good-1"),
            wal_event(3, "poison-422"),
            wal_event(4, "good-2"),
        ])
        .unwrap();

    let ident = control.identity.clone();
    let outcome = shipper.flush_once(&ident).await;
    assert!(matches!(outcome, FlushOutcome::Empty));
    assert_eq!(outbox.stats().pending, 0);
    assert_eq!(status.snapshot().uploaded_total, 2);
    assert_eq!(status.snapshot().dead_lettered_total, 2);

    let msgs: Vec<String> = mock
        .lock()
        .unwrap()
        .uploads
        .iter()
        .map(|(_, b)| b["message"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(msgs, vec!["good-1", "good-2"]);

    let dl_text =
        std::fs::read_to_string(deployment_dir_at(dir.path(), addr).join("deadletter.ndjson"))
            .unwrap();
    assert!(dl_text.contains("poison-400"));
    assert!(dl_text.contains("poison-422"));
}

#[tokio::test]
async fn http_401_and_403_backoff_without_dead_lettering() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    mock.lock().unwrap().upload_script = VecDeque::from([
        ScriptedUpload::Status(401, None),
        ScriptedUpload::Status(403, None),
        ScriptedUpload::Ok,
    ]);
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
    control.ensure_registered().await;
    outbox.append_batch(&[wal_event(1, "auth-retry")]).unwrap();

    let ident = control.identity.clone();
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::Backoff(_)
    ));
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::Backoff(_)
    ));
    assert_eq!(status.snapshot().dead_lettered_total, 0);
    assert!(!dir.path().join("deadletter.ndjson").exists());
    assert_eq!(outbox.stats().pending, 1, "event retained in outbox");

    // Credentials fixed -> next upload succeeds.
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::Empty
    ));
    assert_eq!(outbox.stats().pending, 0);
    assert_eq!(status.snapshot().uploaded_total, 1);
    assert_eq!(status.snapshot().dead_lettered_total, 0);
}

#[tokio::test]
async fn http_429_retry_after_and_5xx_backoff_then_succeed() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    mock.lock().unwrap().upload_script = VecDeque::from([
        ScriptedUpload::Status(429, Some("7".into())),
        ScriptedUpload::Status(503, None),
        ScriptedUpload::Ok,
    ]);
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
    control.ensure_registered().await;
    outbox.append_batch(&[wal_event(1, "rate-5xx")]).unwrap();

    let ident = control.identity.clone();
    match shipper.flush_once(&ident).await {
        FlushOutcome::Backoff(delay) => assert_eq!(delay, Duration::from_secs(7)),
        _ => panic!("expected Backoff(7s) for HTTP 429 Retry-After: 7"),
    }
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::Backoff(_)
    ));
    assert_eq!(outbox.stats().pending, 1);
    assert_eq!(status.snapshot().failed_total, 2);

    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::Empty
    ));
    assert_eq!(outbox.stats().pending, 0);
    assert_eq!(status.snapshot().uploaded_total, 1);
    assert_eq!(status.snapshot().dead_lettered_total, 0);
}

#[tokio::test]
async fn slow_http_does_not_block_or_drop_wal_appends() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    // Make the first 5 uploads slow (120ms each).
    for _ in 0..5 {
        mock.lock()
            .unwrap()
            .upload_script
            .push_back(ScriptedUpload::DelayMs(120));
    }
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let buf_cfg = BufferConfig {
        dir: dir.path().to_path_buf(),
        max_pending: 500,
        max_pending_bytes: 16 * 1024 * 1024,
    };
    let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        app_secret: "secret".into(),
        environment_id: "env".into(),
        upload_interval_ms: 50,
        ..CloudConfig::default()
    };
    let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
    let wal_notify = Arc::new(Notify::new());
    let status = CloudStatusHandle::with_outbox(true, outbox.clone());
    let (sd_tx, sd_rx) = watch::channel(false);

    let state = open_state(dir.path(), &cfg, &client, None);
    let joins = spawn_cloud_tasks(
        cfg,
        identity_path(&state.dir),
        Some(client),
        state.installed,
        None,
        None,
        outbox.clone(),
        wal_notify.clone(),
        status.clone(),
        sd_rx,
    );

    // Seed 1 event to start slow HTTP, then burst 49 more from the "tailer"
    // while HTTP is stalled — appending must complete quickly with 0 drops.
    outbox.append_batch(&[wal_event(1, "slow-1")]).unwrap();
    wal_notify.notify_one();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let start = std::time::Instant::now();
    for seq in 2..=50u64 {
        outbox
            .append_batch(&[wal_event(seq, &format!("ev-{seq}"))])
            .unwrap();
        wal_notify.notify_one();
    }
    let append_elapsed = start.elapsed();
    assert!(
        append_elapsed < Duration::from_millis(500),
        "WAL appends must not block on slow HTTP (took {append_elapsed:?})"
    );
    assert_eq!(outbox.stats().dropped_total, 0);

    // Wait for shipper to drain all 50 events.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while status.snapshot().uploaded_total < 50 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let _ = sd_tx.send(true);
    for j in joins {
        let _ = j.await;
    }
    assert_eq!(status.snapshot().uploaded_total, 50);
    assert_eq!(status.snapshot().dropped_total, 0);
    assert_eq!(outbox.stats().pending, 0);
}

#[tokio::test]
async fn agent_id_persists_across_restarts_and_reregisters_on_404() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let id_path = identity_path(&deployment_dir_at(dir.path(), addr));

    // Startup 1: registers as "a1" and persists 0600 agent-identity.json.
    {
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            ..CloudConfig::default()
        };
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let (id_tx, _id_rx) = watch::channel(None);
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = ControlHeartbeatTask::new(
            cfg.clone(),
            id_path.clone(),
            client.clone(),
            open_state(dir.path(), &cfg, &client, None).installed,
            None,
            None,
            id_tx,
            ReregisterSignal::default(),
            CloudStatusHandle::new(true),
            sd_rx,
        );
        let join = tokio::spawn(task.run());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !id_path.exists() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let _ = sd_tx.send(true);
        join.await.unwrap();
    }

    assert!(id_path.exists());
    assert_eq!(mock.lock().unwrap().register_calls, 1);
    let saved: PersistedIdentity =
        serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
    assert_eq!(saved.agent_id, "a1");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&id_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Startup 2: reuses "a1" without calling /register again!
    {
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            ..CloudConfig::default()
        };
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let (id_tx, mut id_rx) = watch::channel(None);
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = ControlHeartbeatTask::new(
            cfg.clone(),
            id_path.clone(),
            client.clone(),
            open_state(dir.path(), &cfg, &client, None).installed,
            None,
            None,
            id_tx,
            ReregisterSignal::default(),
            CloudStatusHandle::new(true),
            sd_rx,
        );
        let join = tokio::spawn(task.run());
        let _ = tokio::time::timeout(Duration::from_secs(2), id_rx.changed()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = sd_tx.send(true);
        join.await.unwrap();
    }
    assert_eq!(
        mock.lock().unwrap().register_calls,
        1,
        "reused persisted agent_id without re-registering"
    );
    assert_eq!(mock.lock().unwrap().heartbeat_calls, vec!["a1"]);

    // Startup 3: server returns 404 for stale "a1" -> clears and re-registers as "a2".
    mock.lock().unwrap().heartbeat_404_once = true;
    {
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            ..CloudConfig::default()
        };
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let (id_tx, id_rx) = watch::channel(None);
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = ControlHeartbeatTask::new(
            cfg.clone(),
            id_path.clone(),
            client.clone(),
            open_state(dir.path(), &cfg, &client, None).installed,
            None,
            None,
            id_tx,
            ReregisterSignal::default(),
            CloudStatusHandle::new(true),
            sd_rx,
        );
        let join = tokio::spawn(task.run());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if id_rx.borrow().as_ref().is_some_and(|i| i.agent_id == "a2") {
                break;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let _ = sd_tx.send(true);
        join.await.unwrap();
    }
    assert_eq!(mock.lock().unwrap().register_calls, 2);
    let saved2: PersistedIdentity =
        serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
    assert_eq!(saved2.agent_id, "a2");
}

#[tokio::test]
async fn retry_deadline_survives_same_agent_heartbeat_and_is_respected_on_shutdown() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    // First upload returns HTTP 429 with Retry-After: 30s.
    mock.lock()
        .unwrap()
        .upload_script
        .push_back(ScriptedUpload::Status(429, Some("30".into())));
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();

    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        app_secret: "secret".into(),
        environment_id: "env".into(),
        upload_interval_ms: 100,
        ..CloudConfig::default()
    };
    let buf_cfg = BufferConfig {
        dir: dir.path().to_path_buf(),
        max_pending: 100,
        max_pending_bytes: 1024 * 1024,
    };
    let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
    outbox
        .append_batch(&[wal_event(1, "rate-limited")])
        .unwrap();
    let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
    let status = CloudStatusHandle::with_outbox(true, outbox.clone());
    let ident = CloudIdentity {
        app_id: "app".into(),
        environment_id: "env".into(),
        agent_id: "a1".into(),
        policy_id: Some("p1".into()),
        policy_version: 1,
    };
    let (id_tx, id_rx) = watch::channel(Some(ident.clone()));
    let (sd_tx, sd_rx) = watch::channel(false);
    let wal_notify = Arc::new(Notify::new());
    let shipper = HttpShipperTask::new(
        cfg,
        client,
        outbox.clone(),
        wal_notify.clone(),
        id_rx,
        ReregisterSignal::default(),
        status,
        sd_rx,
    );
    let join = tokio::spawn(shipper.run());

    // Wait for first upload attempt to hit HTTP 429 and set retry_until.
    let deadline = Instant::now() + Duration::from_secs(2);
    while mock.lock().unwrap().upload_attempts < 1 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mock.lock().unwrap().upload_attempts, 1);

    // Simulate routine heartbeat publishing the SAME agent_id: must NOT
    // cancel the 30s retry_until deadline!
    let _ = id_tx.send(Some(CloudIdentity {
        policy_version: 2,
        ..ident
    }));
    wal_notify.notify_one();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        mock.lock().unwrap().upload_attempts,
        1,
        "routine heartbeat with same agent_id must not cancel active retry_until"
    );

    // Shutdown while still within retry_until must NOT send an extra attempt.
    let _ = sd_tx.send(true);
    join.await.unwrap();
    assert_eq!(
        mock.lock().unwrap().upload_attempts,
        1,
        "graceful shutdown must respect active retry_until backoff"
    );
    assert_eq!(outbox.stats().pending, 1);
}

#[tokio::test]
async fn shutdown_final_flush_respects_overall_deadline() {
    let mock = Arc::new(Mutex::new(Mock::default()));
    for _ in 0..5 {
        mock.lock()
            .unwrap()
            .upload_script
            .push_back(ScriptedUpload::DelayMs(400));
    }
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        app_secret: "secret".into(),
        environment_id: "env".into(),
        ..CloudConfig::default()
    };
    let buf_cfg = BufferConfig {
        dir: dir.path().to_path_buf(),
        max_pending: 100,
        max_pending_bytes: 1024 * 1024,
    };
    let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
    outbox
        .append_batch(&[wal_event(1, "s1"), wal_event(2, "s2"), wal_event(3, "s3")])
        .unwrap();
    let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
    let status = CloudStatusHandle::with_outbox(true, outbox.clone());
    let (_id_tx, id_rx) = watch::channel(Some(CloudIdentity {
        app_id: "app".into(),
        environment_id: "env".into(),
        agent_id: "a1".into(),
        ..Default::default()
    }));
    let (_sd_tx, sd_rx) = watch::channel(true); // immediately enter shutdown final flush
    let mut shipper = HttpShipperTask::new(
        cfg,
        client,
        outbox,
        Arc::new(Notify::new()),
        id_rx,
        ReregisterSignal::default(),
        status,
        sd_rx,
    );
    shipper.final_flush_deadline = Duration::from_millis(80);

    let start = Instant::now();
    shipper.run().await;
    assert!(
        start.elapsed() < Duration::from_millis(350),
        "final shutdown flush must respect overall deadline (took {:?})",
        start.elapsed()
    );
}

#[tokio::test]
async fn reused_identity_reconciles_installed_policy_before_publishing() {
    let mock = Arc::new(Mutex::new(Mock {
        version: 3,
        policy: "{\"version\":3}".into(),
        ..Mock::default()
    }));
    let addr = mock_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let id_path = identity_path(&deployment_dir_at(dir.path(), addr));
    let controller = Arc::new(
        Controller::load_or_init(
            &dir.path().join("control.json"),
            crate::control::Mode::Monitor,
        )
        .unwrap(),
    );
    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        app_secret: "secret".into(),
        environment_id: "env".into(),
        ..CloudConfig::default()
    };

    // Startup 1: registers as "a1" and installs policy p3@3.
    {
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let (id_tx, mut id_rx) = watch::channel(None);
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = ControlHeartbeatTask::new(
            cfg.clone(),
            id_path.clone(),
            client.clone(),
            open_state(dir.path(), &cfg, &client, Some(&controller)).installed,
            Some(controller.clone()),
            None,
            id_tx,
            ReregisterSignal::default(),
            CloudStatusHandle::new(true),
            sd_rx,
        );
        let join = tokio::spawn(task.run());
        let _ = tokio::time::timeout(Duration::from_secs(2), id_rx.changed()).await;
        let _ = sd_tx.send(true);
        join.await.unwrap();
    }

    // Startup 2 while offline (heartbeat returns 500): reused identity still
    // publishes restored installed policy p3@3 rather than version 0.
    mock.lock().unwrap().heartbeat_500 = true;
    {
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let (id_tx, mut id_rx) = watch::channel(None);
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = ControlHeartbeatTask::new(
            cfg.clone(),
            id_path.clone(),
            client.clone(),
            open_state(dir.path(), &cfg, &client, Some(&controller)).installed,
            Some(controller.clone()),
            None,
            id_tx,
            ReregisterSignal::default(),
            CloudStatusHandle::new(true),
            sd_rx,
        );
        let join = tokio::spawn(task.run());
        let _ = tokio::time::timeout(Duration::from_secs(2), id_rx.changed()).await;
        let published = id_rx.borrow().clone().expect("identity published");
        assert_eq!(published.agent_id, "a1");
        assert_eq!(published.policy_id.as_deref(), Some("p3"));
        assert_eq!(published.policy_version, 3);
        let _ = sd_tx.send(true);
        join.await.unwrap();
    }

    // Startup 3 while online with upgraded policy p4@4: reconciles to p4@4
    // BEFORE publishing identity to the shipper!
    {
        let mut m = mock.lock().unwrap();
        m.heartbeat_500 = false;
        m.version = 4;
        m.policy = "{\"version\":4}".into();
    }
    {
        let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
        let (id_tx, mut id_rx) = watch::channel(None);
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = ControlHeartbeatTask::new(
            cfg.clone(),
            id_path.clone(),
            client.clone(),
            open_state(dir.path(), &cfg, &client, Some(&controller)).installed,
            Some(controller),
            None,
            id_tx,
            ReregisterSignal::default(),
            CloudStatusHandle::new(true),
            sd_rx,
        );
        let join = tokio::spawn(task.run());
        let _ = tokio::time::timeout(Duration::from_secs(2), id_rx.changed()).await;
        let first_published = id_rx
            .borrow()
            .clone()
            .expect("reconciled identity published");
        assert_eq!(first_published.agent_id, "a1");
        assert_eq!(first_published.policy_id.as_deref(), Some("p4"));
        assert_eq!(first_published.policy_version, 4);
        let _ = sd_tx.send(true);
        join.await.unwrap();
    }
}

#[test]
fn status_handle_reads_pending_directly_from_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let buf_cfg = BufferConfig {
        dir: dir.path().to_path_buf(),
        max_pending: 100,
        max_pending_bytes: 1024 * 1024,
    };
    let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
    let status = CloudStatusHandle::with_outbox(true, outbox.clone());
    assert_eq!(status.snapshot().pending, 0);

    outbox
        .append_batch(&[wal_event(1, "a"), wal_event(2, "b")])
        .unwrap();
    assert_eq!(status.snapshot().pending, 2);

    let items = outbox.peek_batch(2).unwrap();
    for item in &items {
        outbox
            .advance_ack(item.next_ack, 1, item.record_bytes)
            .unwrap();
    }
    assert_eq!(status.snapshot().pending, 0);
}

#[derive(Clone)]
enum ScriptedBatch {
    Respond(StatusCode, Value),
    RawStatus(StatusCode, String),
    DelayMs(u64),
}

struct BatchMock {
    next_agent_seq: u64,
    register_calls: usize,
    /// Every registration, heartbeat and policy pull, in the order the control plane saw them.
    calls: Vec<&'static str>,
    /// Every policy pull fails (500), whatever `policy_script` holds.
    policy_down: bool,
    heartbeat_bodies: Vec<(String, Value)>,
    heartbeat_script: VecDeque<(StatusCode, Value)>,
    /// Answers sent as they are, before `heartbeat_script`: a proxy's page, plain text.
    heartbeat_raw_script: VecDeque<(StatusCode, String)>,
    policy_script: VecDeque<(StatusCode, String)>,
    batch_requests: Vec<Value>,
    batch_script: VecDeque<ScriptedBatch>,
    telemetry_requests: Vec<Value>,
    telemetry_script: VecDeque<ScriptedBatch>,
    single_attacks: Vec<(Option<String>, Value)>,
    single_hooks: Vec<(Option<String>, Value)>,
    single_errors: Vec<(Option<String>, Value)>,
    single_script: VecDeque<StatusCode>,
}

impl Default for BatchMock {
    fn default() -> Self {
        Self {
            next_agent_seq: 1,
            register_calls: 0,
            calls: Vec::new(),
            policy_down: false,
            heartbeat_bodies: Vec::new(),
            heartbeat_script: VecDeque::new(),
            heartbeat_raw_script: VecDeque::new(),
            policy_script: VecDeque::new(),
            batch_requests: Vec::new(),
            batch_script: VecDeque::new(),
            telemetry_requests: Vec::new(),
            telemetry_script: VecDeque::new(),
            single_attacks: Vec::new(),
            single_hooks: Vec::new(),
            single_errors: Vec::new(),
            single_script: VecDeque::new(),
        }
    }
}

async fn mock_batch_control_plane(mock: Arc<Mutex<BatchMock>>) -> std::net::SocketAddr {
    use axum::extract::{Path as AxumPath, State};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    type Shared = State<Arc<Mutex<BatchMock>>>;

    let app =
        Router::new()
            .route(
                "/api/v1/agents/register",
                post(|State(state): Shared| async move {
                    let mut m = state.lock().unwrap();
                    m.register_calls += 1;
                    m.calls.push("register");
                    let id = format!("ag_{}", m.next_agent_seq);
                    m.next_agent_seq += 1;
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": id,
                            "policy_id": "pol_1",
                            "policy_version": 1,
                        })),
                    )
                }),
            )
            .route(
                "/api/v1/agents/{id}/heartbeat",
                post(
                    |State(state): Shared,
                     AxumPath(id): AxumPath<String>,
                     Json(body): Json<Value>| async move {
                        let mut m = state.lock().unwrap();
                        m.calls.push("heartbeat");
                        m.heartbeat_bodies.push((id.clone(), body));
                        if let Some((status, text)) = m.heartbeat_raw_script.pop_front() {
                            return (status, text);
                        }
                        if let Some((status, resp)) = m.heartbeat_script.pop_front() {
                            return (status, resp.to_string());
                        }
                        (
                            StatusCode::OK,
                            json!({
                                "id": id,
                                "policy_id": "pol_1",
                                "policy_version": 1,
                            })
                            .to_string(),
                        )
                    },
                ),
            )
            .route(
                "/api/v1/agents/{id}/policy",
                get(|State(state): Shared| async move {
                    let mut m = state.lock().unwrap();
                    m.calls.push("pull");
                    if m.policy_down {
                        return (StatusCode::INTERNAL_SERVER_ERROR, String::new());
                    }
                    if let Some((status, text)) = m.policy_script.pop_front() {
                        return (status, text);
                    }
                    (StatusCode::OK, "{\"version\":1}".to_string())
                }),
            )
            .route(
                "/api/v1/events/batch",
                post(|State(state): Shared, Json(body): Json<Value>| async move {
                    let mut m = state.lock().unwrap();
                    m.batch_requests.push(body.clone());
                    let count = body["events"].as_array().map_or(0, Vec::len);
                    match m.batch_script.pop_front() {
                        Some(ScriptedBatch::Respond(status, payload)) => {
                            (status, payload.to_string())
                        }
                        Some(ScriptedBatch::RawStatus(status, text)) => (status, text),
                        Some(ScriptedBatch::DelayMs(_)) | None => (
                            StatusCode::ACCEPTED,
                            json!({
                                "accepted": count,
                                "deduplicated": 0,
                                "rejected": [],
                            })
                            .to_string(),
                        ),
                    }
                }),
            )
            .route(
                "/api/v1/telemetry/rule-overhead",
                post(|State(state): Shared, Json(body): Json<Value>| async move {
                    let count = body["samples"].as_array().map_or(0, Vec::len);
                    let action = {
                        let mut m = state.lock().unwrap();
                        m.telemetry_requests.push(body);
                        m.telemetry_script.pop_front()
                    };
                    match action {
                        Some(ScriptedBatch::Respond(status, payload)) => {
                            (status, payload.to_string())
                        }
                        Some(ScriptedBatch::RawStatus(status, text)) => (status, text),
                        Some(ScriptedBatch::DelayMs(ms)) => {
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                            (
                                StatusCode::ACCEPTED,
                                json!({ "accepted": count }).to_string(),
                            )
                        }
                        None => (
                            StatusCode::ACCEPTED,
                            json!({ "accepted": count }).to_string(),
                        ),
                    }
                }),
            )
            .route(
                "/api/v1/events/attack",
                post(
                    |State(state): Shared, headers: HeaderMap, Json(body): Json<Value>| async move {
                        let idem = headers
                            .get("x-idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let mut m = state.lock().unwrap();
                        let status = m.single_script.pop_front().unwrap_or(StatusCode::ACCEPTED);
                        if status.is_success() {
                            m.single_attacks.push((idem, body));
                        }
                        (status, "attack-resp".to_string())
                    },
                ),
            )
            .route(
                "/api/v1/events/hook",
                post(
                    |State(state): Shared, headers: HeaderMap, Json(body): Json<Value>| async move {
                        let idem = headers
                            .get("x-idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        state.lock().unwrap().single_hooks.push((idem, body));
                        StatusCode::ACCEPTED
                    },
                ),
            )
            .route(
                "/api/v1/events/error",
                post(
                    |State(state): Shared, headers: HeaderMap, Json(body): Json<Value>| async move {
                        let idem = headers
                            .get("x-idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let mut m = state.lock().unwrap();
                        let status = m.single_script.pop_front().unwrap_or(StatusCode::ACCEPTED);
                        if status.is_success() {
                            m.single_errors.push((idem, body));
                        }
                        (status, "error-resp".to_string())
                    },
                ),
            )
            .with_state(mock);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

#[tokio::test]
async fn batch_upload_partial_reject_dead_letters_only_rejected_and_handles_deduplicated() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let rec0 = wal_event(1, "ev-accepted-1");
    let rec1 = wal_event(2, "ev-rejected-poison");
    let rec2 = wal_event(3, "ev-deduplicated");
    let rec3 = wal_event(4, "ev-accepted-2");
    mock.lock()
        .unwrap()
        .batch_script
        .push_back(ScriptedBatch::Respond(
            StatusCode::ACCEPTED,
            json!({
                "accepted": 2,
                "deduplicated": 1,
                "rejected": [
                    {
                        "index": 1,
                        "client_event_id": rec1.client_event_id,
                        "code": "invalid_type",
                        "message": "rejected poison item"
                    }
                ]
            }),
        ));

    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
    control.ensure_registered().await;
    outbox
        .append_batch(&[rec0.clone(), rec1.clone(), rec2.clone(), rec3.clone()])
        .unwrap();

    let ident = control.identity.clone();
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::Empty
    ));
    assert_eq!(outbox.stats().pending, 0, "whole batch acked in WAL");
    assert_eq!(status.snapshot().uploaded_total, 3, "2 accepted + 1 dedup");
    assert_eq!(
        status.snapshot().dead_lettered_total,
        1,
        "only rejected item dead-lettered"
    );

    let dl_text =
        std::fs::read_to_string(deployment_dir_at(dir.path(), addr).join("deadletter.ndjson"))
            .unwrap();
    let dl_lines: Vec<&str> = dl_text.lines().collect();
    assert_eq!(dl_lines.len(), 1);
    assert!(dl_lines[0].contains("ev-rejected-poison"));
    assert!(dl_lines[0].contains("invalid_type"));
    assert!(!dl_text.contains("ev-accepted-1"));
    assert!(!dl_text.contains("ev-deduplicated"));
    assert!(!dl_text.contains("ev-accepted-2"));

    let reqs = mock.lock().unwrap().batch_requests.clone();
    assert_eq!(reqs.len(), 1);
    let env = &reqs[0];
    openapi::assert_matches("SecurityEventBatchRequest", env);

    let events = env["events"].as_array().unwrap();
    assert_eq!(events.len(), 4);
    for ev in events {
        openapi::assert_matches("SecurityEventBatchItem", ev);
        assert_eq!(ev["type"], json!("attack"));
        assert!(ev["client_event_id"].as_str().is_some());
    }
}

#[tokio::test]
async fn batch_upload_caps_at_200_events_and_under_2mib_payload() {
    const {
        assert!(MAX_BATCH_PAYLOAD_BYTES < 2 * 1024 * 1024);
    }
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
    // Even if configured above 200, shipper must clamp to 200 per batch.
    shipper.cfg.upload_batch_max = 500;
    control.ensure_registered().await;

    let recs: Vec<WalRecord> = (1..=205u64)
        .map(|i| wal_event(i, &format!("ev-{i}")))
        .collect();
    outbox.append_batch(&recs).unwrap();

    let ident = control.identity.clone();
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::More
    ));
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::Empty
    ));
    assert_eq!(status.snapshot().uploaded_total, 205);
    assert_eq!(outbox.stats().pending, 0);
    {
        let m = mock.lock().unwrap();
        assert_eq!(m.batch_requests.len(), 2);
        assert_eq!(m.batch_requests[0]["events"].as_array().unwrap().len(), 200);
        assert_eq!(m.batch_requests[1]["events"].as_array().unwrap().len(), 5);
    }

    // Byte-budget splitting: 3 events whose combined JSON exceeds max_batch_payload_bytes.
    mock.lock().unwrap().batch_requests.clear();
    shipper.max_batch_payload_bytes = 1200;
    let big_msg = "X".repeat(450);
    outbox
        .append_batch(&[
            wal_event(301, &big_msg),
            wal_event(302, &big_msg),
            wal_event(303, &big_msg),
        ])
        .unwrap();
    let mut rounds = 0;
    loop {
        rounds += 1;
        match shipper.flush_once(&ident).await {
            FlushOutcome::More => assert!(rounds < 10),
            FlushOutcome::Empty => break,
            FlushOutcome::Backoff(d) => panic!("unexpected backoff {d:?}"),
        }
    }
    assert_eq!(outbox.stats().pending, 0);
    let reqs = mock.lock().unwrap().batch_requests.clone();
    assert!(
        reqs.len() >= 2,
        "expected byte budget to split into multiple batches, got {}",
        reqs.len()
    );
    for req in &reqs {
        let raw_bytes = serde_json::to_vec(req).unwrap().len();
        assert!(
            raw_bytes <= 1200,
            "batch JSON exceeded cap: {raw_bytes} > 1200"
        );
    }
}

#[tokio::test]
async fn html_audit_survives_ingestion_batch_and_single_hook_fallback() {
    let observation = json!({
        "kind":"observation", "action":"observe", "algorithm":"fileUpload_multipart_html",
        "hook":"fileUpload", "confidence":90, "message":"HTML filename", "latency_us":1234,
        "details":{"decision_basis":"html_filename_only", "operand":"[redacted]"},
        "request":{"method":"POST","uri":"/upload","query":"","parameters":{},"headers":{}}
    });
    let mut blocked = observation.clone();
    blocked["action"] = json!("block");
    for fallback in [false, true] {
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        if fallback {
            mock.lock()
                .unwrap()
                .batch_script
                .push_back(ScriptedBatch::RawStatus(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "method not allowed".into(),
                ));
        }
        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
        control.ensure_registered().await;
        let store = crate::store::EventStore::new(4);
        let lines = |line_offset, raw: &Value| crate::tailer::TailLine {
            dev: 1,
            ino: 2,
            line_offset,
            text: raw.to_string(),
            end: crate::tailer::SpoolCursor {
                dev: 1,
                ino: 2,
                offset: line_offset + 1,
                seq: line_offset + 1,
                line: None,
            },
        };
        assert!(crate::ingest_tail_lines(
            &[lines(0, &observation), lines(200, &blocked)],
            "fixture",
            &std::sync::atomic::AtomicU64::new(1),
            &store,
            &outbox,
            &Notify::new(),
            &InstalledPolicy::standalone(),
            None,
        ));
        let stats = store.stats();
        assert_eq!(
            (
                stats.observations,
                stats.total,
                stats.detections,
                stats.blocks,
                stats.retained
            ),
            (1, 1, 1, 1, 1)
        );
        assert!(stats.ignored_kinds.is_empty());
        let pending = outbox.peek_batch(5).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].record.raw, observation);
        let id = client_event_id("fixture", 1, 2, 0, &observation.to_string());
        assert!(matches!(
            shipper.flush_once(&control.identity).await,
            FlushOutcome::Empty
        ));
        assert_eq!(outbox.stats().pending, 0);
        assert_eq!(status.snapshot().uploaded_total, 2);
        let m = mock.lock().unwrap();
        assert_eq!(m.batch_requests.len(), 1);
        let items = &m.batch_requests[0]["events"];
        assert_eq!(items[0]["client_event_id"], id);
        assert_eq!(items[0]["type"], "hook");
        assert_eq!(items[0]["severity"], "low");
        assert_eq!(items[0]["attributes"]["detail.operand"], "[redacted]");
        assert_eq!(items[0]["attributes"]["request.uri"], "/upload");
        assert_eq!(items[1]["type"], "attack");
        assert_eq!(items[1]["attributes"]["action"], "block");
        assert_eq!(m.single_hooks.len(), usize::from(fallback));
        assert_eq!(m.single_attacks.len(), usize::from(fallback));
        assert!(m.single_errors.is_empty());
        if fallback {
            let (idem, body) = &m.single_hooks[0];
            assert_eq!(idem.as_deref(), Some(id.as_str()));
            let mut expected = items[0]["attributes"].clone();
            expected["client_event_id"] = json!(id);
            assert_eq!(body["attributes"], expected);
            assert_eq!(body["severity"], "low");
            assert_eq!(m.single_attacks[0].1["attributes"]["action"], "block");
        }
    }
}

#[tokio::test]
async fn batch_fallback_on_404_and_405_routes_to_single_event_and_preserves_dead_letter() {
    for (status_code, body) in [
        (StatusCode::NOT_FOUND, "404 page not found"),
        (StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
    ] {
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        {
            let mut m = mock.lock().unwrap();
            m.batch_script
                .push_back(ScriptedBatch::RawStatus(status_code, body.into()));
            m.single_script.push_back(StatusCode::ACCEPTED);
            m.single_script.push_back(StatusCode::UNPROCESSABLE_ENTITY);
            m.single_script.push_back(StatusCode::ACCEPTED);
        }
        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
        control.ensure_registered().await;

        let hm = WalRecord {
            client_event_id: client_event_id("host-test", 1, 2, 999, ""),
            received_at: "2026-06-06T00:00:00Z".into(),
            raw: json!({
                "kind": "diagnostic",
                "diagnostic": "hook_miss",
                "unit": "SqlHookModule",
                "class": "org.example.Jdbc",
                "reason": "no_agent_call",
            }),
            policy: None,
            received_to: None,
        };
        outbox
            .append_batch(&[wal_event(1, "ok-attack"), wal_event(2, "bad-422"), hm])
            .unwrap();

        let ident = control.identity.clone();
        assert!(matches!(
            shipper.flush_once(&ident).await,
            FlushOutcome::Empty
        ));
        assert!(
            !shipper.batch_supported,
            "flipped to fallback for {status_code}"
        );
        assert_eq!(outbox.stats().pending, 0);
        assert_eq!(status.snapshot().uploaded_total, 2);
        assert_eq!(status.snapshot().dead_lettered_total, 1);

        let m = mock.lock().unwrap();
        assert_eq!(
            m.register_calls, 1,
            "legacy {status_code} must not re-register"
        );
        assert_eq!(m.batch_requests.len(), 1);
        assert_eq!(m.single_attacks.len(), 1);
        assert_eq!(m.single_attacks[0].1["message"], json!("ok-attack"));
        assert!(m.single_attacks[0].0.is_some(), "X-Idempotency-Key sent");
        assert_eq!(
            m.single_errors.len(),
            1,
            "HookMiss fell back to /events/error"
        );
        assert_eq!(m.single_errors[0].1["hook"], json!("diagnostic"));
        assert_eq!(m.single_errors[0].1["algorithm"], json!("hook_miss"));
    }
}

#[tokio::test]
async fn agent_not_found_404_reregisters_on_batch_and_policy_while_401_retains() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    {
        let mut m = mock.lock().unwrap();
        // 1. Batch upload gets 404 agent_not_found -> triggers re-registration (NOT legacy fallback!).
        m.batch_script.push_back(ScriptedBatch::Respond(
            StatusCode::NOT_FOUND,
            json!({ "error": "agent_not_found", "message": "agent not found", "status": "404" }),
        ));
        // 2. Batch upload gets 401 unauthorized -> retains event without dead-lettering or re-registering.
        m.batch_script.push_back(ScriptedBatch::Respond(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "unauthorized", "message": "invalid secret", "status": "401" }),
        ));
    }

    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let buf_cfg = BufferConfig {
        dir: dir.path().to_path_buf(),
        max_pending: 1000,
        max_pending_bytes: 16 * 1024 * 1024,
    };
    let outbox = Arc::new(Outbox::open(&buf_cfg).unwrap());
    let controller = Arc::new(
        Controller::load_or_init(
            &dir.path().join("control.json"),
            crate::control::Mode::Monitor,
        )
        .unwrap(),
    );
    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        app_secret: "secret".into(),
        environment_id: "env".into(),
        upload_interval_ms: 100,
        heartbeat_interval_s: 60,
        ..CloudConfig::default()
    };
    let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
    let status = CloudStatusHandle::with_outbox(true, outbox.clone());
    let id_path = identity_path(&deployment_dir_at(dir.path(), addr));
    let (id_tx, id_rx) = watch::channel(None);
    let (_sd_tx, sd_rx) = watch::channel(false);
    let rereg = ReregisterSignal::default();

    let mut control = ControlHeartbeatTask::new(
        cfg.clone(),
        id_path.clone(),
        client.clone(),
        open_state(dir.path(), &cfg, &client, Some(&controller)).installed,
        Some(controller.clone()),
        None,
        id_tx,
        rereg.clone(),
        status.clone(),
        sd_rx.clone(),
    );
    let mut shipper = HttpShipperTask::new(
        cfg,
        client,
        outbox.clone(),
        Arc::new(Notify::new()),
        id_rx,
        rereg.clone(),
        status.clone(),
        sd_rx,
    );
    shipper.backoff = BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20));

    // Initial register -> ag_1.
    control.ensure_registered().await;
    assert_eq!(control.identity.agent_id, "ag_1");

    outbox.append_batch(&[wal_event(1, "needs-rereg")]).unwrap();
    let ident1 = control.identity.clone();

    // Hit 404 agent_not_found on /events/batch -> retains event, keeps batch_supported=true, notifies rereg!
    assert!(matches!(
        shipper.flush_once(&ident1).await,
        FlushOutcome::Backoff(_)
    ));
    assert!(
        shipper.batch_supported,
        "agent_not_found 404 must NOT disable /events/batch"
    );
    assert_eq!(outbox.stats().pending, 1);
    assert_eq!(status.snapshot().dead_lettered_total, 0);

    // Control task receives rereg notify, invalidates ag_1, re-registers as ag_2, persists ag_2.
    rereg.notified().await;
    control.invalidate_identity();
    control.ensure_registered().await;
    assert_eq!(control.identity.agent_id, "ag_2");
    let persisted: PersistedIdentity =
        serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
    assert_eq!(persisted.agent_id, "ag_2");

    // Next batch upload hits 401 unauthorized -> retains event, zero dead-letter, NO reregister!
    let ident2 = control.identity.clone();
    assert!(matches!(
        shipper.flush_once(&ident2).await,
        FlushOutcome::Backoff(_)
    ));
    assert_eq!(outbox.stats().pending, 1);
    assert_eq!(status.snapshot().dead_lettered_total, 0);
    assert_eq!(mock.lock().unwrap().register_calls, 2);

    // Credentials fixed -> batch upload succeeds under ag_2!
    assert!(matches!(
        shipper.flush_once(&ident2).await,
        FlushOutcome::Empty
    ));
    assert_eq!(outbox.stats().pending, 0);
    assert_eq!(status.snapshot().uploaded_total, 1);
    assert_eq!(
        mock.lock().unwrap().batch_requests.last().unwrap()["agent_id"],
        json!("ag_2")
    );

    // A policy pull 404 without agent_not_found is a failure: the installed policy stays, and
    // the agent keeps its identity.
    let installed = controller.snapshot().policy;
    assert!(installed.is_some());
    mock.lock().unwrap().policy_script.push_back((
        StatusCode::NOT_FOUND,
        r#"{"error":"not_found","message":"no policy"}"#.into(),
    ));
    control.heartbeat().await;
    assert_eq!(control.identity.agent_id, "ag_2");
    assert_eq!(mock.lock().unwrap().register_calls, 2);
    assert_eq!(controller.snapshot().policy, installed);

    // Policy pull 404 with agent_not_found triggers re-registration -> ag_3!
    mock.lock().unwrap().policy_script.push_back((
        StatusCode::NOT_FOUND,
        r#"{"error":"agent_not_found","message":"agent not found"}"#.into(),
    ));
    control.heartbeat().await;
    assert_eq!(control.identity.agent_id, "ag_3");
    assert_eq!(mock.lock().unwrap().register_calls, 3);
    let persisted3: PersistedIdentity =
        serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
    assert_eq!(persisted3.agent_id, "ag_3");

    // Heartbeat 401 keeps persisted ag_3 without re-registering.
    mock.lock().unwrap().heartbeat_script.push_back((
        StatusCode::UNAUTHORIZED,
        json!({ "error": "unauthorized", "message": "bad secret" }),
    ));
    control.heartbeat().await;
    assert_eq!(control.identity.agent_id, "ag_3");
    assert_eq!(mock.lock().unwrap().register_calls, 3);
}

#[tokio::test]
async fn hook_miss_uploads_via_batch_as_error_diagnostic_never_attack() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
    control.ensure_registered().await;

    let primary_hm = WalRecord {
        client_event_id: client_event_id("host-1", 1, 2, 10, ""),
        received_at: "2026-06-06T12:00:00Z".into(),
        raw: json!({
            "timestamp": "2026-06-06T12:00:00Z",
            "kind": "diagnostic",
            "diagnostic": "hook_miss",
            "unit": "SqlHookModule",
            "class": "org.apache.ibatis.executor.statement.BaseStatementHandler",
            "reason": "no_agent_call",
            "code_source": "mybatis-9.9.9.jar",
            "implementation_version": "9.9.9",
            "looked_for": ["prepare(Ljava/sql/Connection;Ljava/lang/Integer;)Ljava/sql/Statement;"],
            "found": ["prepare(Ljava/sql/Connection;Ljava/time/Duration;)Ljava/sql/Statement;"]
        }),
        policy: None,
        received_to: None,
    };
    let backport_hm = WalRecord {
        client_event_id: client_event_id("host-1", 1, 2, 20, ""),
        received_at: "2026-06-06T12:00:01Z".into(),
        raw: json!({
            "timestamp": 1767225600000i64,
            "event": "ohmyrasp-hook-miss",
            "unit": "JavaNJdbcTransformer",
            "class": "org.example.Driver",
            "reason": "transform_failed",
            "exception": "IllegalStateException"
        }),
        policy: None,
        received_to: None,
    };
    outbox.append_batch(&[primary_hm, backport_hm]).unwrap();

    let ident = control.identity.clone();
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::Empty
    ));
    assert_eq!(status.snapshot().uploaded_total, 2);

    let m = mock.lock().unwrap();
    assert_eq!(m.batch_requests.len(), 1);
    assert!(m.single_attacks.is_empty());
    let events = m.batch_requests[0]["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    for ev in events {
        assert_eq!(ev["type"], json!("error"));
        assert_ne!(ev["type"], json!("attack"));
        assert_eq!(ev["hook"], json!("diagnostic"));
        assert_eq!(ev["algorithm"], json!("hook_miss"));
        assert_eq!(ev["severity"], json!("medium"));
        assert_eq!(ev["attributes"]["diagnostic"], json!("hook_miss"));
    }
    assert_eq!(events[0]["attributes"]["unit"], json!("SqlHookModule"));
    assert_eq!(
        events[0]["attributes"]["code_source"],
        json!("mybatis-9.9.9.jar")
    );
    assert_eq!(
        events[1]["attributes"]["unit"],
        json!("JavaNJdbcTransformer")
    );
    assert_eq!(
        events[1]["attributes"]["exception"],
        json!("IllegalStateException")
    );
}

#[tokio::test]
async fn heartbeat_populates_runtime_state_matching_openapi_and_omits_agent_args() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = Arc::new(
        Controller::load_or_init(
            &dir.path().join("control.json"),
            crate::control::Mode::Block,
        )
        .unwrap(),
    );
    controller
        .update_with(
            Some(crate::control::Mode::Block),
            Some(Some(crate::control::OutsideRequest::Log)),
            None,
            None,
        )
        .unwrap();

    let store = Arc::new(EventStore::new(50));
    // Lifecycle event carrying sensitive agent_args that MUST NOT leak.
    let start_ev = AgentEvent::parse_line(
        1,
        "2026-06-06T12:00:00Z".into(),
        r#"{"event":"ohmyrasp-java17-agent-start","java_version":"17.0.10","java_vendor":"Temurin","agent_args":"app_secret=hunter2"}"#,
    )
    .unwrap();
    store.record_lifecycle(&start_ev);

    // Two distinct hook misses + one suppression line.
    for (seq, cls) in [(2, "a.One"), (3, "a.Two")] {
        let ev = AgentEvent::parse_line(
            seq,
            "2026-06-06T12:00:01Z".into(),
            &format!(
                r#"{{"kind":"diagnostic","diagnostic":"hook_miss","unit":"U","class":"{cls}","reason":"no_agent_call"}}"#
            ),
        )
        .unwrap();
        store.record_diagnostic(&ev);
    }
    let sup = AgentEvent::parse_line(
        4,
        "2026-06-06T12:00:02Z".into(),
        r#"{"kind":"diagnostic","diagnostic":"hook_miss_suppressed","limit":32}"#,
    )
    .unwrap();
    store.record_diagnostic(&sup);

    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        app_secret: "secret".into(),
        environment_id: "env".into(),
        ..CloudConfig::default()
    };
    let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
    let (id_tx, _id_rx) = watch::channel(None);
    let (_sd_tx, sd_rx) = watch::channel(false);
    let state = open_state(dir.path(), &cfg, &client, Some(&controller));
    let mut control = ControlHeartbeatTask::new(
        cfg.clone(),
        identity_path(&state.dir),
        client.clone(),
        state.installed.clone(),
        Some(controller.clone()),
        Some(store),
        id_tx,
        ReregisterSignal::default(),
        CloudStatusHandle::new(true),
        sd_rx,
    );

    control.ensure_registered().await;
    // Refuse an oversized policy write so control_write_refused == true on heartbeat.
    let _ = controller.set_policy(Some("a".repeat(crate::control::MAX_CONTROL_BYTES)));
    assert!(controller.policy_refused());

    control.heartbeat().await;

    let bodies = mock.lock().unwrap().heartbeat_bodies.clone();
    assert_eq!(bodies.len(), 1);
    let hb = &bodies[0].1;
    assert_eq!(hb["status"], json!("online"));
    let rs = &hb["runtime_state"];
    openapi::assert_matches("AgentHeartbeat", hb);
    openapi::assert_matches("AgentRuntimeReport", rs);

    assert_eq!(rs["mode"], json!("block"));
    assert_eq!(rs["outside_request"], json!("log"));
    assert_eq!(rs["installed_policy_id"], json!("pol_1"));
    assert_eq!(rs["installed_policy_version"], json!(1));
    assert_eq!(rs["control_write_refused"], json!(true));
    assert_eq!(rs["hook_misses_count"], json!(2));
    assert_eq!(rs["hook_misses_suppressed"], json!(1));
    assert_eq!(rs["agent_line"], json!("java17"));
    assert_eq!(rs["java_version"], json!("17.0.10"));
    assert_eq!(rs["daemon_version"], json!(DAEMON_VERSION));

    let hb_text = hb.to_string();
    assert!(!hb_text.contains("agent_args"));
    assert!(!hb_text.contains("hunter2"));
}

#[tokio::test]
async fn rule_overhead_telemetry_flushes_matching_openapi_chunks_and_handles_errors() {
    use crate::model::{RuleTimingBatch, RuleTimingSample};

    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let store = Arc::new(EventStore::new(50));

    // Record two windows for sql_regex + one for cmd_exec -> additive rollup.
    store.record_rule_timing(&RuleTimingBatch {
        window_ms: 30_000,
        bucket_start: Some("2026-06-06T12:00:00Z".into()),
        rules: vec![
            RuleTimingSample {
                hook: "sql".into(),
                algorithm: "sql_regex".into(),
                executions: 1000,
                blocked: 3,
                total_ns: 40_000_000,
                max_ns: 500_000,
            },
            RuleTimingSample {
                hook: "command".into(),
                algorithm: "cmd_exec".into(),
                executions: 200,
                blocked: 0,
                total_ns: 4_000_000,
                max_ns: 120_000,
            },
        ],
    });
    store.record_rule_timing(&RuleTimingBatch {
        window_ms: 30_000,
        bucket_start: Some("2026-06-06T12:00:00Z".into()),
        rules: vec![RuleTimingSample {
            hook: "sql".into(),
            algorithm: "sql_regex".into(),
            executions: 500,
            blocked: 1,
            total_ns: 35_000_000,
            max_ns: 850_000,
        }],
    });

    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app_1".into(),
        app_secret: "secret".into(),
        environment_id: "env_1".into(),
        ..CloudConfig::default()
    };
    let client = Arc::new(CloudClient::new(cfg).unwrap());
    let ident = CloudIdentity {
        app_id: "app_1".into(),
        environment_id: "env_1".into(),
        agent_id: "ag_1".into(),
        policy_id: Some("pol_1".into()),
        policy_version: 2,
    };
    let (_id_tx, id_rx) = watch::channel(Some(ident.clone()));
    let (_sd_tx, sd_rx) = watch::channel(false);
    let rereg = ReregisterSignal::default();
    let mut flusher = TelemetryFlusherTask::new(client, store.clone(), id_rx, rereg.clone(), sd_rx);
    flusher.backoff = BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20));

    // 1. Transient 503 requeues rollups and backs off; retry succeeds cleanly.
    mock.lock()
        .unwrap()
        .telemetry_script
        .push_back(ScriptedBatch::RawStatus(
            StatusCode::SERVICE_UNAVAILABLE,
            "ch down".into(),
        ));
    assert!(matches!(
        flusher.flush_once(&ident).await,
        FlushOutcome::Backoff(_)
    ));
    assert!(matches!(
        flusher.flush_once(&ident).await,
        FlushOutcome::Empty
    ));

    let reqs = mock.lock().unwrap().telemetry_requests.clone();
    assert_eq!(reqs.len(), 2);
    assert!(
        mock.lock().unwrap().batch_requests.is_empty(),
        "rule-overhead rollups must never go through /events/batch or PG outbox"
    );
    let payload = &reqs[1];

    openapi::assert_matches("RuleOverheadTelemetryRequest", payload);
    let samples = payload["samples"].as_array().unwrap();
    assert_eq!(samples.len(), 2);
    for s in samples {
        openapi::assert_matches("RuleOverheadTelemetrySample", s);
        assert!(
            s.get("policy_id").is_none(),
            "policy_id must be omitted when JVM does not attribute timing samples"
        );
        assert!(
            s.get("policy_version").is_none(),
            "policy_version must be omitted when JVM does not attribute timing samples"
        );
        assert_eq!(s["bucket_start"], json!("2026-06-06T12:00:00Z"));
    }
    // Sorted by (hook, algorithm): ("command","cmd_exec") then ("sql","sql_regex").
    assert_eq!(samples[0]["hook"], json!("command"));
    assert_eq!(samples[0]["rule_id"], json!("cmd_exec"));
    assert_eq!(samples[0]["executions"], json!(200));
    assert_eq!(samples[1]["hook"], json!("sql"));
    assert_eq!(samples[1]["rule_id"], json!("sql_regex"));
    assert_eq!(samples[1]["executions"], json!(1500));
    assert_eq!(samples[1]["blocked"], json!(4));
    assert_eq!(samples[1]["total_ns"], json!(75_000_000));
    assert_eq!(samples[1]["max_ns"], json!(850_000));

    // 2. Chunking & shared 512-key budget: 2 keys already tracked above, so 512 new
    // rules admit only the remaining 510 keys and split into 500 + 10.
    mock.lock().unwrap().telemetry_requests.clear();
    let all_512: Vec<RuleTimingSample> = (0..512u64)
        .map(|i| RuleTimingSample {
            hook: format!("h{}", i % 8),
            algorithm: format!("rule_{i:03}"),
            executions: 10,
            blocked: 0,
            total_ns: 10_000,
            max_ns: 2_000,
        })
        .collect();
    store.record_rule_timing(&RuleTimingBatch {
        window_ms: 30_000,
        bucket_start: Some("2026-06-06T12:01:00Z".into()),
        rules: all_512,
    });
    assert!(matches!(
        flusher.flush_once(&ident).await,
        FlushOutcome::Empty
    ));
    {
        let m = mock.lock().unwrap();
        assert_eq!(m.telemetry_requests.len(), 2);
        assert_eq!(
            m.telemetry_requests[0]["samples"].as_array().unwrap().len(),
            500
        );
        assert_eq!(
            m.telemetry_requests[1]["samples"].as_array().unwrap().len(),
            10
        );
    }

    // 3. 404 agent_not_found notifies reregister with rejected agent_id and retains bucket.
    store.record_rule_timing(&RuleTimingBatch {
        window_ms: 30_000,
        bucket_start: Some("2026-06-06T12:02:00Z".into()),
        rules: vec![RuleTimingSample {
            hook: "sql".into(),
            algorithm: "sql_regex".into(),
            executions: 10,
            blocked: 0,
            total_ns: 1_000,
            max_ns: 500,
        }],
    });
    mock.lock()
        .unwrap()
        .telemetry_script
        .push_back(ScriptedBatch::Respond(
            StatusCode::NOT_FOUND,
            json!({ "error": "agent_not_found", "message": "agent not found" }),
        ));
    assert!(matches!(
        flusher.flush_once(&ident).await,
        FlushOutcome::Backoff(_)
    ));
    rereg.notified().await;
    assert_eq!(rereg.take_pending(), vec!["ag_1".to_string()]);
    assert!(flusher.endpoint_supported);

    // 4. Plain 404 (legacy server without /telemetry/rule-overhead) becomes a clean no-op.
    mock.lock()
        .unwrap()
        .telemetry_script
        .push_back(ScriptedBatch::RawStatus(
            StatusCode::NOT_FOUND,
            "404 page not found".into(),
        ));
    assert!(matches!(
        flusher.flush_once(&ident).await,
        FlushOutcome::Empty
    ));
    assert!(!flusher.endpoint_supported);
}

#[tokio::test]
async fn slow_rule_overhead_telemetry_never_blocks_attack_batch_uploads() {
    use crate::model::{RuleTimingBatch, RuleTimingSample};

    let mock = Arc::new(Mutex::new(BatchMock::default()));
    // /telemetry/rule-overhead does not answer for as long as this test lasts.
    mock.lock()
        .unwrap()
        .telemetry_script
        .push_back(ScriptedBatch::DelayMs(60_000));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = Arc::new(
        Outbox::open(&BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
        })
        .unwrap(),
    );
    let store = Arc::new(EventStore::new(50));
    store.record_rule_timing(&RuleTimingBatch {
        window_ms: 30_000,
        bucket_start: None,
        rules: vec![RuleTimingSample {
            hook: "sql".into(),
            algorithm: "sql_regex".into(),
            executions: 50,
            blocked: 1,
            total_ns: 2_000_000,
            max_ns: 100_000,
        }],
    });

    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        app_secret: "secret".into(),
        environment_id: "env".into(),
        upload_interval_ms: 50,
        ..CloudConfig::default()
    };
    let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
    let wal_notify = Arc::new(Notify::new());
    let status = CloudStatusHandle::with_outbox(true, outbox.clone());
    let (sd_tx, sd_rx) = watch::channel(false);

    let ident = CloudIdentity {
        app_id: "app".into(),
        environment_id: "env".into(),
        agent_id: "ag_1".into(),
        ..Default::default()
    };
    let (_id_tx, id_rx) = watch::channel(Some(ident));
    let rereg = ReregisterSignal::default();

    let mut telemetry = TelemetryFlusherTask::new(
        client.clone(),
        store,
        id_rx.clone(),
        rereg.clone(),
        sd_rx.clone(),
    );
    telemetry.flush_interval = Duration::from_millis(50);
    let shipper = HttpShipperTask::new(
        cfg,
        client,
        outbox.clone(),
        wal_notify.clone(),
        id_rx,
        rereg,
        status.clone(),
        sd_rx,
    );
    let tel_join = tokio::spawn(telemetry.run());
    let ship_join = tokio::spawn(shipper.run());

    // Let the telemetry task start its call.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // The attack is uploaded while that call waits. How long it takes is the machine's business.
    let start = Instant::now();
    outbox
        .append_batch(&[wal_event(1, "urgent-attack")])
        .unwrap();
    wal_notify.notify_one();
    while status.snapshot().uploaded_total < 1 && start.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!tel_join.is_finished());
    assert!(
        mock.lock().unwrap().telemetry_script.is_empty(),
        "the telemetry call has begun"
    );
    assert_eq!(
        status.snapshot().uploaded_total,
        1,
        "attack upload was blocked by stalled telemetry"
    );

    let _ = sd_tx.send(true);
    tel_join.abort();
    let _ = ship_join.await;
}

#[tokio::test]
async fn truncated_or_mismatched_202_batch_response_retries_without_advancing_wal() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    {
        let mut m = mock.lock().unwrap();
        // 1. Truncated JSON 202 body.
        m.batch_script.push_back(ScriptedBatch::RawStatus(
            StatusCode::ACCEPTED,
            r#"{"accepted":2,"deduplicated":0"#.into(),
        ));
        // 2. Empty 202 body.
        m.batch_script.push_back(ScriptedBatch::RawStatus(
            StatusCode::ACCEPTED,
            String::new(),
        ));
        // 3. Count mismatch (sent 2, only accounted for 1).
        m.batch_script.push_back(ScriptedBatch::Respond(
            StatusCode::ACCEPTED,
            json!({ "accepted": 1, "deduplicated": 0, "rejected": [] }),
        ));
        // 4. Out-of-bounds rejection index.
        m.batch_script.push_back(ScriptedBatch::Respond(
            StatusCode::ACCEPTED,
            json!({
                "accepted": 1,
                "deduplicated": 0,
                "rejected": [{ "index": 5, "code": "invalid", "message": "oob" }]
            }),
        ));
        // 5. Duplicate rejection index.
        m.batch_script.push_back(ScriptedBatch::Respond(
            StatusCode::ACCEPTED,
            json!({
                "accepted": 0,
                "deduplicated": 0,
                "rejected": [
                    { "index": 0, "code": "a", "message": "a" },
                    { "index": 0, "code": "b", "message": "b" }
                ]
            }),
        ));
        // 6. Default valid 202 follows.
    }
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
    control.ensure_registered().await;
    let ident = control.identity.clone();

    outbox
        .append_batch(&[wal_event(1, "ev-1"), wal_event(2, "ev-2")])
        .unwrap();

    for attempt in 1..=5 {
        assert!(
            matches!(shipper.flush_once(&ident).await, FlushOutcome::Backoff(_)),
            "malformed 202 attempt {attempt} must return Backoff, not accept"
        );
        assert_eq!(
            outbox.stats().pending,
            2,
            "WAL ack must not advance on malformed 202 attempt {attempt}"
        );
        assert_eq!(status.snapshot().uploaded_total, 0);
        assert_eq!(status.snapshot().dead_lettered_total, 0);
    }

    // Valid 202 retry succeeds and advances the WAL cleanly.
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::Empty
    ));
    assert_eq!(outbox.stats().pending, 0);
    assert_eq!(status.snapshot().uploaded_total, 2);
    assert_eq!(mock.lock().unwrap().batch_requests.len(), 6);
}

/// The API refuses a batch of more than 65,536 JSON values (`max_upload_values` of
/// `control/limits.properties`) whatever its bytes, so the shipper starts a new batch before
/// one would hold more, as it does before one would hold too many bytes.
#[tokio::test]
async fn a_batch_never_holds_more_values_than_the_api_takes() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
    control.ensure_registered().await;
    let ident = control.identity.clone();

    let records: Vec<WalRecord> = (1..=3u64)
        .map(|seq| {
            let mut record = wal_event(seq, &format!("many-{seq}"));
            record.raw["details"] = json!({ "values": vec![0; 30_000] });
            record
        })
        .collect();
    outbox.append_batch(&records).unwrap();
    while matches!(shipper.flush_once(&ident).await, FlushOutcome::More) {}
    assert_eq!(outbox.stats().pending, 0);
    assert_eq!(status.snapshot().uploaded_total, 3);
    let requests = mock.lock().unwrap().batch_requests.clone();
    let sizes: Vec<usize> = requests
        .iter()
        .map(|request| request["events"].as_array().unwrap().len())
        .collect();
    assert_eq!(sizes, [2, 1], "two events fit in a batch, three do not");
    for request in &requests {
        assert!(crate::model::json_values(request) <= 65_536);
    }
}

#[tokio::test]
async fn oversized_single_event_is_dead_lettered_without_posting() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut control, mut shipper, outbox, status) = make_harness(dir.path(), addr, None);
    control.ensure_registered().await;
    let ident = control.identity.clone();

    // Construct a single event whose serialized JSON exceeds MAX_BATCH_PAYLOAD_BYTES (< 2 MiB)
    // sandwiched between two normal valid events.
    let huge_msg = "x".repeat(MAX_BATCH_PAYLOAD_BYTES + 1024);
    outbox
        .append_batch(&[
            wal_event(1, "valid-before"),
            wal_event(2, &huge_msg),
            wal_event(3, "valid-after"),
        ])
        .unwrap();

    // First flush sends ONLY valid-before and stops before the oversized event.
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::More
    ));
    assert_eq!(mock.lock().unwrap().batch_requests.len(), 1);
    assert_eq!(
        mock.lock().unwrap().batch_requests[0]["events"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Second flush sees oversized event at head, dead-letters it immediately WITHOUT
    // sending an HTTP POST, and ships valid-after in the second HTTP request.
    assert!(matches!(
        shipper.flush_once(&ident).await,
        FlushOutcome::Empty
    ));
    assert_eq!(outbox.stats().pending, 0);
    assert_eq!(status.snapshot().dead_lettered_total, 1);
    assert_eq!(status.snapshot().uploaded_total, 2);
    let reqs = mock.lock().unwrap().batch_requests.clone();
    assert_eq!(
        reqs.len(),
        2,
        "oversized single event must never be sent over HTTP"
    );
    assert_eq!(reqs[0]["events"][0]["message"], json!("valid-before"));
    assert_eq!(reqs[1]["events"][0]["message"], json!("valid-after"));
}

#[tokio::test]
async fn stale_reregister_signal_does_not_invalidate_newer_agent_id() {
    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let id_path = identity_path(&deployment_dir_at(dir.path(), addr));
    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app".into(),
        app_secret: "secret".into(),
        environment_id: "env".into(),
        heartbeat_interval_s: 60,
        ..CloudConfig::default()
    };
    let client = Arc::new(CloudClient::new(cfg.clone()).unwrap());
    let (id_tx, id_rx) = watch::channel(None);
    let (sd_tx, sd_rx) = watch::channel(false);
    let rereg = ReregisterSignal::default();

    let task = ControlHeartbeatTask::new(
        cfg.clone(),
        id_path.clone(),
        client.clone(),
        open_state(dir.path(), &cfg, &client, None).installed,
        None,
        None,
        id_tx,
        rereg.clone(),
        CloudStatusHandle::new(true),
        sd_rx,
    );
    let join = tokio::spawn(task.run());

    // Wait for initial registration -> ag_1.
    let deadline = Instant::now() + Duration::from_secs(2);
    while id_rx.borrow().as_ref().map(|i| i.agent_id.as_str()) != Some("ag_1")
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(id_rx.borrow().as_ref().unwrap().agent_id, "ag_1");

    // Matching 404 signal for active ag_1 re-registers as ag_2.
    rereg.notify_rejected("ag_1");
    let deadline = Instant::now() + Duration::from_secs(2);
    while id_rx.borrow().as_ref().map(|i| i.agent_id.as_str()) != Some("ag_2")
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(id_rx.borrow().as_ref().unwrap().agent_id, "ag_2");
    assert_eq!(mock.lock().unwrap().register_calls, 2);

    // Stale delayed 404 signal for superseded ag_1 MUST NOT invalidate ag_2!
    rereg.notify_rejected("ag_1");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(id_rx.borrow().as_ref().unwrap().agent_id, "ag_2");
    assert_eq!(
        mock.lock().unwrap().register_calls,
        2,
        "stale ag_1 rejection must not trigger re-registration"
    );
    let persisted: PersistedIdentity =
        serde_json::from_str(&std::fs::read_to_string(&id_path).unwrap()).unwrap();
    assert_eq!(persisted.agent_id, "ag_2");

    // Matching 404 signal for active ag_2 re-registers as ag_3.
    rereg.notify_rejected("ag_2");
    let deadline = Instant::now() + Duration::from_secs(2);
    while id_rx.borrow().as_ref().map(|i| i.agent_id.as_str()) != Some("ag_3")
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(id_rx.borrow().as_ref().unwrap().agent_id, "ag_3");
    assert_eq!(mock.lock().unwrap().register_calls, 3);

    let _ = sd_tx.send(true);
    join.await.unwrap();
}

#[tokio::test]
async fn rule_overhead_clamps_i64_continues_after_chunk_reject_preserves_bucket_and_flushes_on_shutdown()
 {
    use crate::model::{RuleTimingBatch, RuleTimingSample};

    let mock = Arc::new(Mutex::new(BatchMock::default()));
    let addr = mock_batch_control_plane(mock.clone()).await;
    let cfg = CloudConfig {
        enabled: true,
        backend_url: format!("http://{addr}"),
        app_id: "app_1".into(),
        app_secret: "secret".into(),
        environment_id: "env_1".into(),
        ..CloudConfig::default()
    };
    let client = Arc::new(CloudClient::new(cfg).unwrap());
    let ident_v1 = CloudIdentity {
        app_id: "app_1".into(),
        environment_id: "env_1".into(),
        agent_id: "ag_1".into(),
        policy_id: Some("pol_1".into()),
        policy_version: 1,
    };
    let ident_v2 = CloudIdentity {
        policy_id: Some("pol_2".into()),
        policy_version: 2,
        ..ident_v1.clone()
    };

    // A. Counter clamping to i64::MAX + failed bucket preserves original bucket_start & policy.
    {
        let store = Arc::new(EventStore::new(50));
        let (_id_tx, id_rx) = watch::channel(Some(ident_v1.clone()));
        let (_sd_tx, sd_rx) = watch::channel(false);
        let mut flusher = TelemetryFlusherTask::new(
            client.clone(),
            store.clone(),
            id_rx,
            ReregisterSignal::default(),
            sd_rx,
        );
        flusher.backoff = BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20));

        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:05:00Z".into()),
            rules: vec![RuleTimingSample {
                hook: "sql".into(),
                algorithm: "rule_old".into(),
                executions: u64::MAX,
                blocked: u64::MAX - 1,
                total_ns: u64::MAX,
                max_ns: (i64::MAX as u64).saturating_add(100),
            }],
        });

        // First attempt hits 503 -> sealed bucket stays in flusher.pending_buckets with its source minute.
        mock.lock()
            .unwrap()
            .telemetry_script
            .push_back(ScriptedBatch::RawStatus(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporary".into(),
            ));
        assert!(matches!(
            flusher.flush_once(&ident_v1).await,
            FlushOutcome::Backoff(_)
        ));

        // Policy updates to pol_2@2 and a new window arrives for rule_new in a later minute.
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:06:00Z".into()),
            rules: vec![RuleTimingSample {
                hook: "cmd".into(),
                algorithm: "rule_new".into(),
                executions: 7,
                blocked: 1,
                total_ns: 7_000,
                max_ns: 2_000,
            }],
        });
        mock.lock().unwrap().telemetry_requests.clear();
        assert!(matches!(
            flusher.flush_once(&ident_v2).await,
            FlushOutcome::Empty
        ));

        let reqs = mock.lock().unwrap().telemetry_requests.clone();
        assert_eq!(reqs.len(), 2, "old and new buckets must remain separate");
        let s_old = &reqs[0]["samples"][0];
        assert_eq!(s_old["rule_id"], json!("rule_old"));
        assert!(s_old.get("policy_id").is_none());
        assert!(s_old.get("policy_version").is_none());
        assert_eq!(s_old["bucket_start"], json!("2026-06-06T12:05:00Z"));
        assert_eq!(s_old["executions"], json!(i64::MAX));
        assert_eq!(s_old["blocked"], json!(i64::MAX));
        assert_eq!(s_old["total_ns"], json!(i64::MAX));
        assert_eq!(s_old["max_ns"], json!(i64::MAX));

        let s_new = &reqs[1]["samples"][0];
        assert_eq!(s_new["rule_id"], json!("rule_new"));
        assert!(s_new.get("policy_id").is_none());
        assert!(s_new.get("policy_version").is_none());
        assert_eq!(s_new["bucket_start"], json!("2026-06-06T12:06:00Z"));
    }

    // B. Single chunk PermanentReject (400) drops ONLY that chunk and continues sending chunk 2.
    {
        mock.lock().unwrap().telemetry_requests.clear();
        let store = Arc::new(EventStore::new(50));
        let all_512: Vec<RuleTimingSample> = (0..512u64)
            .map(|i| RuleTimingSample {
                hook: format!("h{}", i % 8),
                algorithm: format!("r_{i:03}"),
                executions: 10,
                blocked: 0,
                total_ns: 10_000,
                max_ns: 2_000,
            })
            .collect();
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:07:00Z".into()),
            rules: all_512,
        });
        mock.lock()
            .unwrap()
            .telemetry_script
            .push_back(ScriptedBatch::RawStatus(
                StatusCode::BAD_REQUEST,
                "bad chunk 0".into(),
            ));
        let (_id_tx, id_rx) = watch::channel(Some(ident_v1.clone()));
        let (_sd_tx, sd_rx) = watch::channel(false);
        let mut flusher = TelemetryFlusherTask::new(
            client.clone(),
            store,
            id_rx,
            ReregisterSignal::default(),
            sd_rx,
        );
        assert!(matches!(
            flusher.flush_once(&ident_v1).await,
            FlushOutcome::Empty
        ));
        let reqs = mock.lock().unwrap().telemetry_requests.clone();
        assert_eq!(
            reqs.len(),
            2,
            "second chunk must still be attempted after first chunk PermanentReject"
        );
        assert_eq!(reqs[0]["samples"].as_array().unwrap().len(), 500);
        assert_eq!(reqs[1]["samples"].as_array().unwrap().len(), 12);
    }

    // C. Graceful shutdown flushes pending telemetry before exiting and respects deadline.
    {
        mock.lock().unwrap().telemetry_requests.clear();
        let store = Arc::new(EventStore::new(50));
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: None,
            rules: vec![RuleTimingSample {
                hook: "sql".into(),
                algorithm: "shutdown_sample".into(),
                executions: 12,
                blocked: 0,
                total_ns: 12_000,
                max_ns: 3_000,
            }],
        });
        let (_id_tx, id_rx) = watch::channel(Some(ident_v1.clone()));
        let (sd_tx, sd_rx) = watch::channel(false);
        let flusher = TelemetryFlusherTask::new(
            client.clone(),
            store,
            id_rx,
            ReregisterSignal::default(),
            sd_rx,
        );
        let join = tokio::spawn(flusher.run());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            mock.lock().unwrap().telemetry_requests.is_empty(),
            "periodic 60s tick must not have fired yet"
        );
        let _ = sd_tx.send(true);
        join.await.unwrap();
        let reqs = mock.lock().unwrap().telemetry_requests.clone();
        assert_eq!(
            reqs.len(),
            1,
            "shutdown must run bounded final telemetry flush"
        );
        assert_eq!(reqs[0]["samples"][0]["rule_id"], json!("shutdown_sample"));
    }

    // D. Shutdown final telemetry flush respects final_flush_deadline against stalled server.
    {
        mock.lock()
            .unwrap()
            .telemetry_script
            .push_back(ScriptedBatch::DelayMs(500));
        let store = Arc::new(EventStore::new(50));
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: None,
            rules: vec![RuleTimingSample {
                hook: "sql".into(),
                algorithm: "stalled_sample".into(),
                executions: 1,
                blocked: 0,
                total_ns: 1_000,
                max_ns: 1_000,
            }],
        });
        let (_id_tx, id_rx) = watch::channel(Some(ident_v1));
        let (_sd_tx, sd_rx) = watch::channel(true);
        let mut flusher =
            TelemetryFlusherTask::new(client, store, id_rx, ReregisterSignal::default(), sd_rx);
        flusher.final_flush_deadline = Duration::from_millis(80);
        let start = Instant::now();
        flusher.run().await;
        assert!(
            start.elapsed() < Duration::from_millis(350),
            "shutdown telemetry flush must respect final_flush_deadline (took {:?})",
            start.elapsed()
        );
    }
}

impl CloudStatusHandle {
    pub fn new(enabled: bool) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CloudStatus {
                enabled,
                ..Default::default()
            })),
            outbox: None,
        }
    }
}

impl BackoffPolicy {
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            attempts: 0,
        }
    }
}

mod budget_test;
mod provenance_test;
