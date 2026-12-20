//! What the daemon believes is installed in `control.json` after it restarts, however the last
//! run ended and whatever the cloud deployment is now.
//!
//! A "life" is one process: it starts the heartbeat task, waits until the task has settled the
//! policy and published an identity, and stops it. Between two lives nothing of the first
//! survives but the files in the buffer directory and the control file, and the control file is
//! read back from disk. A crash is a life whose durable writes stop after a chosen number of
//! them ([`crate::util::crash`]); the tests try every cut.

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::sync::watch;

use super::{
    BatchMock, fleet_controller, make_harness, mock_batch_control_plane, open_state, policy_doc,
    wal_event,
};
use crate::cloud::CloudClient;
use crate::config::CloudConfig;
use crate::control::Controller;
use crate::identity_store::{DocumentPolicy, PolicyRef, document_policy, identity_path};
use crate::installed_policy::InstalledPolicy;
use crate::model::CloudIdentity;
use crate::uploader::heartbeat::ControlHeartbeatTask;
use crate::uploader::{CloudStatusHandle, ReregisterSignal};
use crate::util::crash;

/// One cloud deployment: a control plane and the application it serves.
struct Cloud {
    mock: Arc<Mutex<BatchMock>>,
    addr: std::net::SocketAddr,
    app_id: &'static str,
}

impl Cloud {
    async fn new(app_id: &'static str) -> Self {
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        let addr = mock_batch_control_plane(mock.clone()).await;
        Self { mock, addr, app_id }
    }

    /// The next pulls serve these documents, then every pull fails.
    fn serve_once(&self, docs: &[String]) {
        let mut m = self.mock.lock().unwrap();
        m.policy_script = docs.iter().map(|d| (StatusCode::OK, d.clone())).collect();
    }

    fn pulls_fail(&self) {
        let mut m = self.mock.lock().unwrap();
        m.policy_down = true;
        m.policy_script = VecDeque::new();
    }

    fn pulls_work(&self) {
        self.mock.lock().unwrap().policy_down = false;
    }

    fn config(&self) -> CloudConfig {
        CloudConfig {
            enabled: true,
            backend_url: format!("http://{}", self.addr),
            app_id: self.app_id.into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            ..CloudConfig::default()
        }
    }

    fn calls(&self) -> Vec<&'static str> {
        self.mock.lock().unwrap().calls.clone()
    }
}

/// One process life against `cloud`, ended by a crash after `writes` durable writes (`None`: it
/// ends cleanly). Returns the identity the daemon published and the number of durable writes the
/// life made.
async fn life(dir: &Path, cloud: &Cloud, writes: Option<usize>) -> (CloudIdentity, usize) {
    let controller = fleet_controller(dir);
    let client = Arc::new(CloudClient::new(cloud.config()).unwrap());
    let state = open_state(dir, &cloud.config(), &client, Some(&controller));
    let (id_tx, mut id_rx) = watch::channel(None);
    let (sd_tx, sd_rx) = watch::channel(false);
    let task = ControlHeartbeatTask::new(
        cloud.config(),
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
    crash::reset_count();
    crash::allow_writes(writes);
    let join = tokio::spawn(task.run());
    // A 404 first publishes "no identity", then the identity of the new registration.
    let published = tokio::time::timeout(
        Duration::from_secs(5),
        id_rx.wait_for(|identity| identity.is_some()),
    )
    .await
    .expect("the daemon published an identity within 5s")
    .expect("the identity channel stayed open")
    .clone()
    .expect("identity published");
    let _ = sd_tx.send(true);
    join.await.unwrap();
    let made = crash::writes_made();
    crash::allow_writes(None);
    (published, made)
}

/// The policy the control file in `dir` holds, as its own document names it.
fn control_file_policy(dir: &Path) -> Option<PolicyRef> {
    let controller: Arc<Controller> = fleet_controller(dir);
    let text = controller.snapshot().policy?;
    match document_policy(&text) {
        DocumentPolicy::Named(named) => Some(named),
        DocumentPolicy::Empty | DocumentPolicy::Unnamed => None,
    }
}

fn reported(identity: &CloudIdentity) -> Option<PolicyRef> {
    identity.policy_id.as_ref().map(|id| PolicyRef {
        id: Some(id.clone()),
        version: identity.policy_version,
    })
}

fn named(id: &str, version: i64) -> Option<PolicyRef> {
    Some(PolicyRef {
        id: Some(id.into()),
        version,
    })
}

/// The runtime state the last heartbeat of `cloud` carried, when it had one.
fn last_runtime_state(cloud: &Cloud) -> Option<Value> {
    let m = cloud.mock.lock().unwrap();
    m.heartbeat_bodies
        .last()
        .map(|(_, body)| body["runtime_state"].clone())
}

/// A life installs `pol_b@2` over `before` (nothing, or `pol_a@1` it installed in an earlier
/// life), crashing after `writes` durable writes. The next life, with every pull failing, must
/// report what the control file holds and nothing else.
async fn install_then_restart(
    before: Option<&str>,
    writes: Option<usize>,
    lose_identity: bool,
) -> usize {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    if let Some(id) = before {
        cloud.serve_once(&[policy_doc(id, 1)]);
        life(dir.path(), &cloud, None).await;
    }
    cloud.serve_once(&[policy_doc("pol_b", 2)]);
    let (_, made) = life(dir.path(), &cloud, writes).await;

    if lose_identity {
        let _ = std::fs::remove_file(identity_file(dir.path(), &cloud));
    }
    let held = control_file_policy(dir.path());
    assert!(
        held == named("pol_b", 2) || held == before.and_then(|id| named(id, 1)),
        "the control file holds a document nobody installed: {held:?}"
    );
    cloud.pulls_fail();
    let (restarted, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(
        reported(&restarted),
        held,
        "after a crash cut at {writes:?} durable writes ({made} made) the daemon reports a \
         policy other than the one in the control file"
    );
    made
}

async fn at_every_cut(before: Option<&str>, lose_identity: bool) {
    // A full run counts the durable writes there are to cut after.
    let total = install_then_restart(before, None, lose_identity).await;
    assert!(total >= 3, "the install made {total} durable writes");
    for cut in 0..total {
        install_then_restart(before, Some(cut), lose_identity).await;
    }
}

#[tokio::test]
async fn a_crash_at_any_boundary_of_a_first_install_leaves_a_state_the_next_start_reads() {
    at_every_cut(None, false).await;
}

#[tokio::test]
async fn a_crash_at_any_boundary_of_a_replacement_leaves_a_state_the_next_start_reads() {
    at_every_cut(Some("pol_a"), false).await;
}

#[tokio::test]
async fn a_crash_followed_by_a_lost_agent_identity_still_reads_the_installed_policy() {
    at_every_cut(None, true).await;
    at_every_cut(Some("pol_a"), true).await;
}

/// Deployment A installs `pol_a@4`; the daemon is then pointed at deployment B (another
/// application), whose pulls all fail, across two restarts. `crash_in_second` cuts the second
/// life's durable writes.
async fn pointed_at_another_deployment(crash_in_second: Option<usize>) -> usize {
    let dir = tempfile::tempdir().unwrap();
    let a = Cloud::new("app_a").await;
    a.serve_once(&[policy_doc("pol_a", 4)]);
    let (first, _) = life(dir.path(), &a, None).await;
    assert_eq!(reported(&first), named("pol_a", 4));

    let b = Cloud::new("app_b").await;
    b.pulls_fail();
    let (second, made) = life(dir.path(), &b, crash_in_second).await;
    assert_eq!(reported(&second), None, "B's first life");
    // The control file is left as found: it is B's pull that replaces it, not B's absence.
    assert_eq!(control_file_policy(dir.path()), named("pol_a", 4));

    let (third, _) = life(dir.path(), &b, None).await;
    assert_eq!(
        reported(&third),
        None,
        "B's second life reports deployment A's policy (crash cut {crash_in_second:?})"
    );
    if let Some(state) = last_runtime_state(&b) {
        assert!(state.get("installed_policy_id").is_none(), "{state}");
        assert!(state.get("installed_policy_version").is_none(), "{state}");
    }
    made
}

#[tokio::test]
async fn a_deployment_change_never_reports_the_old_policy_across_two_restarts() {
    let total = pointed_at_another_deployment(None).await;
    for cut in 0..total {
        pointed_at_another_deployment(Some(cut)).await;
    }
}

#[tokio::test]
async fn a_same_deployment_reregistration_keeps_the_installed_policy_when_the_pull_fails() {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    cloud.serve_once(&[policy_doc("pol_a", 4)]);
    let (first, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(reported(&first), named("pol_a", 4));

    // The control plane forgot this agent: the next heartbeat is a 404, the daemon registers
    // again under a new agent id, and the pull that follows fails.
    cloud.pulls_fail();
    cloud.mock.lock().unwrap().heartbeat_script.push_back((
        StatusCode::NOT_FOUND,
        json!({ "error": "agent_not_found", "message": "agent not found" }),
    ));
    let before = cloud.calls().len();
    let (second, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(cloud.calls()[before..], ["heartbeat", "register", "pull"]);
    assert_eq!(second.agent_id, "ag_2");
    assert_eq!(reported(&second), named("pol_a", 4));

    // And the new agent id restarts with it.
    let (third, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(third.agent_id, "ag_2");
    assert_eq!(reported(&third), named("pol_a", 4));
}

#[tokio::test]
async fn a_same_deployment_reregistration_whose_pull_works_installs_what_the_pull_brings() {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    cloud.serve_once(&[policy_doc("pol_a", 4)]);
    life(dir.path(), &cloud, None).await;

    cloud.pulls_work();
    cloud.serve_once(&[policy_doc("pol_a", 5)]);
    cloud.mock.lock().unwrap().heartbeat_script.push_back((
        StatusCode::NOT_FOUND,
        json!({ "error": "agent_not_found", "message": "agent not found" }),
    ));
    let (second, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(reported(&second), named("pol_a", 5));
    assert_eq!(control_file_policy(dir.path()), named("pol_a", 5));
}

/// A life that installs `pol_a@4`, then `change` applied to its buffer directory, then a life
/// whose pulls fail: what it reports.
async fn reported_after(change: impl FnOnce(&Path)) -> Option<PolicyRef> {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    cloud.serve_once(&[policy_doc("pol_a", 4)]);
    life(dir.path(), &cloud, None).await;
    change(dir.path());
    cloud.pulls_fail();
    reported(&life(dir.path(), &cloud, None).await.0)
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test]
async fn the_files_that_vouch_for_the_policy_are_trusted_only_when_private() {
    // Nothing changed: both files vouch.
    assert_eq!(reported_after(|_| {}).await, named("pol_a", 4));

    for mode in [0o666, 0o664, 0o662] {
        // Group- or world-writable: neither file may vouch.
        let after = reported_after(|dir| {
            chmod(&file_under(dir, "agent-identity.json"), mode);
            chmod(&record_file(dir), mode);
        })
        .await;
        assert_eq!(after, None, "mode {mode:o}");

        // The identity file alone, with the record gone.
        let after = reported_after(|dir| {
            std::fs::remove_file(record_file(dir)).unwrap();
            chmod(&file_under(dir, "agent-identity.json"), mode);
        })
        .await;
        assert_eq!(after, None, "identity file alone, mode {mode:o}");
    }
}

/// Receives one detection under whatever policy is installed now, as the tailer does.
fn receive(outbox: &crate::outbox::Outbox, installed: &InstalledPolicy, offset: u64) {
    let store = crate::store::EventStore::new(10);
    let notify = tokio::sync::Notify::new();
    let seq = std::sync::atomic::AtomicU64::new(1);
    let line = crate::tailer::TailLine {
        dev: 1,
        ino: 2,
        line_offset: offset,
        text: json!({
            "hook": "sql",
            "algorithm": "sqli",
            "action": "block",
            "confidence": 95,
            "message": format!("event-{offset}"),
        })
        .to_string(),
        end: crate::tailer::SpoolCursor {
            dev: 1,
            ino: 2,
            offset: offset + 1,
            seq: 0,
            line: None,
        },
    };
    assert!(crate::ingest_tail_lines(
        &[line],
        "host",
        &seq,
        &store,
        outbox,
        &notify,
        installed,
        None,
    ));
}

fn uploaded_policies(cloud: &Cloud) -> Vec<(String, Option<String>, Option<i64>)> {
    let m = cloud.mock.lock().unwrap();
    m.batch_requests
        .iter()
        .flat_map(|b| b["events"].as_array().unwrap().iter())
        .map(|e| {
            (
                e["message"].as_str().unwrap().to_string(),
                e["policy_id"].as_str().map(str::to_string),
                e["policy_version"].as_i64(),
            )
        })
        .collect()
}

#[tokio::test]
async fn an_event_keeps_the_policy_it_was_received_under_across_a_restart_that_installs_another() {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    cloud.serve_once(&[policy_doc("pol_a", 1)]);

    // Received under A, then the daemon stops before it uploads anything.
    {
        let (mut control, _shipper, outbox, _status) =
            make_harness(dir.path(), cloud.addr, Some(fleet_controller(dir.path())));
        control.ensure_registered().await;
        assert_eq!(reported(&control.identity), named("pol_a", 1));
        receive(&outbox, &control.installed, 0);
        // A record written before the daemon attributed events: no policy is known for it.
        outbox.append_batch(&[wal_event(9, "legacy")]).unwrap();
    }

    // The restart installs B before anything is shipped.
    cloud.serve_once(&[policy_doc("pol_b", 2)]);
    let (mut control, mut shipper, outbox, _status) =
        make_harness(dir.path(), cloud.addr, Some(fleet_controller(dir.path())));
    control.ensure_registered().await;
    assert_eq!(reported(&control.identity), named("pol_b", 2));
    receive(&outbox, &control.installed, 100);
    let ident = control.identity.clone();
    let _ = shipper.flush_once(&ident).await;

    assert_eq!(
        uploaded_policies(&cloud),
        vec![
            ("event-0".to_string(), Some("pol_a".to_string()), Some(1)),
            ("legacy".to_string(), None, None),
            ("event-100".to_string(), Some("pol_b".to_string()), Some(2)),
        ]
    );
}

/// A daemon of `cloud` starting on `dir` as `main` starts one: the control file, the installed
/// policy and its decision-model overlay, the WAL, and the two cloud tasks.
struct Process {
    controller: Arc<Controller>,
    broker: Arc<crate::decision::DecisionBroker>,
    control: ControlHeartbeatTask,
    shipper: crate::uploader::shipper::HttpShipperTask,
    outbox: Arc<crate::outbox::Outbox>,
    /// What the start reports as waiting for another deployment.
    held: Vec<crate::deployment::HeldEvents>,
}

fn start(dir: &Path, cloud: &Cloud) -> Process {
    let controller = fleet_controller(dir);
    let broker = Arc::new(crate::decision::DecisionBroker::disabled());
    let client = Arc::new(CloudClient::new(cloud.config()).unwrap());
    let state = crate::open_persisted(
        &crate::config::BufferConfig {
            dir: dir.to_path_buf(),
            max_pending: 1000,
            max_pending_bytes: 16 * 1024 * 1024,
        },
        Some(&deployment_of(cloud)),
        &controller,
        &broker,
    )
    .unwrap();
    controller.attach_decision_broker(broker.clone());
    let outbox = state.outbox.clone();
    let (id_tx, id_rx) = watch::channel(None);
    let (_sd_tx, sd_rx) = watch::channel(false);
    let rereg = ReregisterSignal::default();
    let status = CloudStatusHandle::with_outbox(true, outbox.clone());
    let control = ControlHeartbeatTask::new(
        cloud.config(),
        identity_path(&state.dir),
        client.clone(),
        state.installed.clone(),
        Some(controller.clone()),
        None,
        id_tx,
        rereg.clone(),
        status.clone(),
        sd_rx.clone(),
    );
    let shipper = crate::uploader::shipper::HttpShipperTask::new(
        cloud.config(),
        client,
        outbox.clone(),
        Arc::new(tokio::sync::Notify::new()),
        id_rx,
        rereg,
        status,
        sd_rx,
    );
    Process {
        controller,
        broker,
        control,
        shipper,
        outbox,
        held: state.held,
    }
}

/// The document of a deployment that assigns no policy and configures the decision model.
fn empty_doc_with_overlay() -> String {
    json!({
        "version": 0,
        "status": "empty",
        "rules": [],
        "canary_percent": 0,
        "config": { "decision_model": { "enabled": true, "provider": "jev", "log_threshold": 0.42 } },
    })
    .to_string()
}

const OVERLAY_LOG_THRESHOLD: f64 = 0.42;

/// The premise every earlier round kept: each file the daemon keeps can be trusted on its own
/// when it starts. Deployment A leaves its state in the buffer directory and the control file
/// (an empty document carrying A's decision-model settings, and an event A received and could
/// not upload yet); the daemon is pointed at deployment B. B must act on none of it: no
/// settings of A's restored, no event of A's uploaded to B, no policy of A's reported.
#[tokio::test]
async fn a_daemon_pointed_at_another_deployment_acts_on_nothing_the_first_left() {
    let dir = tempfile::tempdir().unwrap();
    let a = Cloud::new("app_a").await;
    a.serve_once(&[empty_doc_with_overlay()]);
    {
        let mut process = start(dir.path(), &a);
        process.control.ensure_registered().await;
        process
            .controller
            .set_decision_model(process.broker.agent_control())
            .unwrap();
        assert_eq!(
            process.broker.config_snapshot().log_threshold,
            OVERLAY_LOG_THRESHOLD,
            "A's own settings apply under A"
        );
        receive(&process.outbox, &process.control.installed, 0);
        a.mock
            .lock()
            .unwrap()
            .batch_script
            .push_back(super::ScriptedBatch::RawStatus(
                StatusCode::SERVICE_UNAVAILABLE,
                String::new(),
            ));
        let ident = process.control.identity.clone();
        let _ = process.shipper.flush_once(&ident).await;
        assert_eq!(
            process.outbox.stats().pending,
            1,
            "A's event waits in the WAL"
        );
    }

    let b = Cloud::new("app_b").await;
    b.pulls_fail();
    let mut process = start(dir.path(), &b);
    let mut acted_on = Vec::new();
    if process.broker.config_snapshot().log_threshold == OVERLAY_LOG_THRESHOLD {
        acted_on.push("A's decision-model settings are restored under B".to_string());
    }
    process.control.ensure_registered().await;
    if let Some(policy) = reported(&process.control.identity) {
        acted_on.push(format!("B reports A's policy {policy:?}"));
    }
    let ident = process.control.identity.clone();
    let _ = process.shipper.flush_once(&ident).await;
    for (message, policy_id, version) in uploaded_policies(&b) {
        acted_on.push(format!(
            "B received A's event {message:?} (policy {policy_id:?}@{version:?})"
        ));
    }
    assert!(
        acted_on.is_empty(),
        "deployment B acted on deployment A's state:\n{}",
        acted_on.join("\n")
    );
}

fn deployment_of(cloud: &Cloud) -> crate::identity_store::Deployment {
    let client = CloudClient::new(cloud.config()).unwrap();
    crate::identity_store::Deployment::of(client.base_url(), &cloud.config())
}

/// Where a daemon of `cloud` keeps its agent identity under the buffer directory `dir`.
fn identity_file(dir: &Path, cloud: &Cloud) -> std::path::PathBuf {
    identity_path(&crate::deployment::dir_of(dir, &deployment_of(cloud)))
}

/// The file named `name` wherever the daemon keeps it under `dir`.
fn file_under(dir: &Path, name: &str) -> std::path::PathBuf {
    fn find(dir: &Path, name: &str) -> Option<std::path::PathBuf> {
        for entry in std::fs::read_dir(dir).ok()? {
            let path = entry.ok()?.path();
            if path.file_name().is_some_and(|n| n == name) {
                return Some(path);
            }
            if path.is_dir()
                && let Some(found) = find(&path, name)
            {
                return Some(found);
            }
        }
        None
    }
    find(dir, name).unwrap_or_else(|| panic!("no {name} under {}", dir.display()))
}

/// The installation record wherever the daemon keeps it under `dir`.
fn record_file(dir: &Path) -> std::path::PathBuf {
    file_under(dir, "installed-policy.json")
}

fn is_record(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| n == "installed-policy.json")
}

/// A plan for the durable writes of a life: the n-th write of the installation record (from 0)
/// meets `record[n]` (made, when the list is shorter), and once the record has been written
/// `crash_after_record` times the process is gone at the next write of any file.
fn record_writes(
    record: Vec<crash::Fate>,
    crash_after_record: Option<usize>,
) -> impl FnMut(&Path, usize) -> crash::Fate {
    let mut seen = 0;
    move |path, _| {
        if crash_after_record.is_some_and(|n| seen >= n) {
            return crash::Fate::Crash;
        }
        if !is_record(path) {
            return crash::Fate::Made;
        }
        let fate = record.get(seen).copied().unwrap_or(crash::Fate::Made);
        seen += 1;
        fate
    }
}

/// The record of B's install is never committed (its last write fails and the daemon goes on),
/// then C's install is interrupted right after its intent is recorded. The control file still
/// holds B, and the next start must say so.
#[tokio::test]
async fn a_failed_commit_followed_by_an_interrupted_replacement_still_explains_the_control_file() {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    cloud.serve_once(&[policy_doc("pol_a", 1)]);
    life(dir.path(), &cloud, None).await;

    cloud.serve_once(&[policy_doc("pol_b", 2), policy_doc("pol_c", 3)]);
    {
        let mut process = start(dir.path(), &cloud);
        crash::reset_count();
        // B: intent made, commit refused; C: intent made, then the process is gone.
        crash::plan(record_writes(
            vec![crash::Fate::Made, crash::Fate::Refused, crash::Fate::Made],
            Some(3),
        ));
        process.control.ensure_registered().await;
        assert_eq!(control_file_policy(dir.path()), named("pol_b", 2));
        process.control.heartbeat().await;
        crash::allow_writes(None);
    }
    assert_eq!(control_file_policy(dir.path()), named("pol_b", 2));

    cloud.pulls_fail();
    let (restarted, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(reported(&restarted), named("pol_b", 2));
}

/// B's install is interrupted before its commit, the next start cannot write the record, and
/// that same run's install of C is interrupted right after its intent. The control file still
/// holds B, and the start after must say so.
#[tokio::test]
async fn a_start_that_cannot_write_the_record_and_an_interrupted_replacement_still_explain_the_file()
 {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    cloud.serve_once(&[policy_doc("pol_a", 1)]);
    life(dir.path(), &cloud, None).await;

    // B replaces A in the control file; the process is gone before the commit.
    cloud.serve_once(&[policy_doc("pol_b", 2)]);
    {
        let mut process = start(dir.path(), &cloud);
        crash::reset_count();
        crash::plan(record_writes(
            vec![crash::Fate::Made, crash::Fate::Crash],
            None,
        ));
        process.control.ensure_registered().await;
        crash::allow_writes(None);
    }
    assert_eq!(control_file_policy(dir.path()), named("pol_b", 2));

    cloud.serve_once(&[policy_doc("pol_c", 3)]);
    {
        // Whatever the start writes to the record fails.
        crash::reset_count();
        crash::plan(|path, _| {
            if is_record(path) {
                crash::Fate::Refused
            } else {
                crash::Fate::Made
            }
        });
        let mut process = start(dir.path(), &cloud);
        // C: intent made, then the process is gone.
        crash::plan(record_writes(vec![], Some(1)));
        process.control.ensure_registered().await;
        crash::allow_writes(None);
    }
    assert_eq!(control_file_policy(dir.path()), named("pol_b", 2));

    cloud.pulls_fail();
    let (restarted, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(reported(&restarted), named("pol_b", 2));
}

/// What a daemon from before the installation record left: the policy in the control file and
/// the agent identity naming it, both of deployment `cloud`.
fn leave_legacy_install(dir: &Path, cloud: &Cloud, id: &str, version: i64) {
    let controller = fleet_controller(dir);
    controller
        .set_policy(Some(policy_doc(id, version)))
        .unwrap();
    let client = CloudClient::new(cloud.config()).unwrap();
    let legacy = json!({
        "agent_id": "ag_legacy",
        "backend_url": client.base_url(),
        "app_id": cloud.app_id,
        "environment_id": "env",
        "installed_policy_id": id,
        "installed_policy_version": version,
    });
    crate::util::atomic_write_file(
        &dir.join("agent-identity.json"),
        &serde_json::to_vec_pretty(&legacy).unwrap(),
        0o600,
    )
    .unwrap();
}

/// A daemon upgraded over a legacy install replaces the legacy policy, crashing after any
/// number of durable writes. The next start reports what the control file holds.
async fn replace_a_legacy_install_then_restart(writes: Option<usize>) -> usize {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    leave_legacy_install(dir.path(), &cloud, "pol_a", 1);

    cloud.serve_once(&[policy_doc("pol_b", 2)]);
    let (_, made) = life(dir.path(), &cloud, writes).await;
    let held = control_file_policy(dir.path());
    assert!(
        held == named("pol_b", 2) || held == named("pol_a", 1),
        "the control file holds a document nobody installed: {held:?}"
    );
    cloud.pulls_fail();
    let (restarted, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(
        reported(&restarted),
        held,
        "after a crash cut at {writes:?} durable writes ({made} made) of the first replacement \
         of a legacy install, the daemon reports a policy other than the one in the control file"
    );
    made
}

#[tokio::test]
async fn the_first_replacement_of_a_legacy_install_leaves_a_state_the_next_start_reads() {
    // Upgraded and offline: the legacy policy is still this deployment's.
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    leave_legacy_install(dir.path(), &cloud, "pol_a", 1);
    cloud.pulls_fail();
    let (upgraded, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(reported(&upgraded), named("pol_a", 1));

    let total = replace_a_legacy_install_then_restart(None).await;
    for cut in 0..total {
        replace_a_legacy_install_then_restart(Some(cut)).await;
    }
}

/// Only the installation record is lost or damaged; the agent identity, which still names the
/// installed policy as the daemons before the record kept it, is intact. The control file's
/// policy is then edited to another text under the same id and version. No damage to the record
/// lets the identity vouch for that text.
#[tokio::test]
async fn a_damaged_record_never_lets_the_agent_identity_vouch_for_the_control_file() {
    /// What is done to the record, and how.
    type Damage = (&'static str, fn(&Path));
    let damages: [Damage; 4] = [
        ("group- and world-writable", |record| chmod(record, 0o666)),
        ("not JSON", |record| {
            std::fs::write(record, b"{ not json").unwrap()
        }),
        ("a directory", |record| {
            std::fs::remove_file(record).unwrap();
            std::fs::create_dir(record).unwrap();
        }),
        ("larger than any record", |record| {
            std::fs::write(record, vec![b' '; 128 * 1024]).unwrap()
        }),
    ];
    for (damage, apply) in damages {
        let after = reported_after(|dir| {
            apply(&record_file(dir));
            let edited =
                json!({ "policy_id": "pol_a", "version": 4, "rules": [{ "edited": true }] });
            fleet_controller(dir)
                .set_policy(Some(edited.to_string()))
                .unwrap();
        })
        .await;
        assert_eq!(after, None, "a record that is {damage}");
    }
}

/// The overlay of an empty document is deployment A's: B, across two restarts, never restores
/// it, and A's own start while its control plane is unreachable does.
#[tokio::test]
async fn an_empty_documents_settings_are_restored_only_for_the_deployment_that_installed_it() {
    let dir = tempfile::tempdir().unwrap();
    let a = Cloud::new("app_a").await;
    a.serve_once(&[empty_doc_with_overlay()]);
    {
        let mut process = start(dir.path(), &a);
        process.control.ensure_registered().await;
    }
    let b = Cloud::new("app_b").await;
    b.pulls_fail();
    for restart in ["B's first start", "B's second start"] {
        let mut process = start(dir.path(), &b);
        assert_ne!(
            process.broker.config_snapshot().log_threshold,
            OVERLAY_LOG_THRESHOLD,
            "{restart} restores A's decision-model settings"
        );
        process.control.ensure_registered().await;
        assert_eq!(reported(&process.control.identity), None, "{restart}");
    }
    a.pulls_fail();
    let process = start(dir.path(), &a);
    assert_eq!(
        process.broker.config_snapshot().log_threshold,
        OVERLAY_LOG_THRESHOLD,
        "A's own offline start restores A's settings"
    );
}

/// An event A received and could not upload waits for A: B, registered and uploading, never
/// receives it, and A receives it once the daemon is pointed back at A.
#[tokio::test]
async fn an_event_waiting_in_the_wal_is_delivered_only_to_the_deployment_that_received_it() {
    let dir = tempfile::tempdir().unwrap();
    let a = Cloud::new("app_a").await;
    a.serve_once(&[policy_doc("pol_a", 4)]);
    {
        let mut process = start(dir.path(), &a);
        process.control.ensure_registered().await;
        receive(&process.outbox, &process.control.installed, 0);
        a.mock
            .lock()
            .unwrap()
            .batch_script
            .push_back(super::ScriptedBatch::RawStatus(
                StatusCode::SERVICE_UNAVAILABLE,
                String::new(),
            ));
        let ident = process.control.identity.clone();
        let _ = process.shipper.flush_once(&ident).await;
        // The refused attempt is not a delivery.
        a.mock.lock().unwrap().batch_requests.clear();
    }
    let b = Cloud::new("app_b").await;
    b.serve_once(&[policy_doc("pol_b", 9)]);
    {
        let mut process = start(dir.path(), &b);
        let held: Vec<_> = process
            .held
            .iter()
            .map(|h| (h.deployment.clone(), h.pending))
            .collect();
        assert_eq!(
            held,
            vec![(Some(deployment_of(&a)), 1)],
            "B's start reports A's event as held for A"
        );
        process.control.ensure_registered().await;
        receive(&process.outbox, &process.control.installed, 100);
        let ident = process.control.identity.clone();
        let _ = process.shipper.flush_once(&ident).await;
        assert_eq!(
            uploaded_policies(&b),
            vec![("event-100".to_string(), Some("pol_b".to_string()), Some(9))],
            "B receives its own event and nothing of A's"
        );
    }
    a.pulls_fail();
    let mut process = start(dir.path(), &a);
    assert!(process.held.is_empty(), "{:?}", process.held);
    process.control.ensure_registered().await;
    let ident = process.control.identity.clone();
    let _ = process.shipper.flush_once(&ident).await;
    assert_eq!(
        uploaded_policies(&a),
        vec![("event-0".to_string(), Some("pol_a".to_string()), Some(4))],
        "A receives the event it received"
    );
}

fn is_control_file(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == "control.json")
}

/// B's document is renamed into the control file and syncing the directory fails. The agents
/// read B from then on, so B is what the daemon reports; and since the rename may not survive a
/// power loss, a start finding either document reports that one.
#[tokio::test]
async fn a_policy_renamed_into_place_is_installed_even_when_its_directory_sync_fails() {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    cloud.serve_once(&[policy_doc("pol_a", 1)]);
    life(dir.path(), &cloud, None).await;

    cloud.serve_once(&[policy_doc("pol_b", 2)]);
    {
        let mut process = start(dir.path(), &cloud);
        crash::plan(|path, _| {
            if is_control_file(path) {
                crash::Fate::Unsynced
            } else {
                crash::Fate::Made
            }
        });
        process.control.ensure_registered().await;
        crash::allow_writes(None);
        assert_eq!(control_file_policy(dir.path()), named("pol_b", 2));
        assert_eq!(
            process.control.installed.current(),
            named("pol_b", 2),
            "the control file holds B and the daemon says another policy is installed"
        );
    }

    cloud.pulls_fail();
    let (restarted, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(reported(&restarted), named("pol_b", 2), "B survived");

    // The rename did not survive: the control file holds A again.
    fleet_controller(dir.path())
        .set_policy(Some(policy_doc("pol_a", 1)))
        .unwrap();
    let (restarted, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(reported(&restarted), named("pol_a", 1), "A came back");
}

/// B's document is renamed into the control file while the file's directory cannot be synced,
/// and the next pull brings B again, or C, while it still cannot. Until the file stands, the
/// record keeps the evidence that it held A: a power loss that undoes B's rename leaves a start
/// that reports A.
#[tokio::test]
async fn an_unsynced_replacement_keeps_its_evidence_until_the_control_file_stands() {
    for next in [policy_doc("pol_b", 2), policy_doc("pol_c", 3)] {
        let dir = tempfile::tempdir().unwrap();
        let cloud = Cloud::new("app").await;
        cloud.serve_once(&[policy_doc("pol_a", 1)]);
        life(dir.path(), &cloud, None).await;

        cloud.serve_once(&[policy_doc("pol_b", 2), next.clone()]);
        {
            let mut process = start(dir.path(), &cloud);
            crash::fail_syncs_of(Some(dir.path()));
            process.control.ensure_registered().await;
            assert_eq!(control_file_policy(dir.path()), named("pol_b", 2));
            process.control.heartbeat().await;
            crash::fail_syncs_of(None);
        }

        // The power loss undoes what was renamed since A.
        fleet_controller(dir.path())
            .set_policy(Some(policy_doc("pol_a", 1)))
            .unwrap();
        cloud.pulls_fail();
        let (restarted, _) = life(dir.path(), &cloud, None).await;
        assert_eq!(reported(&restarted), named("pol_a", 1), "then {next}");
    }
}

/// The control file already holds the document the control plane serves, and no record says
/// this deployment installed it. The daemon reports it installed only once it has recorded so:
/// while the record cannot be written, it reports nothing installed.
#[tokio::test]
async fn a_document_the_file_already_holds_is_reported_installed_only_once_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    fleet_controller(dir.path())
        .set_policy(Some(policy_doc("pol_a", 1)))
        .unwrap();

    cloud.serve_once(&[policy_doc("pol_a", 1)]);
    {
        let mut process = start(dir.path(), &cloud);
        crash::plan(|path, _| {
            if is_record(path) {
                crash::Fate::Refused
            } else {
                crash::Fate::Made
            }
        });
        process.control.ensure_registered().await;
        crash::allow_writes(None);
        assert_eq!(process.control.installed.current(), None);
    }

    cloud.serve_once(&[policy_doc("pol_a", 1)]);
    {
        let mut process = start(dir.path(), &cloud);
        process.control.ensure_registered().await;
        assert_eq!(process.control.installed.current(), named("pol_a", 1));
    }
    cloud.pulls_fail();
    let (restarted, _) = life(dir.path(), &cloud, None).await;
    assert_eq!(reported(&restarted), named("pol_a", 1));
}

/// An event the daemon receives once the control file holds B is stamped B. The install of B
/// is held right after its rename, an event arrives on another thread, and the install is then
/// let go.
#[tokio::test]
async fn an_event_received_once_the_control_file_holds_a_policy_is_stamped_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let cloud = Cloud::new("app").await;
    cloud.serve_once(&[policy_doc("pol_a", 1), policy_doc("pol_b", 2)]);
    let mut process = start(dir.path(), &cloud);
    process.control.ensure_registered().await;
    assert_eq!(process.control.installed.current(), named("pol_a", 1));

    let (renamed_tx, renamed_rx) = std::sync::mpsc::channel();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    crash::after_rename(Some(move |path: &Path| {
        if is_control_file(path) {
            renamed_tx.send(()).unwrap();
            go_rx.recv().unwrap();
        }
    }));
    let outbox = process.outbox.clone();
    let installed = process.control.installed.clone();
    let receiver = std::thread::spawn(move || {
        renamed_rx.recv().unwrap();
        // The control file holds B from here on.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let ingest = std::thread::spawn(move || {
            receive(&outbox, &installed, 7);
            done_tx.send(()).unwrap();
        });
        // A daemon that stamps events while B is not yet published stamps this one A by now.
        let _ = done_rx.recv_timeout(Duration::from_millis(300));
        go_tx.send(()).unwrap();
        ingest.join().unwrap();
    });
    process.control.heartbeat().await;
    crash::after_rename(None::<fn(&Path)>);
    receiver.join().unwrap();

    assert_eq!(control_file_policy(dir.path()), named("pol_b", 2));
    let stamped: Vec<_> = process
        .outbox
        .peek_batch(10)
        .unwrap()
        .into_iter()
        .map(|item| item.record.policy)
        .collect();
    assert_eq!(stamped, vec![named("pol_b", 2)]);
}
