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
    BatchMock, fleet_controller, installed_for, make_harness, mock_batch_control_plane, policy_doc,
    wal_event,
};
use crate::cloud::CloudClient;
use crate::config::CloudConfig;
use crate::control::Controller;
use crate::identity_store::{DocumentPolicy, PolicyRef, document_policy};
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
    let (id_tx, mut id_rx) = watch::channel(None);
    let (sd_tx, sd_rx) = watch::channel(false);
    let task = ControlHeartbeatTask::new(
        cloud.config(),
        dir.join("agent-identity.json"),
        client.clone(),
        installed_for(
            &dir.join("agent-identity.json"),
            &cloud.config(),
            &client,
            Some(&controller),
        ),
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
        let _ = std::fs::remove_file(dir.path().join("agent-identity.json"));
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
            chmod(&dir.join("agent-identity.json"), mode);
            chmod(&dir.join("installed-policy.json"), mode);
        })
        .await;
        assert_eq!(after, None, "mode {mode:o}");

        // The identity file alone, with the record gone.
        let after = reported_after(|dir| {
            std::fs::remove_file(dir.join("installed-policy.json")).unwrap();
            chmod(&dir.join("agent-identity.json"), mode);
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
