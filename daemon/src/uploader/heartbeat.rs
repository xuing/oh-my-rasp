//! Task 3: Control-plane registration, heartbeat loop, and policy synchronization.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval, sleep};

use crate::cloud::{AgentRuntimeState, CloudClient, UploadError};
use crate::config::CloudConfig;
use crate::control::Controller;
use crate::model::CloudIdentity;
use crate::store::EventStore;
use crate::util::{self, now_rfc3339};

use super::{BackoffPolicy, CloudStatusHandle, ReregisterSignal};

pub(super) const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Persisted agent identity + installed policy metadata written atomically
/// (`0600`) to `<buffer_dir>/agent-identity.json` so restarts reuse the existing
/// `agent_id` and know which policy version is installed in `control.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct PersistedIdentity {
    pub(super) agent_id: String,
    pub(super) backend_url: String,
    pub(super) app_id: String,
    pub(super) environment_id: String,
    #[serde(default)]
    pub(super) installed_policy_id: Option<String>,
    #[serde(default)]
    pub(super) installed_policy_version: i64,
}

fn load_persisted_identity(
    path: &Path,
    expected_backend_url: &str,
    expected_app_id: &str,
    expected_env_id: &str,
) -> Option<PersistedIdentity> {
    let text = util::read_to_string_nofollow(path).ok()?;
    let saved: PersistedIdentity = serde_json::from_str(&text).ok()?;
    if saved.agent_id.trim().is_empty() {
        return None;
    }
    if saved.backend_url != expected_backend_url
        || saved.app_id != expected_app_id
        || saved.environment_id != expected_env_id
    {
        tracing::info!(
            path = %path.display(),
            "persisted agent identity belongs to a different target/app/environment; will re-register"
        );
        return None;
    }
    Some(saved)
}

fn save_persisted_identity(path: &Path, ident: &PersistedIdentity) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        util::ensure_private_dir(parent, 0o700)?;
    }
    let bytes = serde_json::to_vec_pretty(ident)?;
    util::atomic_write_file(path, &bytes, 0o600)?;
    Ok(())
}

fn clear_persisted_identity(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// A policy assignment as the cloud reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct PolicyRef {
    pub(super) id: Option<String>,
    pub(super) version: i64,
}

/// What a policy document says about itself. The identity of an installed policy is read from
/// the document that was written, not from the heartbeat that preceded the pull: an assignment
/// can change in between.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum DocumentPolicy {
    /// `status: "empty"`: the control plane assigns this agent nothing.
    Empty,
    /// The document carries `policy_id` and `version`.
    Named(PolicyRef),
    /// No usable `policy_id` (a control plane that predates it): the assignment the heartbeat
    /// reported is the only identity there is.
    Unnamed,
}

pub(super) fn document_policy(text: &str) -> DocumentPolicy {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) else {
        return DocumentPolicy::Unnamed;
    };
    if doc["status"].as_str() == Some("empty") {
        return DocumentPolicy::Empty;
    }
    match (doc["policy_id"].as_str(), doc["version"].as_i64()) {
        (Some(id), Some(version)) if !id.is_empty() => DocumentPolicy::Named(PolicyRef {
            id: Some(id.to_string()),
            version,
        }),
        _ => DocumentPolicy::Unnamed,
    }
}

/// The policy to report upstream. With a control file to write, that is the one last written to
/// it successfully (`installed`, nothing when none is known), whatever the cloud assigns: an
/// assignment the daemon refused, or could not pull, is not applied, and whether a refusal is
/// outstanding at this moment does not change what the file holds. Without a control file the
/// daemon applies nothing and reports the assignment.
pub(super) fn reported_policy(
    assigned: PolicyRef,
    installed: Option<&PolicyRef>,
    has_control_file: bool,
) -> PolicyRef {
    if has_control_file {
        installed.cloned().unwrap_or_default()
    } else {
        assigned
    }
}

// ---------------------------------------------------------------------------
// Task 3: Control / Heartbeat + Persisted agent_id
// ---------------------------------------------------------------------------

pub(super) struct ControlHeartbeatTask {
    cfg: CloudConfig,
    pub(super) identity_path: PathBuf,
    client: Arc<CloudClient>,
    controller: Option<Arc<Controller>>,
    store: Option<Arc<EventStore>>,
    identity_tx: watch::Sender<Option<CloudIdentity>>,
    reregister_signal: ReregisterSignal,
    status: CloudStatusHandle,
    pub(super) identity: CloudIdentity,
    pub(super) installed_policy: Option<PolicyRef>,
    pub(super) backoff: BackoffPolicy,
    shutdown: watch::Receiver<bool>,
}

impl ControlHeartbeatTask {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        cfg: CloudConfig,
        identity_path: PathBuf,
        client: Arc<CloudClient>,
        controller: Option<Arc<Controller>>,
        store: Option<Arc<EventStore>>,
        identity_tx: watch::Sender<Option<CloudIdentity>>,
        reregister_signal: ReregisterSignal,
        status: CloudStatusHandle,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        let identity = CloudIdentity {
            app_id: cfg.app_id.clone(),
            environment_id: cfg.environment_id.clone(),
            ..Default::default()
        };
        Self {
            cfg,
            identity_path,
            client,
            controller,
            store,
            identity_tx,
            reregister_signal,
            status,
            identity,
            installed_policy: None,
            backoff: BackoffPolicy::default(),
            shutdown,
        }
    }

    pub(super) async fn run(mut self) {
        // Attempt to reuse persisted agent_id + installed policy metadata across
        // restarts. Reconcile policy via startup heartbeat BEFORE publishing the
        // identity to the shipper so uploads carry the true installed policy.
        if let Some(saved) = load_persisted_identity(
            &self.identity_path,
            self.client.base_url(),
            &self.cfg.app_id,
            &self.cfg.environment_id,
        ) {
            tracing::info!(
                agent_id = %saved.agent_id,
                path = %self.identity_path.display(),
                "reusing persisted agent identity"
            );
            self.identity.agent_id = saved.agent_id.clone();
            let control_document = self
                .controller
                .as_ref()
                .and_then(|c| c.snapshot().policy)
                .map(|text| document_policy(&text));
            let control_has_policy = self.controller.is_none() || control_document.is_some();
            // The document in the control file knows what it is; the persisted identity only
            // remembers what an earlier run believed.
            let installed = match control_document {
                Some(DocumentPolicy::Named(named)) => Some(named),
                Some(DocumentPolicy::Empty) => None,
                _ if control_has_policy
                    && (saved.installed_policy_id.is_some()
                        || saved.installed_policy_version > 0) =>
                {
                    Some(PolicyRef {
                        id: saved.installed_policy_id.clone(),
                        version: saved.installed_policy_version,
                    })
                }
                _ => None,
            };
            if let Some(installed) = installed {
                self.identity.policy_id = installed.id.clone();
                self.identity.policy_version = installed.version;
                self.installed_policy = Some(installed);
            }
            self.status.update(|s| {
                s.registered = true;
                s.agent_id = self.identity.agent_id.clone();
                s.policy_id = self.identity.policy_id.clone();
                s.policy_version = self.identity.policy_version;
            });
            // Reconcile policy with the control plane first; if startup heartbeat
            // fails transiently (offline), publish the restored identity anyway.
            self.heartbeat().await;
            if !self.identity.agent_id.is_empty() && self.identity_tx.borrow().is_none() {
                self.publish_identity();
            }
        }

        if self.identity.agent_id.is_empty() && !*self.shutdown.borrow() {
            self.ensure_registered().await;
        }

        let mut hb_tick = interval(Duration::from_secs(self.cfg.heartbeat_interval_s.max(5)));
        hb_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        hb_tick.tick().await; // consume immediate first tick (handled above)

        loop {
            if *self.shutdown.borrow() {
                break;
            }
            if self.identity.agent_id.is_empty() {
                let delay = self.backoff.next_delay();
                tokio::select! {
                    _ = sleep(delay) => {
                        self.ensure_registered().await;
                    }
                    _ = self.reregister_signal.notified() => {
                        let _ = self.reregister_signal.take_pending();
                        self.ensure_registered().await;
                    }
                    _ = self.shutdown.changed() => {
                        if *self.shutdown.borrow() { break; }
                    }
                }
                continue;
            }

            tokio::select! {
                _ = hb_tick.tick() => {
                    self.heartbeat().await;
                }
                _ = self.reregister_signal.notified() => {
                    let rejected = self.reregister_signal.take_pending();
                    self.handle_reregister_signal(&rejected).await;
                }
                _ = self.shutdown.changed() => {
                    if *self.shutdown.borrow() { break; }
                }
            }
        }
        tracing::info!("cloud control/heartbeat task stopped");
    }

    async fn handle_reregister_signal(&mut self, rejected_ids: &[String]) {
        if self.identity.agent_id.is_empty() {
            self.ensure_registered().await;
            return;
        }
        if !rejected_ids.iter().any(|id| id == &self.identity.agent_id) {
            tracing::debug!(
                active_agent_id = %self.identity.agent_id,
                ?rejected_ids,
                "ignoring stale 404 agent_not_found signal for superseded agent_id"
            );
            return;
        }
        tracing::warn!(
            agent_id = %self.identity.agent_id,
            "re-registering agent identity after 404 agent_not_found from control plane"
        );
        self.invalidate_identity();
        self.ensure_registered().await;
    }

    fn publish_identity(&self) {
        let value = if self.identity.agent_id.is_empty() {
            None
        } else {
            Some(self.identity.clone())
        };
        let _ = self.identity_tx.send(value);
    }

    pub(super) fn invalidate_identity(&mut self) {
        self.identity.agent_id.clear();
        clear_persisted_identity(&self.identity_path);
        self.status.update(|s| {
            s.registered = false;
            s.connected = false;
            s.agent_id.clear();
        });
        self.publish_identity();
    }

    fn persist_identity(&self) {
        if self.identity.agent_id.is_empty() {
            return;
        }
        let persisted = PersistedIdentity {
            agent_id: self.identity.agent_id.clone(),
            backend_url: self.client.base_url().to_string(),
            app_id: self.cfg.app_id.clone(),
            environment_id: self.cfg.environment_id.clone(),
            installed_policy_id: self.identity.policy_id.clone(),
            installed_policy_version: self.identity.policy_version,
        };
        if let Err(err) = save_persisted_identity(&self.identity_path, &persisted) {
            tracing::warn!(
                %err,
                path = %self.identity_path.display(),
                "failed to persist agent identity"
            );
        }
    }

    fn build_runtime_state(&self) -> AgentRuntimeState {
        let mut state = AgentRuntimeState {
            daemon_version: Some(DAEMON_VERSION.to_string()),
            ..Default::default()
        };
        if let Some(controller) = &self.controller {
            let (doc, ctrl_status) = controller.view();
            state.mode = Some(doc.mode.as_str().to_string());
            state.outside_request = Some(doc.outside_request_view().effective.to_string());
            state.control_write_refused = Some(ctrl_status.write_refused.is_some());
        }
        if let Some(policy_id) = &self.identity.policy_id
            && !policy_id.is_empty()
        {
            state.installed_policy_id = Some(policy_id.clone());
        }
        if self.identity.policy_version > 0 {
            state.installed_policy_version = Some(self.identity.policy_version);
        }
        if let Some(store) = &self.store {
            let summary = store.runtime_state_summary();
            state.hook_misses_count = Some(summary.hook_misses_count);
            state.hook_misses_suppressed = Some(summary.hook_misses_suppressed);
            if !summary.agent_line.is_empty() {
                state.agent_line = Some(summary.agent_line);
            }
            if !summary.java_version.is_empty() {
                state.java_version = Some(summary.java_version);
            }
        }
        state
    }

    pub(super) async fn ensure_registered(&mut self) {
        if !self.identity.agent_id.is_empty() {
            return;
        }
        match self.client.register().await {
            Ok(assignment) => {
                if let Some(id) = assignment.agent_id {
                    self.identity.agent_id = id;
                }
                self.backoff.reset();

                let assigned = PolicyRef {
                    id: assignment.policy_id,
                    version: assignment.policy_version,
                };
                let (reported, _) = self.settle_policy(assigned).await;
                self.identity.policy_id = reported.id.clone();
                self.identity.policy_version = reported.version;
                self.persist_identity();
                self.status.update(|s| {
                    s.registered = true;
                    s.connected = true;
                    s.agent_id = self.identity.agent_id.clone();
                    s.policy_id = reported.id;
                    s.policy_version = reported.version;
                    s.last_error = None;
                });
                self.publish_identity();
                tracing::info!(
                    agent_id = %self.identity.agent_id,
                    "registered with control plane"
                );
            }
            Err(err) => {
                self.status.update(|s| {
                    s.connected = false;
                    s.last_error = Some(format!("register: {err}"));
                });
                tracing::warn!(%err, "control-plane registration failed; buffering events");
            }
        }
    }

    pub(super) async fn heartbeat(&mut self) {
        if self.identity.agent_id.is_empty() {
            return;
        }
        let runtime_state = self.build_runtime_state();
        match self
            .client
            .heartbeat(&self.identity.agent_id, Some(&runtime_state))
            .await
        {
            Ok(assignment) => {
                self.backoff.reset();
                let assigned = PolicyRef {
                    id: assignment.policy_id,
                    version: assignment.policy_version,
                };
                let (reported, agent_not_found) = self.settle_policy(assigned).await;
                if agent_not_found {
                    tracing::warn!(
                        agent_id = %self.identity.agent_id,
                        "policy pull returned 404 agent_not_found; clearing persisted identity and re-registering"
                    );
                    self.invalidate_identity();
                    self.ensure_registered().await;
                    return;
                }
                let prev_policy = (
                    self.identity.policy_id.clone(),
                    self.identity.policy_version,
                );
                if self.controller.is_some() || reported.id.is_some() {
                    self.identity.policy_id = reported.id.clone();
                    self.identity.policy_version = reported.version;
                }
                if prev_policy
                    != (
                        self.identity.policy_id.clone(),
                        self.identity.policy_version,
                    )
                {
                    self.persist_identity();
                }
                self.status.update(|s| {
                    s.connected = true;
                    s.registered = true;
                    s.policy_id = reported.id;
                    if self.controller.is_some() || reported.version > 0 {
                        s.policy_version = reported.version;
                    }
                    s.last_heartbeat_at = Some(now_rfc3339());
                    s.last_error = None;
                });
                self.publish_identity();
            }
            Err(err) if err.is_agent_not_found() => {
                tracing::warn!(
                    agent_id = %self.identity.agent_id,
                    "heartbeat returned 404 agent_not_found; clearing persisted identity and re-registering"
                );
                self.invalidate_identity();
                self.ensure_registered().await;
            }
            Err(UploadError::AuthRejected { status, body }) => {
                tracing::warn!(
                    status,
                    "heartbeat authentication rejected; keeping persisted agent_id and backing off"
                );
                self.status.update(|s| {
                    s.connected = false;
                    s.last_error = Some(format!("heartbeat auth HTTP {status}: {body}"));
                });
            }
            Err(err) => {
                self.status.update(|s| {
                    s.connected = false;
                    s.last_error = Some(format!("heartbeat: {err}"));
                });
            }
        }
    }

    async fn settle_policy(&mut self, assigned: PolicyRef) -> (PolicyRef, bool) {
        let agent_not_found = self.refresh_policy(&assigned).await;
        (
            reported_policy(
                assigned,
                self.installed_policy.as_ref(),
                self.controller.is_some(),
            ),
            agent_not_found,
        )
    }

    /// Pull policy and apply it to `control.json`. Returns `true` when the control
    /// plane rejected the request with `404 agent_not_found`.
    async fn refresh_policy(&mut self, assigned: &PolicyRef) -> bool {
        let Some(controller) = &self.controller else {
            return false;
        };
        if self.identity.agent_id.is_empty() {
            return false;
        }
        match self.client.pull_policy(&self.identity.agent_id).await {
            Ok(policy) => {
                let installed = match policy.as_deref().map(document_policy) {
                    None | Some(DocumentPolicy::Empty) => None,
                    Some(DocumentPolicy::Named(named)) => Some(named),
                    Some(DocumentPolicy::Unnamed) => Some(assigned.clone()),
                };
                let assignment = installed
                    .as_ref()
                    .and_then(|p| p.id.as_ref().map(|id| format!("{id}@{}", p.version)));
                match controller.set_policy_assigned(policy, assignment.as_deref()) {
                    Ok(changed) => {
                        if changed {
                            tracing::info!("distributed updated policy to the control file");
                        }
                        self.installed_policy = installed;
                    }
                    Err(err)
                        if err
                            .downcast_ref::<crate::control::ControlTooLarge>()
                            .is_some() => {}
                    Err(err) => tracing::warn!(%err, "failed to write policy to control file"),
                }
                false
            }
            Err(UploadError::AgentNotFound { .. }) => true,
            Err(UploadError::AuthRejected { status, body }) => {
                tracing::warn!(
                    status,
                    %body,
                    "policy pull authentication rejected; keeping last policy"
                );
                false
            }
            Err(err) => {
                tracing::debug!(%err, "policy pull failed; keeping last policy");
                false
            }
        }
    }
}
