//! Agent control state.
//!
//! The daemon is the single owner of the **control file** that the Java agent
//! polls. This module holds the in-memory control state, persists it
//! atomically to disk, and exposes mutation helpers used by the console.
//!
//! Control flows one way: console/operator → daemon → control file → agent.
//! The same file is the standalone control surface, so an operator can edit it
//! by hand when no daemon console is running.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::decision::{AgentDecisionControl, DecisionBroker};
pub use crate::declarative::{
    ControlNotDurable, ControlStatus, ControlTooLarge, OversizedFileReplaced, WriteRefused,
};
use crate::util::{ReplaceError, now_rfc3339};
pub use crate::util::{backup_path, default_file_mode, parse_file_mode};

/// The largest control document, in bytes, that the agents read: both agent engines ignore a
/// control file larger than this, which would also stop a mode change from reaching them. The
/// daemon refuses to write a larger document and keeps the previous one. This is one contract
/// value: `java-agent/contracts/agent-daemon/control/limits.properties` holds it, and the tests
/// of the daemon and of both agent engines compare their own constant with that file.
pub const MAX_CONTROL_BYTES: usize = 1 << 20;

/// Detection mode. Ordered from least to most intrusive.
///
/// Written as the canonical lowercase word, read as any spelling [`Mode::parse`] accepts: an
/// operator who edits the control file by hand may write `Protect` or `record`, and the daemon
/// rewrites the canonical word the next time it writes the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Detection disabled entirely — the agent should short-circuit hooks for
    /// the lowest possible business overhead.
    Off,
    /// Detect and record, but never block (a.k.a. "record"/"observe").
    Monitor,
    /// Detect, record, and block active-request attacks.
    Block,
}

impl<'de> Deserialize<'de> for Mode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Mode::parse(&text).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "unknown mode {text:?}: expected off, monitor or block (or an alias)"
            ))
        })
    }
}

impl Mode {
    /// The spellings are exactly those both agent engines accept (`DetectionMode.parse` of the
    /// primary agent and `RaspRuntime.parseMode` of the backports, which agree): `off`,
    /// `disabled`, `none` / `monitor`, `record`, `observe`, `log` / `block`, `blocking`,
    /// `protect`, in any letter case, with characters up to U+0020 around them ignored (Java's
    /// `String.trim`, not Rust's wider whitespace). The contract examples in
    /// `control/hand-edited/` pin them.
    pub fn parse(value: &str) -> Option<Self> {
        match value
            .trim_matches(|c: char| c <= ' ')
            .to_lowercase()
            .as_str()
        {
            "off" | "disabled" | "none" => Some(Self::Off),
            "monitor" | "record" | "observe" | "log" => Some(Self::Monitor),
            "block" | "blocking" | "protect" => Some(Self::Block),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Monitor => "monitor",
            Self::Block => "block",
        }
    }
}

/// Whether an agent blocks a context-dependent finding made with no request evidence (a
/// scheduled job, a message consumer, start-up code), on every agent line. Inside a request
/// nothing changes, and findings whose argument is the exploit itself block whatever it says.
///
/// Two parties set it, and the agents need both to allow blocking, as a hardening finding needs
/// both the top-level `mode` and the policy's `hardening.mode`:
///
/// - the host: the control document's top-level `outside_request` member, which only the host
///   console (`POST /api/control`) or an operator's hand edit writes. Absent or null means the
///   agent's start-up value. The daemon keeps it as found: a value nobody accepts stays in the
///   file (the agents ignore it and keep what they had) and is reported, never rewritten.
/// - the cloud: `config.hardening.outside_request` inside the policy the cloud assigns. It
///   travels with the policy: a policy without it, or no policy, does not restrict.
///
/// Read as `block` or `log` in any letter case with characters up to U+0020 around the word
/// ignored, as both agent engines read it (`OutsideRequest.parse`), and written as the lowercase
/// word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OutsideRequest {
    /// Block outside a request as inside one (the default).
    Block,
    /// Record the finding with the action `log` and let the operation run.
    Log,
}

impl OutsideRequest {
    pub fn parse(value: &str) -> Option<Self> {
        match value
            .trim_matches(|c: char| c <= ' ')
            .to_lowercase()
            .as_str()
        {
            "block" => Some(Self::Block),
            "log" => Some(Self::Log),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Log => "log",
        }
    }

    /// The setting a cloud policy carries, in `config.hardening.outside_request` (the
    /// per-application `protection.hardening` setting of the control plane), if it carries one
    /// the agents accept.
    pub fn of_policy(policy: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(policy).ok()?;
        Self::parse(
            value
                .get("config")?
                .get("hardening")?
                .get("outside_request")?
                .as_str()?,
        )
    }
}

/// The host's `outside_request` member as the control document holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostOutsideRequest {
    /// Absent (or null): the agents use their start-up value.
    Unset,
    /// A word the agents accept.
    Set(OutsideRequest),
    /// A value nobody accepts, kept as found: the agents ignore it and keep what they had.
    Invalid,
}

/// The `outside_request` the agents apply, with where it comes from, for the consoles: the
/// host's member, the cloud policy's value, and what follows from the two.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutsideRequestView {
    /// The host's setting: `block`, `log`, `invalid`, or null when it has none.
    pub host: Option<&'static str>,
    /// The cloud policy's `config.hardening.outside_request`: `block`, `log`, or null.
    pub cloud: Option<&'static str>,
    /// What the agents apply: `block`, `log`, `start-up` (each agent's start-up value, block
    /// unless it was started with log) or `unchanged` (the agents keep the value they had).
    pub effective: &'static str,
    /// Who decides `effective`: `cloud`, `host`, `agent` or `invalid`.
    pub source: &'static str,
}

/// Serializable control document — exactly what is written to the control file
/// and what the agent parses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlState {
    pub mode: Mode,
    /// The host's `outside_request` exactly as the document holds it: absent unless the host set
    /// it; a value nobody accepts is kept as found. See [`OutsideRequest`] and
    /// [`ControlState::host_outside_request`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside_request: Option<serde_json::Value>,
    /// Per-algorithm enable flags. An algorithm absent from this map is treated
    /// as enabled by the agent; a present `false` disables it.
    #[serde(default)]
    pub algorithms: BTreeMap<String, bool>,
    /// Cloud-assigned policy document, passed through verbatim for the agent to
    /// parse and install. The daemon owns the cloud handshake; the agent only
    /// ever sees the policy via this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Non-secret semantic decision-model projection pointing the agent at the
    /// daemon's local evaluate-only broker endpoint. Omitted when disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_model: Option<AgentDecisionControl>,
    /// Hot-updatable declarative custom rules passed through verbatim to the Java agents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_rules: Vec<serde_json::Value>,
    /// Monotonic revision; bumped on every change so the agent can cheaply
    /// detect updates.
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub updated_at: String,
}

impl ControlState {
    fn initial(mode: Mode) -> Self {
        Self {
            mode,
            outside_request: None,
            algorithms: BTreeMap::new(),
            policy: None,
            decision_model: None,
            custom_rules: Vec::new(),
            revision: 1,
            updated_at: now_rfc3339(),
        }
    }

    /// The host's `outside_request`, as the agents read the member.
    pub fn host_outside_request(&self) -> HostOutsideRequest {
        match &self.outside_request {
            None | Some(serde_json::Value::Null) => HostOutsideRequest::Unset,
            Some(serde_json::Value::String(text)) => OutsideRequest::parse(text)
                .map_or(HostOutsideRequest::Invalid, HostOutsideRequest::Set),
            Some(_) => HostOutsideRequest::Invalid,
        }
    }

    /// The cloud policy's `config.hardening.outside_request`, when it carries one the agents
    /// accept.
    pub fn cloud_outside_request(&self) -> Option<OutsideRequest> {
        self.policy.as_deref().and_then(OutsideRequest::of_policy)
    }

    /// What the agents apply to a context-dependent finding with no request evidence, and why:
    /// a cloud `log` decides whatever the host says; otherwise the host's word, else each
    /// agent's start-up value.
    pub fn outside_request_view(&self) -> OutsideRequestView {
        let host = self.host_outside_request();
        let cloud = self.cloud_outside_request();
        let (effective, source) = if cloud == Some(OutsideRequest::Log) {
            ("log", "cloud")
        } else {
            match host {
                HostOutsideRequest::Set(value) => (value.as_str(), "host"),
                HostOutsideRequest::Unset => ("start-up", "agent"),
                HostOutsideRequest::Invalid => ("unchanged", "invalid"),
            }
        };
        OutsideRequestView {
            host: match host {
                HostOutsideRequest::Unset => None,
                HostOutsideRequest::Set(value) => Some(value.as_str()),
                HostOutsideRequest::Invalid => Some("invalid"),
            },
            cloud: cloud.map(OutsideRequest::as_str),
            effective,
            source,
        }
    }
}

/// What a refused policy is called in the log and the status: the assignment the cloud reports,
/// else a hash of the policy text (a size would change with the width of the timestamp).
fn policy_identity(text: &str, assignment: Option<&str>) -> String {
    match assignment {
        Some(assigned) => assigned.to_string(),
        None => {
            let mut hasher = DefaultHasher::new();
            text.hash(&mut hasher);
            format!("sha:{:016x}", hasher.finish())
        }
    }
}

/// The control document in `text`, as the agents read it: a member named twice counts with its
/// last value (serde's struct reader would refuse the document and the daemon would reinitialise
/// it), and the host's `outside_request` is rewritten as its canonical word when the agents
/// accept it and kept as found when they do not.
fn parse_document(text: &str) -> Result<ControlState> {
    let value: serde_json::Value = serde_json::from_str(text)?;
    let mut state: ControlState = serde_json::from_value(value)?;
    match state.host_outside_request() {
        HostOutsideRequest::Unset => state.outside_request = None,
        HostOutsideRequest::Set(word) => {
            state.outside_request = Some(serde_json::Value::from(word.as_str()));
        }
        HostOutsideRequest::Invalid => {
            tracing::warn!(
                value = %state.outside_request.as_ref().map_or_else(String::new, ToString::to_string),
                "outside_request in the control file is neither block nor log; kept as found: the \
                 agents ignore it and keep the value they had"
            );
        }
    }
    Ok(state)
}

#[cfg(all(test, unix))]
use crate::util::is_trusted_backup_metadata;

fn load_valid_backup(bak: &Path) -> Option<ControlState> {
    crate::util::read_trusted_backup_file(bak).and_then(|text| parse_document(&text).ok())
}

fn is_unrecognized_mode_object(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .is_some_and(|obj| {
            obj.get("mode")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|m| Mode::parse(m).is_none())
        })
}

/// Thread-safe controller wrapping the control state and its backing file.
pub struct Controller {
    path: PathBuf,
    file_mode: u32,
    state: Mutex<ControlState>,
    status: Mutex<ControlStatus>,
    decision_broker: Mutex<Option<Arc<DecisionBroker>>>,
}

impl Controller {
    /// Load an existing control file or initialise one with `default_mode`,
    /// writing it to disk so the agent immediately has a known state.
    #[cfg(test)]
    pub fn load_or_init(path: &Path, default_mode: Mode) -> Result<Self> {
        Self::load_or_init_with_mode(path, default_mode, default_file_mode(path))
    }

    /// Like [`Controller::load_or_init`], using an explicit Unix `file_mode` (e.g. `0o640` or `0o600`).
    pub fn load_or_init_with_mode(path: &Path, default_mode: Mode, file_mode: u32) -> Result<Self> {
        // The size of the file as found: the agents measure that, not the document the daemon
        // would write from it.
        let bak = backup_path(path);
        let mut found_bytes = None;
        let state = match crate::util::read_trusted_file(
            path,
            crate::util::MAX_TRUSTED_CONTROL_READ_BYTES,
        ) {
            Ok(text) => match parse_document(&text) {
                Ok(parsed) => {
                    found_bytes = Some(text.len());
                    parsed
                }
                Err(err) => {
                    if let Some(recovered) = load_valid_backup(&bak) {
                        tracing::warn!(
                            %err,
                            path = %path.display(),
                            backup = %bak.display(),
                            "control file corrupted; recovered last-known-good state from backup"
                        );
                        recovered
                    } else if is_unrecognized_mode_object(&text) {
                        tracing::warn!(
                            %err,
                            path = %path.display(),
                            "control file has unrecognized mode and no backup; reinitialising"
                        );
                        ControlState::initial(default_mode)
                    } else {
                        return Err(err).with_context(|| {
                            format!(
                                "control file {} is corrupted and no valid backup exists at {}; refusing to clobber",
                                path.display(),
                                bak.display()
                            )
                        });
                    }
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(recovered) = load_valid_backup(&bak) {
                    tracing::warn!(
                        path = %path.display(),
                        backup = %bak.display(),
                        "control file missing; recovered last-known-good state from backup"
                    );
                    recovered
                } else {
                    ControlState::initial(default_mode)
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                if let Some(recovered) = load_valid_backup(&bak) {
                    tracing::warn!(
                        %err,
                        path = %path.display(),
                        backup = %bak.display(),
                        "control file contains invalid UTF-8; recovered last-known-good state from backup"
                    );
                    recovered
                } else {
                    return Err(err).with_context(|| {
                        format!(
                            "control file {} is corrupted (invalid UTF-8) and no valid backup exists at {}; refusing to clobber",
                            path.display(),
                            bak.display()
                        )
                    });
                }
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("reading control file {}", path.display()));
            }
        };
        let controller = Self {
            path: path.to_path_buf(),
            file_mode,
            state: Mutex::new(state.clone()),
            status: Mutex::new(ControlStatus::default()),
            decision_broker: Mutex::new(None),
        };
        // A file left larger than the agents read (edited by hand) is kept as it is when the
        // document does not fit either, and reported; refusing to start over it would take the
        // console down with it.
        match controller.write_existing(&state, found_bytes) {
            Ok(()) => {}
            Err(err) if err.downcast_ref::<ControlTooLarge>().is_some() => {}
            Err(err) => return Err(err),
        }
        Ok(controller)
    }

    pub fn snapshot(&self) -> ControlState {
        self.state.lock().expect("control mutex").clone()
    }

    /// The document and the status of the last write, as one snapshot. Writers hold the state
    /// lock while they record a refusal or its clearing, so reading both under it never shows a
    /// document from one write beside the refusal of another.
    pub fn view(&self) -> (ControlState, ControlStatus) {
        let state = self.state.lock().expect("control mutex");
        let status = self.status.lock().expect("control status mutex").clone();
        (state.clone(), status)
    }

    /// What the daemon reports about writing the control file; see [`ControlStatus`].
    pub fn status(&self) -> ControlStatus {
        self.status.lock().expect("control status mutex").clone()
    }

    /// Apply a partial update from the console. Any field left `None` is kept. When the
    /// resulting document would be larger than the agents read, nothing changes and the error is
    /// a [`ControlTooLarge`].
    #[cfg(test)]
    pub fn update(
        &self,
        mode: Option<Mode>,
        algorithms: Option<BTreeMap<String, bool>>,
    ) -> Result<ControlState> {
        self.update_with(mode, None, algorithms, None)
    }

    /// Apply a partial update from the console: the mode, the host's `outside_request` and
    /// per-algorithm switches. Any field left `None` is kept; `outside_request` of `Some(None)`
    /// removes the host's member, so the agents return to the cloud's value or their start-up
    /// value. When the resulting document would be larger than the agents read, nothing changes
    /// and the error is a [`ControlTooLarge`].
    pub fn update_with(
        &self,
        mode: Option<Mode>,
        outside_request: Option<Option<OutsideRequest>>,
        algorithms: Option<BTreeMap<String, bool>>,
        custom_rules: Option<Vec<serde_json::Value>>,
    ) -> Result<ControlState> {
        let mut guard = self.state.lock().expect("control mutex");
        let mut next = guard.clone();
        if let Some(mode) = mode {
            next.mode = mode;
        }
        if let Some(outside_request) = outside_request {
            next.outside_request =
                outside_request.map(|value| serde_json::Value::from(value.as_str()));
        }
        if let Some(updates) = algorithms {
            next.algorithms.extend(updates);
        }
        if let Some(rules) = custom_rules {
            next.custom_rules = rules;
        }
        next.revision += 1;
        next.updated_at = now_rfc3339();
        self.commit(&mut guard, next, "update", None, |_| Ok(()))?;
        Ok(guard.clone())
    }

    /// Install a cloud-assigned policy document, preserving mode/algorithm
    /// settings. Idempotent: a no-op (no revision bump, no write) when the
    /// policy is unchanged, so repeated heartbeat pulls don't churn the file.
    /// A policy that would make the document larger than the agents read is refused: the
    /// previous document stays in place and the error is a [`ControlTooLarge`].
    #[cfg(test)]
    pub fn set_policy(&self, policy: Option<String>) -> Result<bool> {
        self.set_policy_assigned(policy, None)
    }

    /// Makes the control file durable where it stands, by syncing its directory: a replacement
    /// whose own sync failed survives a power loss once this succeeds.
    pub fn settle(&self) -> std::io::Result<()> {
        let dir = self
            .path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        crate::util::sync_parent_dir(dir)
    }

    /// Attach the daemon's semantic decision broker so cloud policy updates strip
    /// upstream credentials and atomically refresh the local evaluate projection.
    pub fn attach_decision_broker(&self, broker: Arc<DecisionBroker>) {
        *self.decision_broker.lock().expect("decision broker lock") = Some(broker);
    }

    /// Update the non-secret semantic decision projection in `control.json`.
    pub fn set_decision_model(&self, dm: Option<AgentDecisionControl>) -> Result<bool> {
        let mut guard = self.state.lock().expect("control mutex");
        if guard.decision_model == dm {
            return Ok(false);
        }
        let mut next = guard.clone();
        next.decision_model = dm;
        next.revision += 1;
        next.updated_at = now_rfc3339();
        self.commit(&mut guard, next, "update", None, |_| Ok(()))?;
        Ok(true)
    }

    #[cfg(test)]
    pub fn set_policy_assigned(
        &self,
        policy: Option<String>,
        assignment: Option<&str>,
    ) -> Result<bool> {
        self.set_policy_assigned_with(policy, assignment, |_| Ok(()))
    }

    /// Installs a policy document the cloud assigned under `assignment` (its id and version, as
    /// the cloud reports them), as [`Controller::update`] does a console change: idempotent, and
    /// refused whole when the document would be larger than the agents read. A refusal is identified by that assignment, else by a
    /// hash of the policy text, and logged once: the same assignment pulled again at the next
    /// heartbeat is not logged again, even when the document comes out a byte longer or shorter.
    ///
    /// When the policy asked for is the one installed, the refusal of an earlier policy no
    /// longer applies and is cleared.
    ///
    /// The cloud's `outside_request` stays inside the policy (`config.hardening`), where the
    /// agents read it: installing, replacing or withdrawing a policy changes it with the policy
    /// and never touches the host's top-level member.
    ///
    /// `before_write` is called with the policy text the document will hold (after the decision
    /// broker has stripped what must not reach the file), once the write is certain to be
    /// attempted and before the file is replaced; or, when the file already holds that document
    /// and the agents read it, before anything acts on it. An error from it stops the write and is returned. This is
    /// where the caller records what it is about to install, so that a crash right after the
    /// replacement leaves a record to recover from, and nothing is installed unrecorded.
    pub fn set_policy_assigned_with(
        &self,
        policy: Option<String>,
        assignment: Option<&str>,
        before_write: impl FnOnce(Option<&str>) -> Result<()>,
    ) -> Result<bool> {
        let broker = self
            .decision_broker
            .lock()
            .expect("decision broker lock")
            .clone();
        let pending = broker
            .as_ref()
            .map(|b| b.prepare_cloud_policy(policy.clone()));
        if let Some(reason) = pending.as_ref().and_then(|p| p.rejection_reason()) {
            let identity = policy
                .as_deref()
                .map(|text| policy_identity(text, assignment));
            let msg = format!("refused cloud decision_model policy: {reason}");
            let _ = self.refuse("policy", 0, Some(msg.clone()), identity);
            anyhow::bail!("{msg}");
        }
        let (policy, next_dm) = match &pending {
            Some(p) => (p.sanitized_policy(), Some(p.agent_control())),
            None => (policy, None),
        };
        let mut guard = self.state.lock().expect("control mutex");
        let dm_unchanged = next_dm
            .as_ref()
            .is_none_or(|dm| guard.decision_model == *dm);
        // The document is already the one wanted, but only a file the agents read holds it for
        // them: one they ignore is replaced first, or the change refused.
        if guard.policy == policy && dm_unchanged && self.agents_read_file() {
            before_write(policy.as_deref())?;
            if let Some(p) = pending {
                p.commit();
            }
            self.clear_policy_refusal();
            return Ok(false);
        }
        let identity = policy
            .as_deref()
            .map(|text| policy_identity(text, assignment));
        let mut next = guard.clone();
        next.policy = policy;
        if let Some(dm) = next_dm {
            next.decision_model = dm;
        }
        next.revision += 1;
        next.updated_at = now_rfc3339();
        let written = self.commit(&mut guard, next, "policy", identity, |next| {
            before_write(next.policy.as_deref())
        });
        if (written.is_ok()
            || written
                .as_ref()
                .is_err_and(|err| err.is::<ControlNotDurable>()))
            && let Some(p) = pending
        {
            p.commit();
        }
        written.map(|()| true)
    }

    /// Whether the agents read the control file on disk: it is there, and no larger than they
    /// read.
    fn agents_read_file(&self) -> bool {
        std::fs::metadata(&self.path).is_ok_and(|meta| meta.len() <= MAX_CONTROL_BYTES as u64)
    }

    /// Whether a policy the cloud asks for is refused.
    #[cfg(test)]
    pub fn policy_refused(&self) -> bool {
        self.status
            .lock()
            .expect("control status mutex")
            .policy_refused
            .is_some()
    }

    /// The refusal of a policy is over once the policy the cloud wants is the installed one.
    fn clear_policy_refusal(&self) {
        if self
            .status
            .lock()
            .expect("control status mutex")
            .policy_refused
            .take()
            .is_some()
        {
            tracing::info!(
                "the cloud no longer assigns the policy that was refused; the control file holds \
                 the policy it wants"
            );
        }
    }

    /// Makes `next` the daemon's state by writing it as the control file, unless it is larger
    /// than the agents read: then the file and `current` stay as they are, the refusal is logged
    /// and kept for [`Controller::status`] (named by `identity`, a policy assignment, so that one
    /// that comes back at every heartbeat is logged once), and the error is a
    /// [`ControlTooLarge`]. `before_write` runs once the document is known to fit and before the
    /// file is replaced; its error stops the write.
    ///
    /// `current` becomes `next` exactly when the file is replaced, a replacement whose directory
    /// sync failed included (the error is then a [`ControlNotDurable`]): the agents read the new
    /// document from then on, so a later change must build on it.
    fn commit(
        &self,
        current: &mut ControlState,
        next: ControlState,
        change: &'static str,
        identity: Option<String>,
        before_write: impl FnOnce(&ControlState) -> Result<()>,
    ) -> Result<()> {
        let json = serde_json::to_string_pretty(&next)?;
        if json.len() > MAX_CONTROL_BYTES {
            return Err(self.refuse(change, json.len(), None, identity).into());
        }
        before_write(&next)?;
        let replaced = self.persist(&json);
        if let Err(ReplaceError::NotReplaced(err)) = replaced {
            return Err(anyhow::Error::new(err)
                .context(format!("writing control file {}", self.path.display())));
        }
        *current = next;
        self.written(change);
        if let Err(ReplaceError::NotDurable(source)) = replaced {
            return Err(ControlNotDurable {
                path: self.path.clone(),
                source,
            }
            .into());
        }
        Ok(())
    }

    /// The write of the document found at start-up. `found_bytes` is the size of the file as it
    /// lay on disk (`None` when there was none, or it could not be read as a document).
    ///
    /// A file larger than the limit as found is one the agents were ignoring. When the document
    /// fits once the daemon writes it, it is written, and the log and the status say that the
    /// agents apply it from now on. When it does not fit, the file is kept, and the refusal
    /// says that the agents are not applying the daemon's in-memory state.
    fn write_existing(&self, state: &ControlState, found_bytes: Option<usize>) -> Result<()> {
        let found_oversized = found_bytes.filter(|bytes| *bytes > MAX_CONTROL_BYTES);
        let json = serde_json::to_string_pretty(state)?;
        if json.len() > MAX_CONTROL_BYTES {
            let message = found_oversized.map(|found| {
                format!(
                    "the control file found at start-up is {found} bytes (the daemon's document \
                     would be {} bytes), more than the {MAX_CONTROL_BYTES} bytes the agents read: \
                     they ignore the file, keep the mode they had, and are not applying the \
                     daemon's in-memory state",
                    json.len()
                )
            });
            return Err(self.refuse("existing", json.len(), message, None).into());
        }
        match self.persist(&json) {
            Ok(()) => {}
            // The file holds the state the daemon has; the next write syncs the directory again.
            Err(ReplaceError::NotDurable(err)) => tracing::warn!(
                %err,
                path = %self.path.display(),
                "control file rewritten at start-up, but syncing its directory failed"
            ),
            Err(err) => {
                return Err(anyhow::Error::new(err)
                    .context(format!("writing control file {}", self.path.display())));
            }
        }
        self.written("existing");
        if let Some(found) = found_oversized {
            let message = format!(
                "the control file found at start-up was {found} bytes, more than the \
                 {MAX_CONTROL_BYTES} bytes the agents read, so they had been ignoring it; the \
                 daemon wrote it again as {} bytes and the agents will now apply it",
                json.len()
            );
            tracing::warn!(
                found_bytes = found,
                written_bytes = json.len(),
                limit_bytes = MAX_CONTROL_BYTES,
                path = %self.path.display(),
                "{message}"
            );
            self.status
                .lock()
                .expect("control status mutex")
                .oversized_file_replaced = Some(OversizedFileReplaced {
                found_bytes: found,
                written_bytes: json.len(),
                limit_bytes: MAX_CONTROL_BYTES,
                at: now_rfc3339(),
                message,
            });
        }
        Ok(())
    }

    /// A write of `change` succeeded. A refused console change or start-up file is settled by
    /// any write; a refused policy only by a policy (see [`ControlStatus`]), but the file it
    /// left is now one the agents read.
    fn written(&self, change: &'static str) {
        let mut status = self.status.lock().expect("control status mutex");
        if change == "policy" && status.policy_refused.take().is_some() {
            tracing::info!("the policy the cloud asks for is installed; its refusal is over");
        }
        if status.write_refused.take().is_some() {
            tracing::info!("control file written again; the refused change no longer applies");
        }
        if let Some(refused) = status.policy_refused.as_mut() {
            refused.agents_apply_state = true;
        }
    }

    /// Records that `change` was not written because the document would be `size_bytes` long.
    /// A policy refusal and the refusal of anything else are kept apart (see
    /// [`ControlStatus`]).
    fn refuse(
        &self,
        change: &'static str,
        size_bytes: usize,
        message: Option<String>,
        identity: Option<String>,
    ) -> ControlTooLarge {
        let refusal = ControlTooLarge {
            size_bytes,
            limit_bytes: MAX_CONTROL_BYTES,
        };
        // Whether the agents apply the daemon's state depends on the file as it lies on disk
        // after this attempt, not on which kind of write was refused: a file the agents ignore
        // stays ignored however many later changes are refused too.
        let on_disk = std::fs::metadata(&self.path).map_or(0, |meta| meta.len() as usize);
        let agents_apply_state = on_disk <= MAX_CONTROL_BYTES;
        let message = message.unwrap_or_else(|| refusal.to_string());
        let mut status = self.status.lock().expect("control status mutex");
        let slot = if change == "policy" {
            &mut status.policy_refused
        } else {
            &mut status.write_refused
        };
        // The cloud policy is pulled again at every heartbeat: say it loudly once per
        // assignment, not each time, and not again because the same text came out a byte longer.
        let repeated = identity.is_some() && slot.as_ref().is_some_and(|r| r.policy == identity);
        if repeated {
            if let Some(refused) = slot.as_mut() {
                refused.agents_apply_state = agents_apply_state;
            }
            tracing::debug!(change, size_bytes, "control file write still refused");
        } else {
            let ignored = if agents_apply_state {
                String::new()
            } else {
                format!(
                    "; the control file on disk is {on_disk} bytes, more than the \
                     {MAX_CONTROL_BYTES} bytes the agents read: they ignore it, keep the mode \
                     they had, and are not applying the daemon's in-memory state"
                )
            };
            tracing::error!(
                change,
                size_bytes,
                limit_bytes = MAX_CONTROL_BYTES,
                agents_apply_state,
                path = %self.path.display(),
                "refusing to write the control file: {message}{ignored}"
            );
            *slot = Some(WriteRefused {
                change,
                size_bytes,
                limit_bytes: MAX_CONTROL_BYTES,
                at: now_rfc3339(),
                message,
                agents_apply_state,
                policy: identity,
            });
        }
        refusal
    }

    /// Atomically write the control file (`O_CREAT | O_EXCL | O_NOFOLLOW` temp file + `fchmod` +
    /// `fsync` + `rename` + parent dir `fsync`) so the agent never observes a half-written document
    /// or a world-readable TOCTOU window, and preserve a last-known-good `.bak` sibling backup.
    /// The backup follows whatever the agents read, so it is written whenever the file was
    /// replaced.
    fn persist(&self, json: &str) -> Result<(), ReplaceError> {
        let replaced = crate::util::atomic_write_file(&self.path, json.as_bytes(), self.file_mode);
        if !matches!(replaced, Err(ReplaceError::NotReplaced(_))) {
            let bak = backup_path(&self.path);
            if let Err(err) = crate::util::atomic_write_file(&bak, json.as_bytes(), self.file_mode)
            {
                tracing::warn!(
                    %err,
                    path = %bak.display(),
                    "failed to update last-known-good control backup"
                );
            }
        }
        replaced
    }
}

#[cfg(test)]
mod tests;
