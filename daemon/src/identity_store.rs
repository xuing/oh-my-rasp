//! What the daemon keeps on disk about itself between runs: the agent identity it registered
//! under, and how the cloud names a policy document. Which policy is installed, and whether this
//! deployment installed it, is [`crate::installed_policy`].

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::config::CloudConfig;
use crate::util;

/// Persisted agent identity written atomically (`0600`) to `<buffer_dir>/agent-identity.json` so
/// restarts reuse the existing `agent_id`. The installed policy it also names is what daemons
/// before the installation record kept: it vouches for a control file only while no record
/// exists.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PersistedIdentity {
    pub(crate) agent_id: String,
    pub(crate) backend_url: String,
    pub(crate) app_id: String,
    pub(crate) environment_id: String,
    #[serde(default)]
    pub(crate) installed_policy_id: Option<String>,
    #[serde(default)]
    pub(crate) installed_policy_version: i64,
}

/// Where the agent identity of a daemon with this buffer directory lives.
pub(crate) fn identity_path(buffer_dir: &Path) -> PathBuf {
    buffer_dir.join("agent-identity.json")
}

/// More than any identity file the daemon writes; a bigger one is not its own.
pub(crate) const MAX_IDENTITY_BYTES: u64 = 64 * 1024;

pub(crate) fn load_persisted_identity(
    path: &Path,
    expected_backend_url: &str,
    expected_app_id: &str,
    expected_env_id: &str,
) -> Option<PersistedIdentity> {
    let text = util::read_trusted_file(path, MAX_IDENTITY_BYTES).ok()?;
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

pub(crate) fn save_private_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        util::ensure_private_dir(parent, 0o700)?;
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    util::atomic_write_file(path, &bytes, 0o600)?;
    Ok(())
}

pub(crate) fn clear_persisted_identity(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// The cloud deployment a daemon is configured for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Deployment {
    pub(crate) backend_url: String,
    pub(crate) app_id: String,
    pub(crate) environment_id: String,
}

impl Deployment {
    /// The deployment `cfg` configures, reached at `backend_url` (as the client normalizes it).
    pub(crate) fn of(backend_url: &str, cfg: &CloudConfig) -> Self {
        Self {
            backend_url: backend_url.to_string(),
            app_id: cfg.app_id.clone(),
            environment_id: cfg.environment_id.clone(),
        }
    }
}

/// A policy assignment as the cloud reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PolicyRef {
    pub(crate) id: Option<String>,
    pub(crate) version: i64,
}

/// What a policy document says about itself. The identity of an installed policy is read from
/// the document that was written, not from the heartbeat that preceded the pull: an assignment
/// can change in between.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DocumentPolicy {
    /// `status: "empty"`: the control plane assigns this agent nothing.
    Empty,
    /// The document carries `policy_id` and `version`.
    Named(PolicyRef),
    /// No usable `policy_id` (a control plane that predates it): the assignment the heartbeat
    /// reported is the only identity there is.
    Unnamed,
}

/// A policy document as the control plane served it: a JSON object, and what it says about
/// itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicyDocument {
    pub(crate) text: String,
    pub(crate) policy: DocumentPolicy,
}

impl PolicyDocument {
    /// `None` when `text` is not a JSON object: whatever answered (a proxy's page, an array)
    /// served no document.
    pub(crate) fn parse(text: String) -> Option<Self> {
        let doc = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&text).ok()?;
        Some(Self {
            policy: policy_of(&doc),
            text,
        })
    }
}

/// What the policy text in a control file says about itself; a text that is not a JSON object
/// names nothing.
pub(crate) fn document_policy(text: &str) -> DocumentPolicy {
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(text)
        .map_or(DocumentPolicy::Unnamed, |doc| policy_of(&doc))
}

fn policy_of(doc: &serde_json::Map<String, serde_json::Value>) -> DocumentPolicy {
    if doc.get("status").and_then(serde_json::Value::as_str) == Some("empty") {
        return DocumentPolicy::Empty;
    }
    match (
        doc.get("policy_id").and_then(serde_json::Value::as_str),
        doc.get("version").and_then(serde_json::Value::as_i64),
    ) {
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
pub(crate) fn reported_policy(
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
