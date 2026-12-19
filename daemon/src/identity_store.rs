//! What the daemon keeps on disk about itself between runs: the agent identity it registered
//! under and the policy it last installed, and how the cloud names a policy document.

use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::util;

/// Persisted agent identity + installed policy metadata written atomically
/// (`0600`) to `<buffer_dir>/agent-identity.json` so restarts reuse the existing
/// `agent_id` and know which policy version is installed in `control.json`.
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

pub(crate) fn load_persisted_identity(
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

pub(crate) fn save_persisted_identity(path: &Path, ident: &PersistedIdentity) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        util::ensure_private_dir(parent, 0o700)?;
    }
    let bytes = serde_json::to_vec_pretty(ident)?;
    util::atomic_write_file(path, &bytes, 0o600)?;
    Ok(())
}

pub(crate) fn clear_persisted_identity(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// A policy assignment as the cloud reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PolicyRef {
    pub(crate) id: Option<String>,
    pub(crate) version: i64,
}

/// What a policy document says about itself. The identity of an installed policy is read from
/// the document that was written, not from the heartbeat that preceded the pull: an assignment
/// can change in between.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DocumentPolicy {
    /// `status: "empty"`: the control plane assigns this agent nothing.
    Empty,
    /// The document carries `policy_id` and `version`.
    Named(PolicyRef),
    /// No usable `policy_id` (a control plane that predates it): the assignment the heartbeat
    /// reported is the only identity there is.
    Unnamed,
}

pub(crate) fn document_policy(text: &str) -> DocumentPolicy {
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
