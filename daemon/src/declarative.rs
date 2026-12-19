//! Hot-updatable declarative custom rule passthrough and control-size errors.

use std::fmt;

use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::Value;

#[cfg(test)]
use crate::control::{ControlState, Controller};

/// Maximum declarative custom rules accepted in one control document (mirrors Java
/// `DeclarativeRuleEngine.MAX_RULES`).
pub const MAX_CUSTOM_RULES: usize = 128;

/// The control document the daemon was asked to write is larger than the agents read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlTooLarge {
    pub size_bytes: usize,
    pub limit_bytes: usize,
}

impl fmt::Display for ControlTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the control document would be {} bytes, more than the {} bytes the agents read",
            self.size_bytes, self.limit_bytes
        )
    }
}

impl std::error::Error for ControlTooLarge {}

/// The control file was replaced, and the agents read the new document from then on, but
/// syncing its directory failed: a power loss can still bring the previous one back. The
/// daemon's state is the new document.
#[derive(Debug)]
pub struct ControlNotDurable {
    pub path: std::path::PathBuf,
    pub source: std::io::Error,
}

impl fmt::Display for ControlNotDurable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "control file {} replaced, but syncing its directory failed: {}",
            self.path.display(),
            self.source
        )
    }
}

impl std::error::Error for ControlNotDurable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// A write the daemon refused, for the status views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WriteRefused {
    pub change: &'static str,
    pub size_bytes: usize,
    pub limit_bytes: usize,
    pub at: String,
    pub message: String,
    pub agents_apply_state: bool,
    /// The refused cloud policy, as `<id>@<version>` (`sha:<hash>` for one the control plane
    /// did not name); none for a refused console change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

/// A control file found at start-up that was larger than the agents read, which the daemon
/// rewrote smaller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OversizedFileReplaced {
    pub found_bytes: usize,
    pub written_bytes: usize,
    pub limit_bytes: usize,
    pub at: String,
    pub message: String,
}

/// What the daemon reports about writing the control file, next to the document itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ControlStatus {
    /// The cloud policy the daemon refused to write, for as long as the cloud asks for it: kept
    /// until a policy installs or the policy asked for is the one installed, whatever else is
    /// written meanwhile. This is what the heartbeat reports as `control_write_refused`.
    pub policy_refused: Option<WriteRefused>,
    /// The console change, or the start-up rewrite, the daemon last refused to write: kept until
    /// the next of them is written.
    pub write_refused: Option<WriteRefused>,
    pub oversized_file_replaced: Option<OversizedFileReplaced>,
}

/// Validate declarative custom rules before persisting into `control.json`.
pub fn validate_custom_rules(rules: &[Value]) -> Result<()> {
    if rules.len() > MAX_CUSTOM_RULES {
        bail!(
            "custom_rules exceeds maximum of {} rules (got {})",
            MAX_CUSTOM_RULES,
            rules.len()
        );
    }
    for (idx, rule) in rules.iter().enumerate() {
        let obj = rule
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("custom_rules[{idx}] must be a JSON object"))?;
        let id = obj
            .get("id")
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if id.is_empty() {
            bail!("custom_rules[{idx}] requires a non-empty id or name");
        }
        let hook = obj
            .get("hook")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if hook.is_empty() {
            bail!("custom_rules[{idx}] requires a non-empty hook");
        }
        if let Some(action) = obj.get("action").and_then(Value::as_str) {
            let lowered = action.trim().to_ascii_lowercase();
            if lowered != "log" && lowered != "block" {
                bail!("custom_rules[{idx}].action must be log or block");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
impl Controller {
    /// Replace declarative `custom_rules` in `control.json`, enforcing validation and
    /// `MAX_CONTROL_BYTES`.
    pub fn set_custom_rules(&self, rules: Vec<Value>) -> Result<ControlState> {
        validate_custom_rules(&rules)?;
        self.update_with(None, None, None, Some(rules))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{MAX_CONTROL_BYTES, Mode};
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn custom_rules_round_trip_and_survive_mode_updates() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("control.json");
        let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();

        let rules = vec![json!({
            "id": "zero_day_cmd_1",
            "hook": "command",
            "action": "log",
            "arg_contains": "acme-marker",
            "request_correlated": true
        })];
        let updated = ctrl.set_custom_rules(rules.clone()).unwrap();
        assert_eq!(updated.custom_rules, rules);

        // Mode update preserves custom_rules intact.
        let after_mode = ctrl.update(Some(Mode::Block), None).unwrap();
        assert_eq!(after_mode.mode, Mode::Block);
        assert_eq!(after_mode.custom_rules, rules);

        // Reloading from disk preserves custom_rules intact.
        let reloaded = Controller::load_or_init(&path, Mode::Monitor).unwrap();
        assert_eq!(reloaded.snapshot().custom_rules, rules);
    }

    #[test]
    fn custom_rules_enforce_validation_and_max_control_bytes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("control.json");
        let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();

        assert!(
            ctrl.set_custom_rules(vec![json!({"hook": "command"})])
                .is_err()
        );
        assert!(
            ctrl.set_custom_rules(vec![json!({
                "id": "bad_action",
                "hook": "command",
                "action": "drop"
            })])
            .is_err()
        );

        let huge_payload = "A".repeat(MAX_CONTROL_BYTES + 1024);
        let err = ctrl
            .set_custom_rules(vec![json!({
                "id": "oversized_rule",
                "hook": "command",
                "arg_contains": huge_payload
            })])
            .unwrap_err();
        assert!(err.downcast_ref::<ControlTooLarge>().is_some());
        assert!(ctrl.snapshot().custom_rules.is_empty());
    }
}
