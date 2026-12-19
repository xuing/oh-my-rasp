//! Everything a daemon keeps for a cloud deployment lives in that deployment's directory,
//! `<buffer_dir>/deployments/<key>/`, `key` derived from the deployment (backend URL, app,
//! environment):
//!
//! - `deployment.json`: the deployment the directory belongs to;
//! - `agent-identity.json`: the agent it registered as;
//! - `installed-policy.json`: what it wrote to the control file ([`crate::installed_policy`]);
//! - `outbox/` and `deadletter.ndjson`: the events it received ([`crate::outbox`]);
//! - `hook-misses.json`: the missing-hook reports already queued for it.
//!
//! [`open`] is the one place that says which directory a daemon uses. A daemon pointed at
//! another deployment opens another directory, so nothing the first one left is acted on,
//! uploaded or reported under the second. The events waiting in the first stay there, are
//! reported as held ([`held_events`]), and go out when the daemon is pointed back at it.
//!
//! A standalone daemon keeps its outbox and hook-miss reports at the top of the buffer directory,
//! where daemons before per-deployment directories kept everything. The first start with a
//! deployment that finds such files moves them into the directory of the deployment named by the
//! agent identity beside them. Without an identity it can trust, nothing says which deployment
//! received the events in that outbox: they stay where they are, held.

use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::identity_store::{
    Deployment, PersistedIdentity, PolicyRef, identity_path, save_private_json,
};
use crate::{installed_policy, outbox, util};

/// More than any file of this module the daemon writes.
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// What a deployment's directory takes over from the top of the buffer directory, besides the
/// agent identity.
const TAKEN_OVER: [&str; 5] = [
    "outbox",
    "outbox.ndjson",
    "deadletter.ndjson",
    "deadletter.ndjson.1",
    "hook-misses.json",
];

/// Opens the directory of `deployment` under `buffer_dir`, creating it, once whatever a daemon
/// from before per-deployment directories left at the top of `buffer_dir` is moved where it
/// belongs (see the module documentation). `control_policy` is the policy text in the control
/// file, which such a daemon's agent identity may vouch for.
pub(crate) fn open(
    buffer_dir: &Path,
    deployment: &Deployment,
    control_policy: Option<&str>,
) -> Result<PathBuf> {
    take_over_top_level_state(buffer_dir, control_policy)?;
    ensure_dir(buffer_dir, deployment)
}

/// The directory of `deployment` under `buffer_dir`.
pub(crate) fn dir_of(buffer_dir: &Path, deployment: &Deployment) -> PathBuf {
    let key = serde_json::to_vec(deployment).expect("a deployment serializes");
    buffer_dir
        .join("deployments")
        .join(&util::sha256_hex(&key)[..16])
}

fn ensure_dir(buffer_dir: &Path, deployment: &Deployment) -> Result<PathBuf> {
    let dir = dir_of(buffer_dir, deployment);
    for dir in [buffer_dir, &buffer_dir.join("deployments"), &dir] {
        util::ensure_private_dir(dir, 0o700)
            .with_context(|| format!("preparing {}", dir.display()))?;
    }
    let marker = dir.join("deployment.json");
    match read_json::<Deployment>(&marker)? {
        Some(found) if found == *deployment => {}
        Some(found) => bail!(
            "{} belongs to deployment {found:?}, not {deployment:?}",
            dir.display()
        ),
        None => save_private_json(&marker, deployment)?,
    }
    Ok(dir)
}

/// The JSON at `path`: none when there is no file, an error when it is not one the daemon wrote
/// (untrusted, too large, or not a `T`).
fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let text = match util::read_trusted_file(path, MAX_FILE_BYTES) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("reading {}", path.display())),
    };
    serde_json::from_str(&text)
        .map(Some)
        .with_context(|| format!("reading {}", path.display()))
}

/// The agent identity a daemon from before per-deployment directories kept at the top of the
/// buffer directory: it names the deployment, and the policy that daemon installed.
#[derive(Deserialize)]
struct TopLevelIdentity {
    #[serde(flatten)]
    identity: PersistedIdentity,
    #[serde(default)]
    installed_policy_id: Option<String>,
    #[serde(default)]
    installed_policy_version: i64,
}

impl TopLevelIdentity {
    fn load(buffer_dir: &Path) -> Option<Self> {
        match read_json::<Self>(&identity_path(buffer_dir)) {
            Ok(found) => found.filter(|found| !found.identity.agent_id.trim().is_empty()),
            Err(err) => {
                tracing::warn!(
                    err = format!("{err:#}"),
                    "the agent identity at the top of the buffer directory cannot be trusted; \
                     nothing says which deployment the files beside it belong to, and they stay \
                     where they are"
                );
                None
            }
        }
    }

    fn deployment(&self) -> Deployment {
        Deployment {
            backend_url: self.identity.backend_url.clone(),
            app_id: self.identity.app_id.clone(),
            environment_id: self.identity.environment_id.clone(),
        }
    }

    fn installed(&self) -> Option<PolicyRef> {
        (self.installed_policy_id.is_some() || self.installed_policy_version > 0).then(|| {
            PolicyRef {
                id: self.installed_policy_id.clone(),
                version: self.installed_policy_version,
            }
        })
    }
}

/// Moves what a daemon from before per-deployment directories left at the top of `buffer_dir`
/// into the directory of the deployment its agent identity names. Every step is skipped once
/// done, and the identity, which says whose the rest is, goes last: a start interrupted half-way
/// finishes the move at the next. A file whose place in the directory is taken stays where it
/// is, and so does the identity.
fn take_over_top_level_state(buffer_dir: &Path, control_policy: Option<&str>) -> Result<()> {
    let Some(top) = TopLevelIdentity::load(buffer_dir) else {
        return Ok(());
    };
    let owner = top.deployment();
    let dir = ensure_dir(buffer_dir, &owner)?;
    installed_policy::record_legacy_install(
        &installed_policy::record_path(&dir),
        top.installed(),
        control_policy,
    )?;
    let mut complete = true;
    for name in TAKEN_OVER {
        let (from, to) = (buffer_dir.join(name), dir.join(name));
        if std::fs::symlink_metadata(&from).is_err() {
            continue;
        }
        if std::fs::symlink_metadata(&to).is_ok() {
            tracing::warn!(
                from = %from.display(),
                to = %to.display(),
                "cannot move this file into its deployment's directory, where another stands; it \
                 stays where it is, and its events are reported as held"
            );
            complete = false;
            continue;
        }
        std::fs::rename(&from, &to)
            .with_context(|| format!("moving {} to {}", from.display(), to.display()))?;
    }
    if std::fs::symlink_metadata(identity_path(&dir)).is_err() {
        save_private_json(&identity_path(&dir), &top.identity)?;
    }
    if complete {
        util::sync_parent_dir(&dir)?;
        std::fs::remove_file(identity_path(buffer_dir))
            .context("removing the agent identity at the top of the buffer directory")?;
        util::sync_parent_dir(buffer_dir)?;
        tracing::info!(
            dir = %dir.display(),
            app_id = %owner.app_id,
            environment_id = %owner.environment_id,
            "moved the state an earlier daemon kept for this deployment into its directory"
        );
    }
    Ok(())
}

/// Events waiting in an outbox the daemon does not upload from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeldEvents {
    /// The deployment that received them; none when nothing says which.
    pub deployment: Option<Deployment>,
    /// Where they are.
    pub dir: PathBuf,
    pub pending: usize,
}

/// The events waiting under `buffer_dir` that a daemon keeping its own state in `own` does not
/// upload: those of every other deployment, and those at the top of the buffer directory unless
/// that is where it keeps its own (a standalone daemon does).
pub(crate) fn held_events(buffer_dir: &Path, own: &Path) -> Vec<HeldEvents> {
    let mut others = Vec::new();
    if own != buffer_dir {
        let deployment = TopLevelIdentity::load(buffer_dir).map(|top| top.deployment());
        others.push((deployment, buffer_dir.to_path_buf()));
    }
    if let Ok(entries) = std::fs::read_dir(buffer_dir.join("deployments")) {
        for dir in entries.flatten().map(|entry| entry.path()) {
            if dir != own {
                let deployment = read_json(&dir.join("deployment.json")).ok().flatten();
                others.push((deployment, dir));
            }
        }
    }
    let mut held: Vec<HeldEvents> = others
        .into_iter()
        .filter_map(|(deployment, dir)| match outbox::pending_records(&dir) {
            Ok(0) => None,
            Ok(pending) => Some(HeldEvents {
                deployment,
                dir,
                pending,
            }),
            Err(err) => {
                tracing::warn!(err = format!("{err:#}"), dir = %dir.display(), "cannot count the events waiting here");
                None
            }
        })
        .collect();
    held.sort_by(|a, b| a.dir.cmp(&b.dir));
    held
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BufferConfig;
    use crate::outbox::{Outbox, WalRecord};
    use crate::util::crash;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn deployment(app: &str) -> Deployment {
        Deployment {
            backend_url: "http://cp/api/v1".into(),
            app_id: app.into(),
            environment_id: "env".into(),
        }
    }

    fn doc(id: &str, version: i64) -> String {
        json!({ "policy_id": id, "version": version, "rules": [] }).to_string()
    }

    /// Appends `received` events to the outbox kept in `dir` and acknowledges the first
    /// `uploaded`, as the shipper does.
    fn receive(dir: &Path, received: usize, uploaded: usize) {
        let outbox = Outbox::open(&BufferConfig {
            dir: dir.to_path_buf(),
            max_pending: 100,
            max_pending_bytes: 1 << 20,
        })
        .unwrap();
        let records: Vec<_> = (0..received)
            .map(|i| WalRecord {
                client_event_id: format!("ev-{i}"),
                received_at: "2026-12-20T00:00:00Z".into(),
                raw: json!({ "seq": i }),
                policy: None,
            })
            .collect();
        outbox.append_batch(&records).unwrap();
        if uploaded > 0 {
            let items = outbox.peek_batch(uploaded).unwrap();
            let bytes = items.iter().map(|item| item.record_bytes).sum();
            let last = items.last().unwrap().next_ack;
            outbox.advance_ack(last, uploaded, bytes).unwrap();
        }
    }

    /// What a daemon from before per-deployment directories left for deployment `app`, which
    /// installed `pol_a@1`: its agent identity, outbox (three events received, one uploaded),
    /// dead letters and hook-miss reports, all at the top of the buffer directory.
    fn leave_top_level_state(buffer: &Path, app: &str) {
        let identity = json!({
            "agent_id": "ag_1",
            "backend_url": "http://cp/api/v1",
            "app_id": app,
            "environment_id": "env",
            "installed_policy_id": "pol_a",
            "installed_policy_version": 1,
        });
        std::fs::create_dir_all(buffer).unwrap();
        save_private_json(&identity_path(buffer), &identity).unwrap();
        receive(buffer, 3, 1);
        for name in ["deadletter.ndjson", "hook-misses.json"] {
            save_private_json(&buffer.join(name), &json!({ "file": name })).unwrap();
        }
    }

    /// Everything under `dir`, as relative paths with their contents (directories empty).
    fn tree(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut found = Vec::new();
        let mut pending = vec![dir.to_path_buf()];
        while let Some(next) = pending.pop() {
            for entry in std::fs::read_dir(&next).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path.clone());
                    found.push((path.strip_prefix(dir).unwrap().to_path_buf(), Vec::new()));
                } else {
                    let bytes = std::fs::read(&path).unwrap();
                    found.push((path.strip_prefix(dir).unwrap().to_path_buf(), bytes));
                }
            }
        }
        found.sort();
        found
    }

    #[test]
    fn what_an_earlier_daemon_left_moves_into_the_deployment_its_identity_names() {
        let tmp = tempfile::tempdir().unwrap();
        let buffer = tmp.path().join("buffer");
        leave_top_level_state(&buffer, "app_a");

        // The daemon now runs for B: A's state goes to A's directory, not B's.
        let b = open(&buffer, &deployment("app_b"), Some(&doc("pol_a", 1))).unwrap();
        let a = dir_of(&buffer, &deployment("app_a"));

        assert_eq!(b, dir_of(&buffer, &deployment("app_b")));
        assert!(!identity_path(&buffer).exists());
        for name in TAKEN_OVER
            .iter()
            .filter(|name| !name.ends_with(".1") && **name != "outbox.ndjson")
        {
            assert!(!buffer.join(name).exists(), "{name} left behind");
            assert!(a.join(name).exists(), "{name} not in A's directory");
        }
        let a_identity: PersistedIdentity = read_json(&identity_path(&a)).unwrap().unwrap();
        assert_eq!(a_identity.agent_id, "ag_1");
        assert!(!identity_path(&b).exists());
        // A's record vouches for the policy its identity named, for A only.
        let record = installed_policy::record_path(&a);
        assert_eq!(
            crate::installed_policy::InstalledPolicy::recover(record, Some(&doc("pol_a", 1)))
                .current()
                .and_then(|policy| policy.id),
            Some("pol_a".into())
        );
        assert!(!installed_policy::record_path(&b).exists());
        // The two events A did not upload are held, for A.
        assert_eq!(
            held_events(&buffer, &b),
            vec![HeldEvents {
                deployment: Some(deployment("app_a")),
                dir: a.clone(),
                pending: 2,
            }]
        );
        assert_eq!(held_events(&buffer, &a), Vec::new());

        // A start finds nothing more to move.
        let before = tree(&buffer);
        open(&buffer, &deployment("app_b"), Some(&doc("pol_a", 1))).unwrap();
        assert_eq!(tree(&buffer), before);
    }

    #[test]
    fn a_start_interrupted_while_moving_finishes_the_move_at_the_next() {
        let finished = {
            let tmp = tempfile::tempdir().unwrap();
            let buffer = tmp.path().join("buffer");
            leave_top_level_state(&buffer, "app_a");
            crash::reset_count();
            open(&buffer, &deployment("app_a"), Some(&doc("pol_a", 1))).unwrap();
            (crash::writes_made(), tree(&buffer))
        };
        let (writes, expected) = finished;
        assert!(writes >= 3, "{writes} durable writes");
        for cut in 0..writes {
            let tmp = tempfile::tempdir().unwrap();
            let buffer = tmp.path().join("buffer");
            leave_top_level_state(&buffer, "app_a");
            crash::reset_count();
            crash::allow_writes(Some(cut));
            assert!(open(&buffer, &deployment("app_a"), Some(&doc("pol_a", 1))).is_err());
            crash::allow_writes(None);
            open(&buffer, &deployment("app_a"), Some(&doc("pol_a", 1))).unwrap();
            assert_eq!(tree(&buffer), expected, "after a crash at write {cut}");
        }
    }

    #[test]
    fn a_file_that_cannot_move_keeps_the_identity_that_says_whose_it_is() {
        let tmp = tempfile::tempdir().unwrap();
        let buffer = tmp.path().join("buffer");
        leave_top_level_state(&buffer, "app_a");
        let a = dir_of(&buffer, &deployment("app_a"));
        // A's directory already has an outbox (a daemon of this version ran for A, then an
        // earlier one did again).
        receive(&a, 1, 0);

        let b = open(&buffer, &deployment("app_b"), None).unwrap();

        assert!(identity_path(&buffer).exists(), "the identity stays");
        assert!(buffer.join("outbox").exists());
        assert!(a.join("hook-misses.json").exists(), "what could move moved");
        let held = held_events(&buffer, &b);
        assert_eq!(
            held.iter()
                .map(|h| (h.deployment.clone(), h.pending))
                .collect::<Vec<_>>(),
            vec![
                (Some(deployment("app_a")), 2),
                (Some(deployment("app_a")), 1),
            ],
            "{held:?}"
        );
    }

    #[test]
    fn without_an_identity_it_can_trust_nothing_moves_and_the_events_are_held_for_no_one() {
        for damage in [
            |buffer: &Path| std::fs::remove_file(identity_path(buffer)).unwrap(),
            |buffer: &Path| {
                std::fs::set_permissions(
                    identity_path(buffer),
                    std::fs::Permissions::from_mode(0o666),
                )
                .unwrap()
            },
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let buffer = tmp.path().join("buffer");
            leave_top_level_state(&buffer, "app_a");
            damage(&buffer);

            let b = open(&buffer, &deployment("app_b"), Some(&doc("pol_a", 1))).unwrap();

            assert!(buffer.join("outbox").exists());
            assert!(!dir_of(&buffer, &deployment("app_a")).exists());
            assert_eq!(
                held_events(&buffer, &b),
                vec![HeldEvents {
                    deployment: None,
                    dir: buffer.clone(),
                    pending: 2,
                }]
            );
            // A standalone daemon keeps its own outbox there: nothing of it is held.
            assert_eq!(held_events(&buffer, &buffer), Vec::new());
        }
    }

    #[test]
    fn a_directory_that_names_another_deployment_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let buffer = tmp.path().join("buffer");
        let b = open(&buffer, &deployment("app_b"), None).unwrap();
        save_private_json(&b.join("deployment.json"), &deployment("app_a")).unwrap();
        let err = open(&buffer, &deployment("app_b"), None).unwrap_err();
        assert!(
            format!("{err:#}").contains("belongs to deployment"),
            "{err:#}"
        );
    }
}
