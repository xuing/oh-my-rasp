//! Everything a daemon keeps lives in a directory of its own under the buffer directory: a
//! deployment's in `deployments/<key>/`, `key` derived from the deployment (backend URL, app,
//! environment), and a standalone daemon's in `standalone/`:
//!
//! - `deployment.json`: the deployment the directory belongs to;
//! - `agent-identity.json`: the agent it registered as;
//! - `installed-policy.json`: what it wrote to the control file ([`crate::installed_policy`]);
//! - `outbox/` and `deadletter.ndjson`: the events it received ([`crate::outbox`]);
//! - `hook-misses.json`: the missing-hook reports already queued for it.
//!
//! [`open`] and [`open_standalone`] are the one place that says which directory a daemon uses. A
//! daemon pointed at another deployment opens another directory, so nothing the first one left
//! is acted on, uploaded or reported under the second. The events waiting for the first stay
//! there, are reported as held ([`held_events`]), and go out when the daemon is pointed back at
//! it. A standalone daemon uploads nothing, and nothing it received is uploaded later.
//!
//! What the top of the buffer directory still holds was left by a daemon from before these
//! directories. The first start with a deployment that finds it moves it into the directory of
//! the deployment its agent identity names. Without an identity it can trust, nothing says which
//! deployment received the events in that outbox: they stay where they are, held.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::config::BufferConfig;
use crate::identity_store::{
    Deployment, PersistedIdentity, PolicyRef, identity_path, save_private_json,
};
use crate::outbox::{self, Outbox};
use crate::tailer::SpoolCursor;
use crate::{installed_policy, util};

/// More than any file of this module the daemon writes.
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// The dead letters, kept for whoever looks into what the control plane rejected.
const DEAD_LETTERS: [&str; 2] = ["deadletter.ndjson", "deadletter.ndjson.1"];

/// Opens the directory of `deployment` under `buffer.dir`, creating it, once whatever a daemon
/// from before per-deployment directories left at the top of `buffer.dir` is moved where it
/// belongs (see the module documentation). `control_policy` is the policy text in the control
/// file, which such a daemon's agent identity may vouch for.
pub(crate) fn open(
    buffer: &BufferConfig,
    deployment: &Deployment,
    control_policy: Option<&str>,
) -> Result<PathBuf> {
    take_over_top_level_state(buffer, control_policy)?;
    ensure_dir(&buffer.dir, deployment)
}

/// Opens the directory of a standalone daemon under `buffer_dir`, creating it.
pub(crate) fn open_standalone(buffer_dir: &Path) -> Result<PathBuf> {
    let dir = buffer_dir.join("standalone");
    for dir in [buffer_dir, &dir] {
        util::create_private_dir(dir, 0o700)
            .with_context(|| format!("preparing {}", dir.display()))?;
    }
    Ok(dir)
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
        util::create_private_dir(dir, 0o700)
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
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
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

/// Moves what a daemon from before per-deployment directories left at the top of the buffer
/// directory into the directory of the deployment its agent identity names, whatever that
/// directory already holds: an outbox there receives the records waiting in the one at the top,
/// dead letters keep a name of their own, and the hook-miss reports of the deployment's own
/// directory, being newer, stand. Every step is skipped once done, and the identity, which says
/// whose the rest is, goes last, once the rest is durable where it went: a start interrupted
/// anywhere finishes the move at the next.
fn take_over_top_level_state(buffer: &BufferConfig, control_policy: Option<&str>) -> Result<()> {
    let top = &buffer.dir;
    let Some(identity) = TopLevelIdentity::load(top) else {
        return Ok(());
    };
    let owner = identity.deployment();
    let dir = ensure_dir(top, &owner)?;
    installed_policy::record_legacy_install(
        &installed_policy::record_path(&dir),
        identity.installed(),
        control_policy,
    )?;
    take_over_outbox(buffer, &dir)?;
    for name in DEAD_LETTERS {
        let from = top.join(name);
        if util::exists(&from)? {
            util::move_entry(&from, &free_name(&dir, name)?)?;
        }
    }
    let hook_misses = (top.join("hook-misses.json"), dir.join("hook-misses.json"));
    if util::exists(&hook_misses.0)? {
        if util::exists(&hook_misses.1)? {
            util::remove_entry(&hook_misses.0)?;
        } else {
            util::move_entry(&hook_misses.0, &hook_misses.1)?;
        }
    }
    if !util::exists(&identity_path(&dir))? {
        save_private_json(&identity_path(&dir), &identity.identity)?;
    }
    util::sync_parent_dir(&dir)?;
    util::sync_parent_dir(top)?;
    util::remove_entry(&identity_path(top))
        .context("removing the agent identity at the top of the buffer directory")?;
    util::sync_parent_dir(top)?;
    tracing::info!(
        dir = %dir.display(),
        app_id = %owner.app_id,
        environment_id = %owner.environment_id,
        "moved the state an earlier daemon kept for this deployment into its directory"
    );
    Ok(())
}

/// The outbox at the top of the buffer directory goes to `dir`: whole when `dir` has none, and
/// otherwise its waiting records are moved into `dir`'s, none evicted, and it is renamed out of
/// the way in one step before it is removed.
fn take_over_outbox(buffer: &BufferConfig, dir: &Path) -> Result<()> {
    let top = &buffer.dir;
    remove_retired_outbox(top)?;
    let names = ["outbox", "outbox.ndjson"];
    let (mut left, mut taken) = (false, false);
    for name in names {
        left |= util::exists(&top.join(name))?;
        taken |= util::exists(&dir.join(name))?;
    }
    if !left {
        return Ok(());
    }
    if !taken {
        for name in names {
            if util::exists(&top.join(name))? {
                util::move_entry(&top.join(name), &dir.join(name))?;
            }
        }
        return Ok(());
    }
    let opened = |dir: &Path| {
        Outbox::open(&BufferConfig {
            dir: dir.to_path_buf(),
            ..buffer.clone()
        })
    };
    let moved = opened(top)?.move_pending_into(&opened(dir)?)?;
    tracing::info!(
        moved,
        dir = %dir.display(),
        "moved the events an earlier daemon left waiting into this deployment's outbox"
    );
    // Removing a tree is many steps; a crash among them must not leave what looks like an outbox
    // with its checkpoint gone. Renamed away in one step first, it is no outbox any more.
    let retired = top.join(RETIRED_OUTBOX);
    util::move_entry(&top.join("outbox"), &retired)?;
    util::sync_parent_dir(top)?;
    remove_retired_outbox(top)
}

/// Where an outbox whose records were all moved elsewhere waits to be removed.
const RETIRED_OUTBOX: &str = "outbox.retired";

/// Finishes removing the outbox retired under `top`, if a start was interrupted doing it.
fn remove_retired_outbox(top: &Path) -> Result<()> {
    let retired = top.join(RETIRED_OUTBOX);
    if util::exists(&retired)? {
        util::remove_entry(&retired)?;
        util::sync_parent_dir(top)?;
    }
    Ok(())
}

/// `name` in `dir` when nothing is there, else the first of `<name>.earlier`,
/// `<name>.earlier.2`, ... that is free.
fn free_name(dir: &Path, name: &str) -> Result<PathBuf> {
    let mut candidate = dir.join(name);
    let mut n = 1;
    while util::exists(&candidate)? {
        candidate = dir.join(if n == 1 {
            format!("{name}.earlier")
        } else {
            format!("{name}.earlier.{n}")
        });
        n += 1;
    }
    Ok(candidate)
}

/// The directories under `buffer_dir/deployments`; none when there is no such directory.
fn deployment_dirs(buffer_dir: &Path) -> Result<Vec<PathBuf>> {
    let parent = buffer_dir.join("deployments");
    let entries = match std::fs::read_dir(&parent) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("listing {}", parent.display())),
    };
    let mut dirs = Vec::new();
    for entry in entries {
        dirs.push(
            entry
                .with_context(|| format!("listing {}", parent.display()))?
                .path(),
        );
    }
    Ok(dirs)
}

/// The newest position in the spool a daemon recorded with a line it received
/// ([`crate::outbox::WalRecord::received_to`]), whichever owner under `buffer_dir` received it,
/// read by the rule each outbox's own recovery keeps records by. An error when any owner's state
/// cannot be read: a position it holds could be the newest, and reading the spool from an older
/// one would receive its lines again, under another owner. A daemon from before per-deployment
/// directories recorded none.
pub(crate) fn newest_receipt(buffer_dir: &Path) -> Result<Option<SpoolCursor>> {
    let mut dirs = deployment_dirs(buffer_dir)?;
    dirs.push(buffer_dir.join("standalone"));
    let mut newest = None;
    for dir in dirs {
        let found = outbox::newest_receipt(&dir).with_context(|| {
            format!(
                "reading where the lines received in {} end; the spool is not read until it can be",
                dir.display()
            )
        })?;
        newest = SpoolCursor::newer(newest, found);
    }
    Ok(newest)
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

/// The events waiting under `buffer_dir` for a deployment that a daemon keeping its own state in
/// `own` does not upload: those of every other deployment, and those an earlier daemon left at
/// the top of the buffer directory. A standalone daemon's are no deployment's.
pub(crate) fn held_events(buffer_dir: &Path, own: &Path) -> Vec<HeldEvents> {
    let deployment = TopLevelIdentity::load(buffer_dir).map(|top| top.deployment());
    let mut others = vec![(deployment, buffer_dir.to_path_buf())];
    for dir in deployment_dirs(buffer_dir).unwrap_or_else(|err| {
        tracing::warn!(
            err = format!("{err:#}"),
            "cannot list the deployments' directories"
        );
        Vec::new()
    }) {
        if dir != own {
            let deployment = read_json(&dir.join("deployment.json")).ok().flatten();
            others.push((deployment, dir));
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
    use crate::outbox::WalRecord;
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

    fn buffer_at(dir: &Path) -> BufferConfig {
        BufferConfig {
            dir: dir.to_path_buf(),
            max_pending: 100,
            max_pending_bytes: 1 << 20,
        }
    }

    /// Appends the events `ids` to the outbox kept in `dir` and acknowledges the first
    /// `uploaded`, as the shipper does.
    fn receive(dir: &Path, ids: &[&str], uploaded: usize) {
        let outbox = Outbox::open(&buffer_at(dir)).unwrap();
        let records: Vec<_> = ids
            .iter()
            .map(|id| WalRecord {
                client_event_id: id.to_string(),
                received_at: "2026-12-20T00:00:00Z".into(),
                raw: json!({ "id": id }),
                policy: None,
                received_to: None,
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

    /// The ids of the events waiting in the outbox kept in `dir`, in order.
    fn waiting(dir: &Path) -> Vec<String> {
        let outbox = Outbox::open(&buffer_at(dir)).unwrap();
        outbox
            .peek_batch(usize::MAX)
            .unwrap()
            .into_iter()
            .map(|item| item.record.client_event_id)
            .collect()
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
        receive(buffer, &["top-0", "top-1", "top-2"], 1);
        for name in ["deadletter.ndjson", "hook-misses.json"] {
            save_private_json(&buffer.join(name), &json!({ "file": name, "from": "top" })).unwrap();
        }
    }

    /// What A's directory holds when a daemon of this version ran for A before the one that
    /// left the top-level state: an outbox with an event of its own and `top-1`, which an
    /// earlier move appended before it was interrupted, and dead letters and hook-miss reports.
    fn fill_deployment_dir(buffer: &Path, app: &str) {
        let dir = ensure_dir(buffer, &deployment(app)).unwrap();
        receive(&dir, &["own-0", "top-1"], 0);
        for name in ["deadletter.ndjson", "hook-misses.json"] {
            save_private_json(&dir.join(name), &json!({ "file": name, "from": "own" })).unwrap();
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
        let b = open(
            &buffer_at(&buffer),
            &deployment("app_b"),
            Some(&doc("pol_a", 1)),
        )
        .unwrap();
        let a = dir_of(&buffer, &deployment("app_a"));

        assert_eq!(b, dir_of(&buffer, &deployment("app_b")));
        assert!(!identity_path(&buffer).exists());
        for name in ["outbox", "deadletter.ndjson", "hook-misses.json"] {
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
        open(
            &buffer_at(&buffer),
            &deployment("app_b"),
            Some(&doc("pol_a", 1)),
        )
        .unwrap();
        assert_eq!(tree(&buffer), before);
    }

    /// A daemon of this version ran for A, an earlier one ran again and left state at the top,
    /// and this version starts again: what A's directory holds and what the top held end up
    /// together in A's directory, each waiting event once, and nothing is left at the top.
    #[test]
    fn what_an_earlier_daemon_left_joins_what_the_deployments_directory_already_holds() {
        let tmp = tempfile::tempdir().unwrap();
        let buffer = tmp.path().join("buffer");
        fill_deployment_dir(&buffer, "app_a");
        leave_top_level_state(&buffer, "app_a");

        let a = open(&buffer_at(&buffer), &deployment("app_a"), None).unwrap();

        let names: Vec<_> = tree(&buffer).into_iter().map(|(path, _)| path).collect();
        assert!(
            names.iter().all(|path| path.starts_with("deployments")),
            "left at the top: {names:?}"
        );
        assert_eq!(waiting(&a), ["own-0", "top-1", "top-2"]);
        let read = |name: &str| {
            read_json::<serde_json::Value>(&a.join(name))
                .unwrap()
                .unwrap()
        };
        assert_eq!(read("deadletter.ndjson")["from"], "own");
        assert_eq!(read("deadletter.ndjson.earlier")["from"], "top");
        assert_eq!(read("hook-misses.json")["from"], "own");
        assert_eq!(held_events(&buffer, &a), Vec::new());
    }

    /// The take-over is interrupted at each of its steps (a write, a move, a removal) in turn;
    /// the next start finishes it, and the buffer directory ends as an uninterrupted start
    /// leaves it.
    #[test]
    fn a_start_interrupted_while_moving_finishes_the_move_at_the_next() {
        type Setup = (&'static str, fn(&Path));
        let setups: [Setup; 2] = [
            ("into an empty directory", |buffer| {
                leave_top_level_state(buffer, "app_a")
            }),
            ("into a directory with its own state", |buffer| {
                fill_deployment_dir(buffer, "app_a");
                leave_top_level_state(buffer, "app_a");
            }),
        ];
        for (setup, prepare) in setups {
            let finished = {
                let tmp = tempfile::tempdir().unwrap();
                let buffer = tmp.path().join("buffer");
                prepare(&buffer);
                crash::reset_count();
                open(
                    &buffer_at(&buffer),
                    &deployment("app_a"),
                    Some(&doc("pol_a", 1)),
                )
                .unwrap();
                let a = dir_of(&buffer, &deployment("app_a"));
                (crash::writes_made(), tree(&buffer), waiting(&a))
            };
            let (steps, expected, expected_waiting) = finished;
            assert!(steps >= 3, "{setup}: {steps} steps");
            for cut in 0..steps {
                let tmp = tempfile::tempdir().unwrap();
                let buffer = tmp.path().join("buffer");
                prepare(&buffer);
                crash::reset_count();
                crash::allow_writes(Some(cut));
                let interrupted = open(
                    &buffer_at(&buffer),
                    &deployment("app_a"),
                    Some(&doc("pol_a", 1)),
                );
                crash::allow_writes(None);
                assert!(
                    interrupted.is_err(),
                    "{setup}: step {cut} did not interrupt"
                );
                // Removing the retired outbox may have stopped part way, its checkpoint gone
                // and a segment left: what is left is no outbox, and nothing in it is moved.
                let _ = std::fs::remove_file(buffer.join("outbox.retired/outbox.ack.json"));
                let a = open(
                    &buffer_at(&buffer),
                    &deployment("app_a"),
                    Some(&doc("pol_a", 1)),
                )
                .unwrap();
                assert_eq!(
                    waiting(&a),
                    expected_waiting,
                    "{setup}: after an interruption at step {cut}"
                );
                assert_eq!(
                    tree(&buffer),
                    expected,
                    "{setup}: after an interruption at step {cut}"
                );
            }
        }
    }

    /// Moving the records waiting at the top into a deployment's outbox drops none of them, nor
    /// any of the deployment's own, however small the bounds of the daemon that moves them.
    #[test]
    fn the_move_drops_no_waiting_event_whatever_the_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let buffer = tmp.path().join("buffer");
        fill_deployment_dir(&buffer, "app_a");
        leave_top_level_state(&buffer, "app_a");
        let tight = BufferConfig {
            max_pending: 1,
            max_pending_bytes: 4096,
            ..buffer_at(&buffer)
        };
        let a = open(&tight, &deployment("app_b"), None)
            .map(|_| dir_of(&buffer, &deployment("app_a")))
            .unwrap();
        assert_eq!(waiting(&a), ["own-0", "top-1", "top-2"]);
    }

    /// Where the lines were received to is read from every owner's outbox; one that cannot be
    /// read is an error, not a position left out.
    #[test]
    fn an_owner_whose_outbox_cannot_be_read_stops_the_reading_of_the_spool() {
        let tmp = tempfile::tempdir().unwrap();
        let buffer = tmp.path().join("buffer");
        let a = open(&buffer_at(&buffer), &deployment("app_a"), None).unwrap();
        receive(&a, &["a-0"], 0);
        assert!(newest_receipt(&buffer).is_ok());
        let outbox = a.join("outbox");
        std::fs::set_permissions(&outbox, std::fs::Permissions::from_mode(0o000)).unwrap();
        let read = newest_receipt(&buffer);
        std::fs::set_permissions(&outbox, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read.is_err(), "{read:?}");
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

            let b = open(
                &buffer_at(&buffer),
                &deployment("app_b"),
                Some(&doc("pol_a", 1)),
            )
            .unwrap();

            assert!(buffer.join("outbox").exists());
            assert!(!dir_of(&buffer, &deployment("app_a")).exists());
            let held_for_no_one = vec![HeldEvents {
                deployment: None,
                dir: buffer.clone(),
                pending: 2,
            }];
            assert_eq!(held_events(&buffer, &b), held_for_no_one);
            // A standalone daemon keeps its own outbox, never appends to the one at the top,
            // and holds nothing for any deployment of its own.
            let standalone = open_standalone(&buffer).unwrap();
            receive(&standalone, &["standalone-0"], 0);
            assert_eq!(held_events(&buffer, &standalone), held_for_no_one);
            assert_eq!(held_events(&buffer, &b), held_for_no_one);
        }
    }

    /// A deployment's directory is used only once the directory that holds it says it is
    /// there: a power loss must not take it, and what was moved into it, away.
    #[test]
    fn a_directory_whose_entry_cannot_be_made_durable_is_not_used() {
        let tmp = tempfile::tempdir().unwrap();
        let buffer = tmp.path().join("buffer");
        std::fs::create_dir_all(buffer.join("deployments")).unwrap();
        crash::fail_syncs_of(Some(&buffer.join("deployments")));
        let opened = open(&buffer_at(&buffer), &deployment("app_a"), None);
        // The directory a failed start left is no more durable at the next.
        let again = open(&buffer_at(&buffer), &deployment("app_a"), None);
        crash::fail_syncs_of(None);
        assert!(opened.is_err(), "{opened:?}");
        assert!(again.is_err(), "{again:?}");
    }

    #[test]
    fn a_directory_that_names_another_deployment_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let buffer = tmp.path().join("buffer");
        let b = open(&buffer_at(&buffer), &deployment("app_b"), None).unwrap();
        save_private_json(&b.join("deployment.json"), &deployment("app_a")).unwrap();
        let err = open(&buffer_at(&buffer), &deployment("app_b"), None).unwrap_err();
        assert!(
            format!("{err:#}").contains("belongs to deployment"),
            "{err:#}"
        );
    }
}
