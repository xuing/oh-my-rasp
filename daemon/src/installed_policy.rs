//! The policy installed in the control file, and the proof that this deployment installed it.
//!
//! The control file names no deployment, and a cloud agent identity proves nothing about it: a
//! daemon pointed at another deployment registers there whatever `control.json` holds. So the
//! daemon keeps its own record, `<buffer_dir>/installed-policy.json`, written around every
//! install:
//!
//! 1. `pending` is set to what is about to be written (deployment, policy, digest of the exact
//!    policy text) while `installed` still describes the document in the file;
//! 2. the control file is replaced;
//! 3. `installed` becomes the new document and `pending` is cleared.
//!
//! A crash after any of the three leaves a record that explains the control file: it matches
//! `installed` (steps 1 and 3), or `pending` (after 2, before 3: the install happened and is
//! promoted at the next start). A policy text no record matches was not installed by this
//! deployment, whoever else registered since, and is reported as no policy.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::control::Controller;
use crate::identity_store::{
    Deployment, DocumentPolicy, PersistedIdentity, PolicyRef, document_policy,
    load_persisted_identity, save_private_json,
};
use crate::util;

/// One document written to the control file by one deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Installation {
    deployment: Deployment,
    policy: PolicyRef,
    /// SHA-256 of the policy text as it stands in the control file (the daemon may strip a
    /// secret from what the cloud sent, so the document pulled is not the one to hash).
    digest: String,
}

impl Installation {
    fn vouches_for(&self, deployment: &Deployment, text: &str) -> bool {
        self.deployment == *deployment && self.digest == util::sha256_hex(text.as_bytes())
    }
}

/// The contents of `installed-policy.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Ledger {
    installed: Option<Installation>,
    pending: Option<Installation>,
}

/// More than any record the daemon writes; a bigger one is not its own.
const MAX_LEDGER_BYTES: u64 = 64 * 1024;

fn load_ledger(path: &Path) -> Ledger {
    util::read_trusted_file(path, MAX_LEDGER_BYTES)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// What a start finds in the control file.
struct Recovered {
    /// The policy this deployment installed in it.
    current: Option<PolicyRef>,
    /// The record said `pending` and the file holds it: the install completed.
    promote: bool,
    /// The file holds no policy that a deployment other than this one may have installed.
    vouched: bool,
}

/// The policy installed in the control file when the daemon starts. `control_policy` is the
/// document in the file (none when it holds none), `has_control_file` whether the daemon
/// manages one at all.
///
/// A document that carries a policy is this deployment's when the record says this deployment
/// installed that very text. Daemons before the record kept the installed policy in the agent
/// identity file instead, which is read only while no record exists, only when it is valid for
/// this deployment, and only for the policy it names.
fn recover(
    ledger: &Ledger,
    control_policy: Option<&str>,
    has_control_file: bool,
    saved: Option<&PersistedIdentity>,
    deployment: &Deployment,
) -> Recovered {
    let from_identity = |saved: &PersistedIdentity| {
        (saved.installed_policy_id.is_some() || saved.installed_policy_version > 0).then(|| {
            PolicyRef {
                id: saved.installed_policy_id.clone(),
                version: saved.installed_policy_version,
            }
        })
    };
    let nothing_to_vouch = |current| Recovered {
        current,
        promote: false,
        vouched: true,
    };
    if !has_control_file {
        return nothing_to_vouch(saved.and_then(from_identity));
    }
    let Some(text) = control_policy else {
        return nothing_to_vouch(None);
    };
    let document = document_policy(text);
    if document == DocumentPolicy::Empty {
        return nothing_to_vouch(None);
    }
    let by_record = |entry: &Option<Installation>| {
        entry
            .as_ref()
            .filter(|e| e.vouches_for(deployment, text))
            .map(|e| e.policy.clone())
    };
    let (current, promote) = match (by_record(&ledger.installed), by_record(&ledger.pending)) {
        (Some(policy), _) => (Some(policy), false),
        (None, Some(policy)) => (Some(policy), true),
        (None, None) if *ledger == Ledger::default() => {
            let legacy = saved.and_then(|saved| match &document {
                DocumentPolicy::Named(named) => {
                    from_identity(saved).filter(|installed| installed == named)
                }
                _ => from_identity(saved),
            });
            (legacy, false)
        }
        (None, None) => (None, false),
    };
    Recovered {
        vouched: current.is_some(),
        current,
        promote,
    }
}

/// What the daemon knows about the policy installed in its control file: which one, and (for a
/// daemon with a cloud deployment) the record that proves this deployment installed it. One
/// handle is shared by the heartbeat task, which installs, and by everything that stamps or
/// reports the installed policy.
pub(crate) struct InstalledPolicy {
    /// `None` for a daemon without a cloud deployment: nothing to prove, nothing recorded.
    managed: Option<Managed>,
    /// The record as last saved. Held for a whole install, which writes files; readers of
    /// [`InstalledPolicy::current`] never wait on it.
    ledger: Mutex<Ledger>,
    current: RwLock<Option<PolicyRef>>,
    /// Whether the policy text in the control file at start-up may be acted on.
    vouched: bool,
}

struct Managed {
    deployment: Deployment,
    ledger_path: PathBuf,
}

impl InstalledPolicy {
    /// A daemon that runs standalone: it installs no cloud policy and trusts its control file.
    pub(crate) fn standalone() -> Self {
        Self {
            managed: None,
            ledger: Mutex::new(Ledger::default()),
            current: RwLock::new(None),
            vouched: true,
        }
    }

    /// A standalone handle that says `policy` is installed, for the tests of what stamps it.
    #[cfg(test)]
    pub(crate) fn standalone_under(policy: PolicyRef) -> Self {
        let handle = Self::standalone();
        *handle.current.write().expect("installed policy lock") = Some(policy);
        handle
    }

    /// Reads what an earlier run left: the record next to `identity_path` and the agent identity
    /// at it, set against the policy text now in the control file. A start that finds the
    /// install of the last run complete in the control file but not in the record finishes the
    /// record.
    pub(crate) fn recover(
        identity_path: &Path,
        deployment: Deployment,
        control_policy: Option<&str>,
        has_control_file: bool,
    ) -> Self {
        let ledger_path = ledger_path(identity_path);
        let mut ledger = load_ledger(&ledger_path);
        let saved = load_persisted_identity(
            identity_path,
            &deployment.backend_url,
            &deployment.app_id,
            &deployment.environment_id,
        );
        let found = recover(
            &ledger,
            control_policy,
            has_control_file,
            saved.as_ref(),
            &deployment,
        );
        if !found.vouched {
            tracing::warn!(
                path = %ledger_path.display(),
                app_id = %deployment.app_id,
                environment_id = %deployment.environment_id,
                "the control file holds a policy this deployment did not install; it is left in \
                 place and reported as no policy until the control plane assigns one, and its \
                 decision-model settings are not restored"
            );
        }
        if found.promote {
            let promoted = Ledger {
                installed: ledger.pending.clone(),
                pending: None,
            };
            // The next start can do without this: it finds the same pending record again.
            match save_private_json(&ledger_path, &promoted) {
                Ok(()) => ledger = promoted,
                Err(err) => tracing::warn!(%err, "failed to record the installed policy"),
            }
        }
        Self {
            managed: Some(Managed {
                deployment,
                ledger_path,
            }),
            ledger: Mutex::new(ledger),
            current: RwLock::new(found.current),
            vouched: found.vouched,
        }
    }

    /// The policy installed in the control file: what the daemon reports upstream and stamps on
    /// the events it receives.
    pub(crate) fn current(&self) -> Option<PolicyRef> {
        self.current.read().expect("installed policy lock").clone()
    }

    /// The policy text the control file held at start-up, when it is safe to act on it: the
    /// daemon is standalone, the file holds no policy, or this deployment installed it. A
    /// policy another deployment installed carries that deployment's settings, such as the
    /// decision-model overlay, and must not shape this one.
    pub(crate) fn vouched<'a>(&self, control_policy: Option<&'a str>) -> Option<&'a str> {
        control_policy.filter(|_| self.vouched)
    }

    /// Installs `policy`, the document the control plane served for `assigned` (none: nothing
    /// assigned), in `controller`'s file, as one transaction (see the module documentation).
    /// Returns whether the file changed. When the record cannot be written the file is left
    /// alone: a document this deployment cannot prove it installed is not installed.
    pub(crate) fn install(
        &self,
        controller: &Controller,
        policy: Option<String>,
        assigned: &PolicyRef,
    ) -> Result<bool> {
        let Some(managed) = &self.managed else {
            anyhow::bail!("a standalone daemon installs no cloud policy");
        };
        let policy_ref = match policy.as_deref().map(document_policy) {
            None | Some(DocumentPolicy::Empty) => None,
            Some(DocumentPolicy::Named(named)) => Some(named),
            Some(DocumentPolicy::Unnamed) => Some(assigned.clone()),
        };
        let assignment = policy_ref
            .as_ref()
            .and_then(|p| p.id.as_ref().map(|id| format!("{id}@{}", p.version)));
        let installation = |policy: &PolicyRef, text: &str| Installation {
            deployment: managed.deployment.clone(),
            policy: policy.clone(),
            digest: util::sha256_hex(text.as_bytes()),
        };
        let save = |ledger: &Ledger| save_private_json(&managed.ledger_path, ledger);

        let mut ledger = self.ledger.lock().expect("installed policy ledger");
        let changed =
            controller.set_policy_assigned_with(policy, assignment.as_deref(), |stored| {
                let (Some(policy), Some(text)) = (&policy_ref, stored) else {
                    return Ok(());
                };
                let target = installation(policy, text);
                if ledger.installed.as_ref() == Some(&target) {
                    return Ok(());
                }
                let intent = Ledger {
                    installed: ledger.installed.clone(),
                    pending: Some(target),
                };
                save(&intent)?;
                *ledger = intent;
                Ok(())
            })?;

        // The file holds the policy from here on, whatever becomes of the record.
        *self.current.write().expect("installed policy lock") = policy_ref.clone();
        let stored = controller.snapshot().policy;
        let committed = Ledger {
            installed: policy_ref
                .as_ref()
                .zip(stored.as_deref())
                .map(|(policy, text)| installation(policy, text)),
            pending: None,
        };
        if committed != *ledger {
            // A failure leaves `pending` on disk, and the next start finishes the record.
            match save(&committed) {
                Ok(()) => *ledger = committed,
                Err(err) => tracing::warn!(%err, "failed to record the installed policy"),
            }
        }
        Ok(changed)
    }
}

fn ledger_path(identity_path: &Path) -> PathBuf {
    identity_path.with_file_name("installed-policy.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::Mode;
    use crate::decision::DecisionBroker;
    use serde_json::json;
    use std::sync::Arc;

    fn deployment(app: &str, env: &str) -> Deployment {
        Deployment {
            backend_url: "http://cp".into(),
            app_id: app.into(),
            environment_id: env.into(),
        }
    }

    fn here() -> Deployment {
        deployment("app", "env")
    }

    fn doc(id: &str, version: i64) -> String {
        json!({ "policy_id": id, "version": version, "rules": [] }).to_string()
    }

    fn named(id: &str, version: i64) -> PolicyRef {
        PolicyRef {
            id: Some(id.into()),
            version,
        }
    }

    fn entry(d: Deployment, policy: PolicyRef, text: &str) -> Installation {
        Installation {
            deployment: d,
            policy,
            digest: util::sha256_hex(text.as_bytes()),
        }
    }

    fn ledger(installed: Option<Installation>, pending: Option<Installation>) -> Ledger {
        Ledger { installed, pending }
    }

    fn identity(installed: Option<(&str, i64)>) -> PersistedIdentity {
        PersistedIdentity {
            agent_id: "ag_1".into(),
            backend_url: "http://cp".into(),
            app_id: "app".into(),
            environment_id: "env".into(),
            installed_policy_id: installed.map(|(id, _)| id.into()),
            installed_policy_version: installed.map_or(0, |(_, version)| version),
        }
    }

    fn start(ledger: &Ledger, text: Option<&str>, saved: Option<&PersistedIdentity>) -> Recovered {
        recover(ledger, text, true, saved, &here())
    }

    #[test]
    fn a_document_is_this_deployments_when_the_record_says_it_installed_that_text() {
        let text = doc("pol_a", 4);
        let a4 = named("pol_a", 4);
        let ours = entry(here(), a4.clone(), &text);

        let found = start(&ledger(Some(ours.clone()), None), Some(&text), None);
        assert_eq!(
            (found.current, found.promote, found.vouched),
            (Some(a4.clone()), false, true)
        );

        // The install was written to the file, then the process died before the commit.
        let found = start(&ledger(None, Some(ours.clone())), Some(&text), None);
        assert_eq!((found.current, found.promote), (Some(a4.clone()), true));

        // Nothing is installed in the file's name: no record, no identity.
        let found = start(&Ledger::default(), Some(&text), None);
        assert_eq!((found.current, found.vouched), (None, false));

        // Another deployment's record, in each of its three parts.
        for other in [
            deployment("other", "env"),
            deployment("app", "prod"),
            Deployment {
                backend_url: "http://elsewhere".into(),
                ..here()
            },
        ] {
            let theirs = entry(other, a4.clone(), &text);
            let found = start(&ledger(Some(theirs), None), Some(&text), None);
            assert_eq!(found.current, None);
        }

        // The same id and version, but not the text this deployment installed.
        let edited = json!({ "policy_id": "pol_a", "version": 4, "rules": [{"x": 1}] }).to_string();
        let found = start(&ledger(Some(ours), None), Some(&edited), None);
        assert_eq!((found.current, found.vouched), (None, false));
    }

    #[test]
    fn a_saved_agent_identity_vouches_for_nothing_once_a_record_exists() {
        let text = doc("pol_a", 4);
        let saved = identity(Some(("pol_a", 4)));
        // The record belongs to another deployment's install.
        let theirs = entry(deployment("other", "env"), named("pol_a", 4), &text);
        let found = start(&ledger(Some(theirs), None), Some(&text), Some(&saved));
        assert_eq!(found.current, None);

        // A registration of this deployment leaves an identity that names no policy.
        let fresh = identity(None);
        let found = start(&Ledger::default(), Some(&text), Some(&fresh));
        assert_eq!(found.current, None);
    }

    #[test]
    fn a_daemon_upgraded_from_the_identity_file_keeps_its_policy_until_it_has_a_record() {
        let a4 = named("pol_a", 4);
        let text = doc("pol_a", 4);
        let found = start(
            &Ledger::default(),
            Some(&text),
            Some(&identity(Some(("pol_a", 4)))),
        );
        assert_eq!(found.current, Some(a4));
        // It names a different policy than the document does.
        let found = start(
            &Ledger::default(),
            Some(&text),
            Some(&identity(Some(("pol_old", 1)))),
        );
        assert_eq!(found.current, None);
        // A document without a name is only as good as the identity.
        let unnamed = r#"{"version":7}"#;
        let found = start(
            &Ledger::default(),
            Some(unnamed),
            Some(&identity(Some(("pol_old", 1)))),
        );
        assert_eq!(found.current, Some(named("pol_old", 1)));
        let found = start(&Ledger::default(), Some(unnamed), None);
        assert_eq!(found.current, None);
    }

    #[test]
    fn what_needs_no_voucher_is_trusted() {
        let saved = identity(Some(("pol_a", 4)));
        // No control file to manage: the identity's policy stands, as it always did.
        let found = recover(&Ledger::default(), None, false, Some(&saved), &here());
        assert_eq!(
            (found.current, found.vouched),
            (Some(named("pol_a", 4)), true)
        );
        // No policy in the file, or a document saying nothing is assigned.
        let found = start(&Ledger::default(), None, Some(&saved));
        assert_eq!((found.current, found.vouched), (None, true));
        let empty = json!({ "version": 0, "status": "empty" }).to_string();
        let found = start(&Ledger::default(), Some(&empty), Some(&saved));
        assert_eq!((found.current, found.vouched), (None, true));
    }

    struct Daemon {
        dir: tempfile::TempDir,
    }

    impl Daemon {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
            }
        }

        fn identity_path(&self) -> PathBuf {
            self.dir.path().join("agent-identity.json")
        }

        fn controller(&self) -> Controller {
            Controller::load_or_init(&self.dir.path().join("control.json"), Mode::Monitor).unwrap()
        }

        /// A daemon process of `deployment` starting on what is on disk.
        fn start(&self, deployment: Deployment, controller: &Controller) -> InstalledPolicy {
            InstalledPolicy::recover(
                &self.identity_path(),
                deployment,
                controller.snapshot().policy.as_deref(),
                true,
            )
        }
    }

    #[test]
    fn a_policy_is_installed_by_recording_it_first_and_committing_it_after() {
        let daemon = Daemon::new();
        let controller = daemon.controller();
        let installed = daemon.start(here(), &controller);
        let a4 = named("pol_a", 4);
        let text = doc("pol_a", 4);

        installed
            .install(&controller, Some(text.clone()), &a4)
            .unwrap();
        assert_eq!(installed.current(), Some(a4.clone()));
        let record = load_ledger(&ledger_path(&daemon.identity_path()));
        assert_eq!(record, ledger(Some(entry(here(), a4.clone(), &text)), None));

        // A restart in this deployment reads it; one in another does not.
        let controller = daemon.controller();
        assert_eq!(daemon.start(here(), &controller).current(), Some(a4));
        let elsewhere = daemon.start(deployment("other", "env"), &controller);
        assert_eq!(elsewhere.current(), None);
        assert_eq!(
            elsewhere.vouched(controller.snapshot().policy.as_deref()),
            None
        );

        // The same document pulled again changes nothing on disk.
        let before = std::fs::read(ledger_path(&daemon.identity_path())).unwrap();
        let changed = installed
            .install(&controller, Some(text), &named("pol_a", 4))
            .unwrap();
        assert!(!changed);
        assert_eq!(
            std::fs::read(ledger_path(&daemon.identity_path())).unwrap(),
            before
        );

        // Withdrawing the policy empties the record with the file.
        installed
            .install(&controller, None, &PolicyRef::default())
            .unwrap();
        assert_eq!(installed.current(), None);
        assert_eq!(
            load_ledger(&ledger_path(&daemon.identity_path())),
            Ledger::default()
        );
    }

    #[test]
    fn a_policy_that_cannot_be_recorded_is_not_installed() {
        let daemon = Daemon::new();
        let controller = daemon.controller();
        let installed = daemon.start(here(), &controller);
        installed
            .install(&controller, Some(doc("pol_a", 1)), &named("pol_a", 1))
            .unwrap();
        let before = std::fs::read_to_string(daemon.dir.path().join("control.json")).unwrap();

        // The record cannot be replaced: a directory stands where it lives.
        let path = ledger_path(&daemon.identity_path());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let err = installed
            .install(&controller, Some(doc("pol_b", 2)), &named("pol_b", 2))
            .unwrap_err();
        assert!(
            err.downcast_ref::<crate::control::ControlTooLarge>()
                .is_none()
        );

        assert_eq!(installed.current(), Some(named("pol_a", 1)));
        assert_eq!(controller.snapshot().policy, Some(doc("pol_a", 1)));
        assert_eq!(
            std::fs::read_to_string(daemon.dir.path().join("control.json")).unwrap(),
            before
        );
    }

    #[test]
    fn a_policy_the_broker_rewrites_is_recognised_by_the_text_in_the_file() {
        let daemon = Daemon::new();
        let controller = daemon.controller();
        controller.attach_decision_broker(Arc::new(DecisionBroker::disabled()));
        let installed = daemon.start(here(), &controller);
        // The cloud's upstream secret never reaches the file, so the text pulled is not the
        // text stored.
        let pulled = json!({
            "policy_id": "pol_dm",
            "version": 2,
            "config": { "decision_model": { "enabled": true, "provider": "jev", "api_key": "s3cret" } },
        })
        .to_string();
        installed
            .install(&controller, Some(pulled.clone()), &named("pol_dm", 2))
            .unwrap();
        let stored = controller.snapshot().policy.unwrap();
        assert_ne!(stored, pulled);
        assert!(!stored.contains("s3cret"));

        let controller = daemon.controller();
        let restarted = daemon.start(here(), &controller);
        assert_eq!(restarted.current(), Some(named("pol_dm", 2)));
    }

    #[test]
    fn a_pending_record_is_finished_by_the_next_start() {
        let daemon = Daemon::new();
        let controller = daemon.controller();
        let text = doc("pol_a", 4);
        let a4 = named("pol_a", 4);
        // The state a crash leaves between the replacement and the commit.
        controller.set_policy(Some(text.clone())).unwrap();
        save_private_json(
            &ledger_path(&daemon.identity_path()),
            &ledger(None, Some(entry(here(), a4.clone(), &text))),
        )
        .unwrap();

        let installed = daemon.start(here(), &controller);
        assert_eq!(installed.current(), Some(a4.clone()));
        assert_eq!(
            load_ledger(&ledger_path(&daemon.identity_path())),
            ledger(Some(entry(here(), a4, &text)), None)
        );
    }

    #[test]
    fn a_standalone_daemon_trusts_its_file_and_installs_nothing() {
        let installed = InstalledPolicy::standalone();
        assert_eq!(installed.vouched(Some("{}")), Some("{}"));
        assert_eq!(installed.current(), None);
        let daemon = Daemon::new();
        assert!(
            installed
                .install(
                    &daemon.controller(),
                    Some(doc("p", 1)),
                    &PolicyRef::default()
                )
                .is_err()
        );
    }
}
