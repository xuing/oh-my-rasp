//! The policy installed in the control file, and the proof that this deployment installed it.
//!
//! The control file names no deployment, and a cloud agent identity proves nothing about it: a
//! daemon pointed at another deployment registers there whatever the file holds. So every
//! deployment keeps a record of what it wrote to the control file, `installed-policy.json` in its
//! own directory ([`crate::deployment`]), and a policy text in the file is this deployment's only
//! when its record explains it. The record is one of three states:
//!
//! - `absent`: nothing this deployment wrote is known to be in the file;
//! - `committed`: the file holds `installed`;
//! - `pending`: `to` was about to replace `from` (what the file held, when this deployment wrote
//!   that), and the file holds either.
//!
//! An install first finds what of the record the file holds now, records `pending` from that to
//! the new document, replaces the control file, and records `committed`. A crash, or a write
//! that fails, at any point leaves a record that explains the file, and the next start or install
//! reads it the same way: nothing is finished at start-up. A text the record does not explain
//! was not written by this deployment, and is reported as no policy.
//!
//! A record that cannot be read or trusted (its permissions, its contents, its size) explains
//! nothing, and the next install replaces it.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::control::{ControlNotDurable, Controller};
use crate::identity_store::{
    DocumentPolicy, PolicyDocument, PolicyRef, document_policy, save_private_json,
};
use crate::util;

/// One document this deployment wrote to the control file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Installation {
    /// The policy the document installs; none for one that assigns nothing (`status: empty`).
    policy: Option<PolicyRef>,
    /// SHA-256 of the policy text as it stands in the control file (the daemon may strip a
    /// secret from what the cloud sent, so the document pulled is not the one to hash).
    digest: String,
}

impl Installation {
    fn of(policy: Option<PolicyRef>, text: &str) -> Self {
        Self {
            policy,
            digest: util::sha256_hex(text.as_bytes()),
        }
    }
}

/// The contents of `installed-policy.json` (see the module documentation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Record {
    Absent,
    Committed {
        installed: Installation,
    },
    Pending {
        from: Option<Installation>,
        to: Installation,
    },
}

impl Record {
    /// What of this record `text`, the policy text in the control file, is.
    fn explains(&self, text: Option<&str>) -> Option<&Installation> {
        let digest = util::sha256_hex(text?.as_bytes());
        let candidates = match self {
            Self::Absent => [None, None],
            Self::Committed { installed } => [Some(installed), None],
            Self::Pending { from, to } => [Some(to), from.as_ref()],
        };
        candidates
            .into_iter()
            .flatten()
            .find(|installation| installation.digest == digest)
    }
}

/// More than any record the daemon writes; a bigger one is not its own.
const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// Where the record of the deployment whose state is in `dir` lives.
pub(crate) fn record_path(dir: &Path) -> PathBuf {
    dir.join("installed-policy.json")
}

/// The record at `path`; no file is `absent`, and a file the daemon cannot read or trust is an
/// error that says why.
fn load_record(path: &Path) -> Result<Record, String> {
    match util::read_trusted_file(path, MAX_RECORD_BYTES) {
        Ok(text) => serde_json::from_str(&text).map_err(|err| format!("not a record: {err}")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Record::Absent),
        Err(err) => Err(err.to_string()),
    }
}

/// Records the install a daemon from before installation records left, when its record does not
/// exist yet: such a daemon kept the installed policy in its agent identity, `named`, and that
/// vouches for the policy text in the control file when the document names that policy, or names
/// none (a control plane that predates `policy_id`) while the identity names one. Anything else
/// is left unexplained.
pub(crate) fn record_legacy_install(
    path: &Path,
    named: Option<PolicyRef>,
    control_policy: Option<&str>,
) -> Result<()> {
    if std::fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    let (Some(named), Some(text)) = (named, control_policy) else {
        return Ok(());
    };
    let vouched = match document_policy(text) {
        DocumentPolicy::Named(policy) => policy == named,
        DocumentPolicy::Unnamed => true,
        DocumentPolicy::Empty => false,
    };
    if vouched {
        let installed = Installation::of(Some(named), text);
        save_private_json(path, &Record::Committed { installed })?;
    }
    Ok(())
}

/// What the daemon knows about the policy installed in its control file: which one, and (for a
/// daemon with a cloud deployment) the record that proves this deployment installed it. One
/// handle is shared by the heartbeat task, which installs, and by everything that stamps or
/// reports the installed policy.
pub(crate) struct InstalledPolicy {
    /// `None` for a daemon without a cloud deployment: nothing to prove, nothing recorded.
    record_path: Option<PathBuf>,
    /// The record as last saved. Held for a whole install.
    record: Mutex<Record>,
    /// Held for writing from the moment an install may replace the control file until it says
    /// what the file holds, so that nothing is stamped with the policy the file no longer holds.
    current: RwLock<Option<PolicyRef>>,
    /// Whether the policy text in the control file at start-up may be acted on.
    vouched: bool,
}

impl InstalledPolicy {
    /// A daemon that runs standalone: it installs no cloud policy and trusts its control file.
    pub(crate) fn standalone() -> Self {
        Self {
            record_path: None,
            record: Mutex::new(Record::Absent),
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

    /// What the record at `record_path` says of `control_policy`, the policy text now in the
    /// control file.
    pub(crate) fn recover(record_path: PathBuf, control_policy: Option<&str>) -> Self {
        let record = load_record(&record_path).unwrap_or_else(|why| {
            tracing::warn!(
                path = %record_path.display(),
                %why,
                "the installed-policy record cannot be trusted: it vouches for nothing, and the \
                 next install replaces it"
            );
            Record::Absent
        });
        let explained = record.explains(control_policy).cloned();
        let vouched = control_policy.is_none() || explained.is_some();
        if !vouched {
            tracing::warn!(
                path = %record_path.display(),
                "the control file holds a policy this deployment did not install; it is left in \
                 place and reported as no policy until the control plane assigns one, and its \
                 decision-model settings are not restored"
            );
        }
        Self {
            record_path: Some(record_path),
            record: Mutex::new(record),
            current: RwLock::new(explained.and_then(|installation| installation.policy)),
            vouched,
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

    /// Installs `document`, which the control plane served for `assigned`, in `controller`'s
    /// file (see the module documentation). Returns whether the file changed. When the record
    /// cannot be written the file is left alone: a document this deployment could not prove it
    /// installed is not installed. A [`ControlNotDurable`] error means the file holds the
    /// document, which is installed, and the record still explains the file should the
    /// replacement not survive a power loss.
    pub(crate) fn install(
        &self,
        controller: &Controller,
        document: PolicyDocument,
        assigned: &PolicyRef,
    ) -> Result<bool> {
        let Some(record_path) = &self.record_path else {
            anyhow::bail!("a standalone daemon installs no cloud policy");
        };
        let policy = match document.policy {
            DocumentPolicy::Empty => None,
            DocumentPolicy::Named(named) => Some(named),
            DocumentPolicy::Unnamed => Some(assigned.clone()),
        };
        let assignment = policy
            .as_ref()
            .and_then(|p| p.id.as_ref().map(|id| format!("{id}@{}", p.version)));

        let mut record = self.record.lock().expect("installed policy record");
        if matches!(*record, Record::Pending { .. }) {
            // The replacement the record is pending on may still be undone by a power loss, and
            // the record is the evidence of what it replaced: the file must stand before that
            // evidence is given up.
            controller
                .settle()
                .context("syncing the control file's directory before installing")?;
        }
        let mut current = self.current.write().expect("installed policy lock");
        let from = record
            .explains(controller.snapshot().policy.as_deref())
            .cloned();
        let written = controller.set_policy_assigned_with(
            Some(document.text),
            assignment.as_deref(),
            |text| {
                let Some(text) = text else {
                    return Ok(());
                };
                let to = Installation::of(policy.clone(), text);
                if *record
                    == (Record::Committed {
                        installed: to.clone(),
                    })
                {
                    return Ok(());
                }
                let intent = Record::Pending { from, to };
                save_private_json(record_path, &intent)?;
                *record = intent;
                Ok(())
            },
        );
        let replaced = match &written {
            Ok(_) => true,
            Err(err) => err.is::<ControlNotDurable>(),
        };
        if !replaced {
            return written;
        }
        *current = policy.clone();
        drop(current);
        if written.is_ok() {
            let committed = match controller.snapshot().policy {
                Some(text) => Record::Committed {
                    installed: Installation::of(policy, &text),
                },
                None => Record::Absent,
            };
            if *record != committed {
                // Pending still explains the file, should this fail.
                match save_private_json(record_path, &committed) {
                    Ok(()) => *record = committed,
                    Err(err) => tracing::warn!(%err, "failed to record the installed policy"),
                }
            }
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::Mode;
    use crate::decision::DecisionBroker;
    use serde_json::json;
    use std::sync::Arc;

    fn doc(id: &str, version: i64) -> String {
        json!({ "policy_id": id, "version": version, "status": "active", "rules": [] }).to_string()
    }

    fn document(text: String) -> PolicyDocument {
        PolicyDocument::parse(text).expect("a JSON object")
    }

    fn named(id: &str, version: i64) -> PolicyRef {
        PolicyRef {
            id: Some(id.into()),
            version,
        }
    }

    fn installation(id: &str, version: i64) -> Installation {
        Installation::of(Some(named(id, version)), &doc(id, version))
    }

    #[test]
    fn a_record_explains_the_texts_it_names_and_nothing_else() {
        let (a, b, c) = (doc("a", 1), doc("b", 2), doc("c", 3));
        let committed = Record::Committed {
            installed: installation("a", 1),
        };
        let pending = Record::Pending {
            from: Some(installation("a", 1)),
            to: installation("b", 2),
        };
        let first = Record::Pending {
            from: None,
            to: installation("b", 2),
        };
        let explained = |record: &Record, text: &str| {
            record
                .explains(Some(text))
                .and_then(|installation| installation.policy.clone())
        };

        assert_eq!(Record::Absent.explains(Some(&a)), None);
        assert_eq!(explained(&committed, &a), Some(named("a", 1)));
        assert_eq!(committed.explains(Some(&b)), None);
        assert_eq!(explained(&pending, &a), Some(named("a", 1)));
        assert_eq!(explained(&pending, &b), Some(named("b", 2)));
        assert_eq!(pending.explains(Some(&c)), None);
        assert_eq!(first.explains(Some(&a)), None);
        assert_eq!(committed.explains(None), None);
        // A document that assigns nothing is explained like any other text.
        let empty = r#"{"status":"empty"}"#;
        let withdrawn = Record::Committed {
            installed: Installation::of(None, empty),
        };
        assert!(withdrawn.explains(Some(empty)).is_some());
        assert!(Record::Absent.explains(Some(empty)).is_none());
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

        fn record_path(&self) -> PathBuf {
            record_path(self.dir.path())
        }

        fn record(&self) -> Record {
            load_record(&self.record_path()).unwrap()
        }

        fn controller(&self) -> Controller {
            Controller::load_or_init(&self.dir.path().join("control.json"), Mode::Monitor).unwrap()
        }

        /// A daemon process starting on what is on disk.
        fn start(&self, controller: &Controller) -> InstalledPolicy {
            InstalledPolicy::recover(self.record_path(), controller.snapshot().policy.as_deref())
        }
    }

    #[test]
    fn a_policy_is_installed_by_recording_it_first_and_committing_it_after() {
        let daemon = Daemon::new();
        let controller = daemon.controller();
        let installed = daemon.start(&controller);
        installed
            .install(&controller, document(doc("a", 1)), &named("a", 1))
            .unwrap();
        assert_eq!(
            daemon.record(),
            Record::Committed {
                installed: installation("a", 1)
            }
        );

        let seen = Arc::new(Mutex::new(None));
        let (path, record) = (daemon.record_path(), seen.clone());
        crate::util::crash::after_rename(Some(move |renamed: &Path| {
            if renamed.ends_with("control.json") {
                *record.lock().unwrap() = Some(load_record(&path).unwrap());
            }
        }));
        installed
            .install(&controller, document(doc("b", 2)), &named("b", 2))
            .unwrap();
        crate::util::crash::after_rename(None::<fn(&Path)>);

        assert_eq!(
            seen.lock().unwrap().take(),
            Some(Record::Pending {
                from: Some(installation("a", 1)),
                to: installation("b", 2),
            }),
            "the record names both documents while the file is replaced"
        );
        assert_eq!(installed.current(), Some(named("b", 2)));
        assert_eq!(
            daemon.record(),
            Record::Committed {
                installed: installation("b", 2)
            }
        );

        // The same document pulled again changes nothing on disk.
        let before = std::fs::read(daemon.record_path()).unwrap();
        let changed = installed
            .install(&controller, document(doc("b", 2)), &named("b", 2))
            .unwrap();
        assert!(!changed);
        assert_eq!(std::fs::read(daemon.record_path()).unwrap(), before);
        assert_eq!(
            daemon.start(&daemon.controller()).current(),
            Some(named("b", 2))
        );
    }

    /// The control file holds the policy the cloud serves, but is larger than the agents read:
    /// they ignore it. Serving that policy again does not install it, as nothing the agents read
    /// holds it; it is installed once a file they read does.
    #[test]
    fn a_policy_in_a_file_the_agents_ignore_is_not_installed_by_serving_it_again() {
        let daemon = Daemon::new();
        let big = json!({
            "policy_id": "a", "version": 1, "status": "active", "rules": [],
            "pad": "x".repeat(crate::control::MAX_CONTROL_BYTES),
        })
        .to_string();
        let file = json!({ "mode": "monitor", "policy": big, "revision": 1 }).to_string();
        crate::util::atomic_write_file(
            &daemon.dir.path().join("control.json"),
            file.as_bytes(),
            0o600,
        )
        .unwrap();
        let controller = daemon.controller();
        let installed = daemon.start(&controller);

        let served = installed.install(&controller, document(big), &named("a", 1));

        assert!(served.is_err(), "{served:?}");
        assert_eq!(installed.current(), None);
        assert_eq!(daemon.record(), Record::Absent);
    }

    #[test]
    fn a_policy_that_cannot_be_recorded_is_not_installed() {
        let daemon = Daemon::new();
        let controller = daemon.controller();
        let installed = daemon.start(&controller);
        installed
            .install(&controller, document(doc("a", 1)), &named("a", 1))
            .unwrap();
        let before = std::fs::read_to_string(daemon.dir.path().join("control.json")).unwrap();

        // The record cannot be replaced: a directory stands where it lives.
        std::fs::remove_file(daemon.record_path()).unwrap();
        std::fs::create_dir(daemon.record_path()).unwrap();
        let err = installed
            .install(&controller, document(doc("b", 2)), &named("b", 2))
            .unwrap_err();
        assert!(!err.is::<crate::control::ControlTooLarge>(), "{err}");

        assert_eq!(installed.current(), Some(named("a", 1)));
        assert_eq!(controller.snapshot().policy, Some(doc("a", 1)));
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
        let installed = daemon.start(&controller);
        // The cloud's upstream secret never reaches the file, so the text pulled is not the
        // text stored.
        let pulled = json!({
            "policy_id": "pol_dm",
            "version": 2,
            "config": { "decision_model": { "enabled": true, "provider": "jev", "api_key": "s3cret" } },
        })
        .to_string();
        installed
            .install(&controller, document(pulled.clone()), &named("pol_dm", 2))
            .unwrap();
        let stored = controller.snapshot().policy.unwrap();
        assert_ne!(stored, pulled);
        assert!(!stored.contains("s3cret"));

        let restarted = daemon.start(&daemon.controller());
        assert_eq!(restarted.current(), Some(named("pol_dm", 2)));
    }

    /// An empty document's settings, like any policy's, are acted on only where its record is.
    #[test]
    fn a_document_that_assigns_nothing_is_vouched_for_only_by_the_record_that_wrote_it() {
        let daemon = Daemon::new();
        let controller = daemon.controller();
        let empty =
            json!({ "status": "empty", "config": { "decision_model": { "enabled": true } } })
                .to_string();
        let installed = daemon.start(&controller);
        installed
            .install(&controller, document(empty.clone()), &PolicyRef::default())
            .unwrap();
        assert_eq!(installed.current(), None);

        let restarted = daemon.start(&daemon.controller());
        assert_eq!(restarted.vouched(Some(&empty)), Some(empty.as_str()));
        let elsewhere = InstalledPolicy::recover(
            record_path(&daemon.dir.path().join("elsewhere")),
            Some(&empty),
        );
        assert_eq!(elsewhere.vouched(Some(&empty)), None);
    }

    #[test]
    fn a_legacy_install_is_recorded_only_for_the_policy_its_identity_names() {
        let daemon = Daemon::new();
        let path = daemon.record_path();
        let unnamed = json!({ "rules": [] }).to_string();
        let cases = [
            (Some(named("a", 1)), doc("a", 1), true),
            (Some(named("a", 1)), doc("a", 2), false),
            (Some(named("a", 1)), unnamed.clone(), true),
            (None, doc("a", 1), false),
            (None, unnamed, false),
            (Some(named("a", 1)), r#"{"status":"empty"}"#.into(), false),
        ];
        for (identity_names, text, recorded) in cases {
            let _ = std::fs::remove_file(&path);
            record_legacy_install(&path, identity_names.clone(), Some(&text)).unwrap();
            let explained = InstalledPolicy::recover(path.clone(), Some(&text)).current();
            assert_eq!(
                explained.is_some(),
                recorded,
                "{identity_names:?} for {text}"
            );
        }
        // A record that exists is never replaced by the identity's word.
        save_private_json(&path, &Record::Absent).unwrap();
        record_legacy_install(&path, Some(named("a", 1)), Some(&doc("a", 1))).unwrap();
        assert_eq!(load_record(&path).unwrap(), Record::Absent);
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
                    document(doc("p", 1)),
                    &PolicyRef::default()
                )
                .is_err()
        );
    }
}
