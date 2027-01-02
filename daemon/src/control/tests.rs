use super::*;

fn seed(path: &Path, bytes: impl AsRef<[u8]>) {
    crate::util::atomic_write_file(path, bytes.as_ref(), 0o600).unwrap();
}

#[test]
fn mode_round_trips() {
    for m in [Mode::Off, Mode::Monitor, Mode::Block] {
        assert_eq!(Mode::parse(m.as_str()), Some(m));
    }
    assert_eq!(Mode::parse("RECORD"), Some(Mode::Monitor));
    assert_eq!(Mode::parse("nonsense"), None);
}

#[test]
fn persists_and_bumps_revision() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    assert!(path.exists());
    let before = ctrl.snapshot();
    assert_eq!(before.mode, Mode::Monitor);

    let mut toggles = BTreeMap::new();
    toggles.insert("sqli".to_string(), false);
    let after = ctrl.update(Some(Mode::Block), Some(toggles)).unwrap();
    assert_eq!(after.mode, Mode::Block);
    assert_eq!(after.algorithms.get("sqli"), Some(&false));
    assert_eq!(after.revision, before.revision + 1);

    // A fresh controller reads the persisted file back.
    let reloaded = Controller::load_or_init(&path, Mode::Off).unwrap();
    assert_eq!(reloaded.snapshot().mode, Mode::Block);
}

#[test]
fn policy_passthrough_is_preserved_and_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();

    assert!(ctrl.set_policy(Some("{\"version\":4}".into())).unwrap());
    assert!(
        !ctrl.set_policy(Some("{\"version\":4}".into())).unwrap(),
        "unchanged → no-op"
    );
    let rev = ctrl.snapshot().revision;

    // A console mode change must keep the policy intact.
    ctrl.update(Some(Mode::Block), None).unwrap();
    let snap = ctrl.snapshot();
    assert_eq!(snap.policy.as_deref(), Some("{\"version\":4}"));
    assert_eq!(snap.mode, Mode::Block);
    assert!(snap.revision > rev);

    // Persisted file round-trips the policy.
    let reloaded = Controller::load_or_init(&path, Mode::Off).unwrap();
    assert_eq!(
        reloaded.snapshot().policy.as_deref(),
        Some("{\"version\":4}")
    );
}

#[cfg(unix)]
#[test]
fn control_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    // Freshly written on load.
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // Still owner-only after a subsequent rewrite via the temp+rename path.
    ctrl.update(Some(Mode::Block), None).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// A document whose serialized form is exactly `bytes` long. The policy text is plain, so
/// each byte of it is one byte of the file.
fn state_of_size(bytes: usize) -> ControlState {
    let mut state = ControlState {
        mode: Mode::Monitor,
        outside_request: None,
        algorithms: BTreeMap::new(),
        policy: Some(String::new()),
        decision_model: None,
        custom_rules: Vec::new(),
        revision: 2,
        updated_at: "2026-01-01T00:00:00Z".into(),
    };
    let empty = serde_json::to_string_pretty(&state).unwrap().len();
    state.policy = Some("a".repeat(bytes - empty));
    assert_eq!(serde_json::to_string_pretty(&state).unwrap().len(), bytes);
    state
}

#[test]
fn the_document_may_be_exactly_the_limit_and_not_a_byte_more() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();

    let write = |state| ctrl.commit(&mut ctrl.snapshot(), state, "policy", None, |_| Ok(()));
    write(state_of_size(MAX_CONTROL_BYTES)).expect("a document of exactly the limit is written");
    assert_eq!(
        std::fs::metadata(&path).unwrap().len() as usize,
        MAX_CONTROL_BYTES
    );
    let file = std::fs::read(&path).unwrap();

    let err = write(state_of_size(MAX_CONTROL_BYTES + 1)).unwrap_err();
    let refusal = err
        .downcast_ref::<ControlTooLarge>()
        .expect("a ControlTooLarge");
    assert_eq!(refusal.size_bytes, MAX_CONTROL_BYTES + 1);
    assert_eq!(refusal.limit_bytes, MAX_CONTROL_BYTES);
    assert_eq!(std::fs::read(&path).unwrap(), file, "the file is untouched");
}

#[test]
fn a_policy_that_makes_the_document_too_large_is_refused_and_the_previous_document_stays() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    assert!(ctrl.set_policy(Some("{\"version\":1}".into())).unwrap());
    let file = std::fs::read(&path).unwrap();
    let before = ctrl.snapshot();
    assert!(ctrl.status().write_refused.is_none());

    let err = ctrl
        .set_policy(Some("a".repeat(MAX_CONTROL_BYTES)))
        .unwrap_err();
    let refusal = err
        .downcast_ref::<ControlTooLarge>()
        .expect("a ControlTooLarge");
    assert!(refusal.size_bytes > MAX_CONTROL_BYTES);
    assert_eq!(refusal.limit_bytes, MAX_CONTROL_BYTES);
    assert!(
        err.to_string().contains(&refusal.size_bytes.to_string())
            && err.to_string().contains("1048576"),
        "the error names the size and the limit: {err}"
    );
    // Nothing changed: the file, the state in memory and the revision.
    assert_eq!(std::fs::read(&path).unwrap(), file);
    let after = ctrl.snapshot();
    assert_eq!(after.policy, before.policy);
    assert_eq!(after.revision, before.revision);
    let status = ctrl
        .status()
        .policy_refused
        .expect("the refusal is reported");
    assert_eq!(
        (status.change, status.size_bytes, status.limit_bytes),
        ("policy", refusal.size_bytes, MAX_CONTROL_BYTES)
    );

    // A policy that installs ends the report.
    assert!(ctrl.set_policy(Some("{\"version\":2}".into())).unwrap());
    assert_eq!(ctrl.status(), ControlStatus::default());
}

#[test]
fn a_console_update_that_would_make_the_document_too_large_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    // A policy that fits (with room for any timestamp), leaving no room for a long switch name.
    let policy = state_of_size(MAX_CONTROL_BYTES - 100).policy;
    assert!(ctrl.set_policy(policy).unwrap());
    let file = std::fs::read(&path).unwrap();
    let revision = ctrl.snapshot().revision;

    let mut toggles = BTreeMap::new();
    toggles.insert("s".repeat(300), false);
    let err = ctrl.update(Some(Mode::Block), Some(toggles)).unwrap_err();
    assert!(err.downcast_ref::<ControlTooLarge>().is_some(), "{err}");
    assert_eq!(std::fs::read(&path).unwrap(), file);
    assert_eq!(ctrl.snapshot().mode, Mode::Monitor);
    assert!(ctrl.snapshot().algorithms.is_empty());
    assert_eq!(ctrl.snapshot().revision, revision);
    assert_eq!(ctrl.status().write_refused.unwrap().change, "update");
}

#[test]
fn a_file_found_larger_than_the_agents_read_is_kept_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let big = format!(
        "{{\"mode\":\"block\",\"policy\":\"{}\",\"revision\":4}}",
        "a".repeat(MAX_CONTROL_BYTES)
    );
    seed(&path, &big);

    let ctrl = Controller::load_or_init(&path, Mode::Monitor).expect("the daemon still starts");

    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        big,
        "the file is not rewritten"
    );
    assert_eq!(ctrl.snapshot().mode, Mode::Block);
    assert_eq!(ctrl.status().write_refused.unwrap().change, "existing");
}

/// A hand-edited file padded with blanks is over the limit as found, though the document is
/// small: the agents were ignoring it (a mode change in it included). The daemon writes it
/// again, and says in the log and the status that the agents apply it from now on.
#[test]
fn a_file_over_the_limit_as_found_that_fits_once_written_is_rewritten_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let padded = format!(
        "{{\"mode\":\"off\",\"revision\":4}}{}",
        " ".repeat(MAX_CONTROL_BYTES)
    );
    seed(&path, &padded);

    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();

    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.len() < 1000, "rewritten small: {}", written.len());
    assert_eq!(ctrl.snapshot().mode, Mode::Off);
    let status = ctrl.status();
    assert!(status.write_refused.is_none(), "{status:?}");
    let replaced = status.oversized_file_replaced.expect("the status says so");
    assert_eq!(replaced.found_bytes, padded.len());
    assert_eq!(replaced.written_bytes, written.len());
    assert_eq!(replaced.limit_bytes, MAX_CONTROL_BYTES);
    assert!(
        replaced.message.contains(&padded.len().to_string())
            && replaced.message.contains("1048576")
            && replaced.message.contains("will now apply it"),
        "{}",
        replaced.message
    );
    // A file of exactly the limit is one the agents read: nothing to report.
    let exact = format!(
        "{{\"mode\":\"block\"}}{}",
        " ".repeat(MAX_CONTROL_BYTES - 16)
    );
    assert_eq!(exact.len(), MAX_CONTROL_BYTES);
    seed(&path, &exact);
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    assert!(ctrl.status().oversized_file_replaced.is_none());
}

/// The file is over the limit and so is the document: it stays, and the refusal says the agents
/// are not applying what the daemon holds in memory.
#[test]
fn a_file_over_the_limit_that_stays_over_says_the_agents_ignore_the_daemons_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let big = format!(
        "{{\"mode\":\"block\",\"policy\":\"{}\"}}",
        "a".repeat(MAX_CONTROL_BYTES)
    );
    seed(&path, &big);

    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();

    let refused = ctrl.status().write_refused.expect("refused");
    assert_eq!(refused.change, "existing");
    assert!(!refused.agents_apply_state);
    assert!(
        refused.message.contains(&big.len().to_string())
            && refused
                .message
                .contains("not applying the daemon's in-memory state"),
        "{}",
        refused.message
    );
    assert!(ctrl.status().oversized_file_replaced.is_none());
}

/// A valid file over the limit whose re-serialised document is over it too stays on disk and
/// ignored by the agents. A console change that is refused as well must not turn the status
/// into "the agents apply the daemon's state": the file on disk is what decides.
#[test]
fn a_later_refusal_does_not_say_the_agents_apply_the_state_while_the_file_is_still_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let big = format!(
        "{{\"mode\":\"block\",\"policy\":\"{}\"}}",
        "a".repeat(MAX_CONTROL_BYTES)
    );
    seed(&path, &big);
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    assert!(!ctrl.status().write_refused.unwrap().agents_apply_state);

    let mut toggles = BTreeMap::new();
    toggles.insert("sqli".to_string(), false);
    let err = ctrl.update(Some(Mode::Off), Some(toggles)).unwrap_err();
    assert!(err.downcast_ref::<ControlTooLarge>().is_some(), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), big, "untouched");

    let refused = ctrl.status().write_refused.unwrap();
    assert_eq!(refused.change, "update");
    assert!(!refused.agents_apply_state, "{}", refused.message);
    // The same for a cloud policy refused on top of it, which the console change's refusal
    // does not replace.
    assert!(
        ctrl.set_policy(Some("b".repeat(MAX_CONTROL_BYTES)))
            .is_err()
    );
    let status = ctrl.status();
    let refused = status.policy_refused.unwrap();
    assert_eq!(refused.change, "policy");
    assert!(!refused.agents_apply_state);
    assert_eq!(status.write_refused.unwrap().change, "update");
}

/// A refused policy stays reported through a console change that makes the file one the
/// agents read again, and from then on does not say they ignore it.
#[test]
fn a_console_change_that_shrinks_the_file_keeps_the_policy_refusal_and_says_the_file_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let big = serde_json::json!({
        "mode": "block",
        "custom_rules": [{ "id": "pad", "hook": "request",
                           "arg_contains": "a".repeat(MAX_CONTROL_BYTES) }],
    })
    .to_string();
    seed(&path, &big);
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    assert!(
        ctrl.set_policy_assigned(Some("{\"version\":2}".into()), Some("p@2"))
            .is_err()
    );
    assert!(!ctrl.status().policy_refused.unwrap().agents_apply_state);

    ctrl.update_with(None, None, None, Some(Vec::new()))
        .expect("without its rules the document fits");

    let status = ctrl.status();
    let refused = status
        .policy_refused
        .expect("the cloud still asks for the policy");
    assert!(refused.agents_apply_state, "{}", refused.message);
    assert!(status.write_refused.is_none());
}

/// A file the agents read (within the limit) whose pretty-printed document is over it stays
/// as it is, and the agents are still applying it.
#[test]
fn a_file_within_the_limit_that_grows_over_it_when_written_is_kept_and_still_applied() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let compact = format!(
        "{{\"mode\":\"block\",\"policy\":\"{}\"}}",
        "a".repeat(MAX_CONTROL_BYTES - 40)
    );
    assert!(compact.len() <= MAX_CONTROL_BYTES);
    seed(&path, &compact);

    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();

    assert_eq!(std::fs::read_to_string(&path).unwrap(), compact);
    let refused = ctrl.status().write_refused.expect("refused");
    assert!(refused.agents_apply_state);
}

/// The same refused assignment, pulled again at every heartbeat, is logged and recorded once
/// (the refusal is replaced exactly when it is logged); the size of the document does not
/// identify it (the timestamp's width changes it), and another assignment is recorded anew.
#[test]
fn a_refused_policy_is_logged_once_per_assignment_not_per_size() {
    let dir = tempfile::tempdir().unwrap();
    let ctrl = Controller::load_or_init(&dir.path().join("control.json"), Mode::Monitor).unwrap();
    let big = "a".repeat(MAX_CONTROL_BYTES);
    let mut first = None;
    for extra in 0..4 {
        // A document of another size each time, for the same assignment.
        let text = format!("{big}{}", "b".repeat(extra));
        assert!(ctrl.set_policy_assigned(Some(text), Some("p1@3")).is_err());
        let refused = ctrl.status().policy_refused.unwrap();
        assert_eq!(refused.policy.as_deref(), Some("p1@3"));
        let first = first.get_or_insert_with(|| (refused.size_bytes, refused.at.clone()));
        assert_eq!(
            (refused.size_bytes, &refused.at),
            (first.0, &first.1),
            "the refusal was recorded (and logged) again for the same assignment"
        );
    }

    // Another assignment is a new refusal.
    assert!(
        ctrl.set_policy_assigned(Some(big.clone()), Some("p1@4"))
            .is_err()
    );
    assert_eq!(
        ctrl.status().policy_refused.unwrap().policy.as_deref(),
        Some("p1@4")
    );

    // Without an assignment the identity is a hash of the text: the same text is one
    // refusal, whatever size the document has, and another text is another.
    assert!(ctrl.set_policy(Some(format!("{big}x"))).is_err());
    let hashed = ctrl.status().policy_refused.unwrap();
    assert!(hashed.policy.as_deref().unwrap().starts_with("sha:"));
    assert!(ctrl.set_policy(Some(format!("{big}x"))).is_err());
    assert_eq!(ctrl.status().policy_refused.unwrap().at, hashed.at);
    assert!(ctrl.set_policy(Some(format!("{big}y"))).is_err());
    assert_ne!(ctrl.status().policy_refused.unwrap().policy, hashed.policy);
}

/// When the policy the cloud wants becomes the installed one (the cloud reverts, or
/// withdraws an assignment when none was installed), the refusal no longer applies.
#[test]
fn a_refusal_of_a_policy_clears_when_the_desired_state_is_the_installed_one() {
    let dir = tempfile::tempdir().unwrap();
    let ctrl = Controller::load_or_init(&dir.path().join("control.json"), Mode::Monitor).unwrap();
    assert!(ctrl.set_policy(Some("{\"version\":1}".into())).unwrap());
    assert!(
        ctrl.set_policy(Some("a".repeat(MAX_CONTROL_BYTES)))
            .is_err()
    );
    assert!(ctrl.policy_refused());

    // The cloud goes back to the installed policy: nothing to write, the refusal is over.
    assert!(!ctrl.set_policy(Some("{\"version\":1}".into())).unwrap());
    assert!(ctrl.status().policy_refused.is_none());
    assert!(!ctrl.policy_refused());

    // No policy installed, a too large one refused, then the assignment is withdrawn.
    let ctrl = Controller::load_or_init(&dir.path().join("other.json"), Mode::Monitor).unwrap();
    assert!(
        ctrl.set_policy(Some("a".repeat(MAX_CONTROL_BYTES)))
            .is_err()
    );
    assert!(ctrl.policy_refused());
    assert!(!ctrl.set_policy(None).unwrap());
    assert!(ctrl.status().policy_refused.is_none());
}

/// A refused console change is not a policy refusal: the cloud agreeing with the installed
/// policy does not clear it.
#[test]
fn the_refusal_of_a_console_change_survives_an_unchanged_policy() {
    let dir = tempfile::tempdir().unwrap();
    let ctrl = Controller::load_or_init(&dir.path().join("control.json"), Mode::Monitor).unwrap();
    let policy = state_of_size(MAX_CONTROL_BYTES - 100).policy;
    assert!(ctrl.set_policy(policy.clone()).unwrap());
    let mut toggles = BTreeMap::new();
    toggles.insert("s".repeat(300), false);
    assert!(ctrl.update(None, Some(toggles)).is_err());
    assert!(!ctrl.set_policy(policy).unwrap());
    assert_eq!(ctrl.status().write_refused.unwrap().change, "update");
}

/// A refused policy stays reported while the policy the cloud wants is neither installed nor
/// replaced by another: a console change written in the meantime has nothing to do with it.
#[test]
fn a_refused_policy_stays_reported_through_unrelated_console_writes() {
    let dir = tempfile::tempdir().unwrap();
    let ctrl = Controller::load_or_init(&dir.path().join("control.json"), Mode::Monitor).unwrap();
    assert!(ctrl.set_policy(Some("{\"version\":1}".into())).unwrap());
    let big = "a".repeat(MAX_CONTROL_BYTES);
    assert!(ctrl.set_policy_assigned(Some(big), Some("p1@2")).is_err());

    let written = ctrl.update(Some(Mode::Block), None).unwrap();
    assert_eq!(written.mode, Mode::Block, "the console change is written");
    assert!(
        ctrl.policy_refused(),
        "a console write hid the refusal of the policy the cloud still wants"
    );

    // The cloud asks for another policy, which installs: the refusal is over.
    assert!(
        ctrl.set_policy_assigned(Some("{\"version\":3}".into()), Some("p1@3"))
            .unwrap()
    );
    assert!(!ctrl.policy_refused());
}

/// Syncing the directory can fail after the new document was renamed into place. The
/// agents read that document from then on, so it is the daemon's state, and a later write
/// builds on it instead of putting the replaced one back.
#[test]
fn a_document_renamed_into_place_is_the_daemons_state_even_when_its_directory_sync_fails() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    assert!(ctrl.set_policy(Some("{\"version\":1}".into())).unwrap());
    let on_disk = || {
        let text = std::fs::read_to_string(&path).unwrap();
        serde_json::from_str::<ControlState>(&text).unwrap().policy
    };

    let target = path.clone();
    crate::util::crash::plan(move |written, _| {
        if written == target {
            crate::util::crash::Fate::Unsynced
        } else {
            crate::util::crash::Fate::Made
        }
    });
    let _ = ctrl.set_policy(Some("{\"version\":2}".into()));
    crate::util::crash::allow_writes(None);

    assert_eq!(on_disk().as_deref(), Some("{\"version\":2}"), "renamed");
    assert_eq!(
        ctrl.snapshot().policy,
        on_disk(),
        "the daemon's state is not the document the agents read"
    );
    ctrl.update(Some(Mode::Block), None).unwrap();
    assert_eq!(
        on_disk().as_deref(),
        Some("{\"version\":2}"),
        "a console write put the replaced policy back"
    );
}

/// The view is the document and the refusal of the same moment. (That no writer can slip in
/// between is by construction: writers record a refusal while they hold the state lock, which
/// the view takes first; a test cannot hit so small a window reliably.)
#[test]
fn the_view_holds_the_document_and_the_refusal_together() {
    let dir = tempfile::tempdir().unwrap();
    let ctrl = Controller::load_or_init(&dir.path().join("control.json"), Mode::Monitor).unwrap();
    assert!(ctrl.set_policy(Some("small".into())).unwrap());
    assert!(
        ctrl.set_policy(Some("a".repeat(MAX_CONTROL_BYTES)))
            .is_err()
    );
    let (state, status) = ctrl.view();
    assert_eq!(state.policy.as_deref(), Some("small"));
    assert_eq!(state.revision, ctrl.snapshot().revision);
    assert_eq!(status, ctrl.status());
    assert_eq!(status.policy_refused.unwrap().change, "policy");
}

#[test]
fn every_spelling_the_agents_accept_parses_in_any_case() {
    let spellings = [
        ("off", Mode::Off),
        ("disabled", Mode::Off),
        ("none", Mode::Off),
        ("monitor", Mode::Monitor),
        ("record", Mode::Monitor),
        ("observe", Mode::Monitor),
        ("log", Mode::Monitor),
        ("block", Mode::Block),
        ("blocking", Mode::Block),
        ("protect", Mode::Block),
    ];
    for (word, mode) in spellings {
        for text in [
            word.to_string(),
            word.to_uppercase(),
            format!("{}{}", word[..1].to_uppercase(), &word[1..]),
            format!(" {word}\t"),
        ] {
            assert_eq!(Mode::parse(&text), Some(mode), "{text:?}");
        }
    }
    // Like Java's trim and toLowerCase(Locale.ROOT): control characters around the word are
    // ignored, a no-break space is not, and the Kelvin sign is a letter `k`.
    assert_eq!(Mode::parse("\u{1}block\u{1f}"), Some(Mode::Block));
    assert_eq!(Mode::parse("\u{a0}block"), None);
    assert_eq!(Mode::parse("BLOC\u{212a}"), Some(Mode::Block));
    for text in ["", "nonsense", "blocked", "on", "mon itor"] {
        assert_eq!(Mode::parse(text), None, "{text:?}");
    }
}

#[test]
fn a_hand_edited_mode_is_kept_and_written_back_as_the_canonical_word() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    seed(
        &path,
        r#"{"mode":" Protect ","algorithms":{"sqli":false},"revision":7,"updated_at":"2026-01-01T00:00:00Z"}"#,
    );

    let ctrl = Controller::load_or_init(&path, Mode::Off).unwrap();

    let state = ctrl.snapshot();
    assert_eq!(state.mode, Mode::Block, "not reinitialised to the default");
    assert_eq!(state.revision, 7);
    assert_eq!(state.algorithms.get("sqli"), Some(&false));
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(written["mode"], "block");
    assert_eq!(written["revision"], 7);
}

#[test]
fn a_mode_nobody_accepts_still_reinitialises_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    seed(&path, r#"{"mode":"nonsense","revision":7}"#);
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    assert_eq!(ctrl.snapshot().mode, Mode::Monitor);
    assert_eq!(ctrl.snapshot().revision, 1);
}

#[test]
fn outside_request_reads_block_and_log_in_any_case_and_nothing_else() {
    for (text, want) in [
        ("block", Some(OutsideRequest::Block)),
        (" LOG\t", Some(OutsideRequest::Log)),
        ("Log", Some(OutsideRequest::Log)),
        ("monitor", None),
        ("off", None),
        ("", None),
    ] {
        assert_eq!(OutsideRequest::parse(text), want, "{text:?}");
    }
}

/// An `outside_request` nobody accepts, in a hand-edited file, is kept as found (the agents
/// ignore it and keep the value they had) and the rest of the document applies; the daemon
/// neither rewrites it as block nor reinitialises the document.
#[test]
fn an_unknown_outside_request_is_kept_as_found_and_the_rest_of_the_document_applies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    for found in [r#""sometimes""#, "true", "7"] {
        seed(
            &path,
            format!(r#"{{"mode":"block","outside_request":{found},"revision":7}}"#),
        );
        let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
        let state = ctrl.snapshot();
        assert_eq!(state.mode, Mode::Block, "{found}: not reinitialised");
        assert_eq!(state.revision, 7, "{found}");
        assert_eq!(
            state.host_outside_request(),
            HostOutsideRequest::Invalid,
            "{found}"
        );
        assert_eq!(
            state.outside_request_view().effective,
            "unchanged",
            "{found}"
        );
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let kept: serde_json::Value = serde_json::from_str(found).unwrap();
        assert_eq!(written["outside_request"], kept, "{found} kept as found");
    }
}

/// No member means no host setting: the daemon does not invent one, and the agents keep their
/// start-up value (an agent started with outside_request=log stays log).
#[test]
fn a_document_without_outside_request_has_no_host_setting_and_none_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    for found in [
        r#"{"mode":"monitor","revision":3}"#,
        r#"{"mode":"monitor","outside_request":null,"revision":3}"#,
    ] {
        seed(&path, found);
        let ctrl = Controller::load_or_init(&path, Mode::Off).unwrap();
        assert_eq!(
            ctrl.snapshot().host_outside_request(),
            HostOutsideRequest::Unset
        );
        assert_eq!(ctrl.snapshot().mode, Mode::Monitor);
        assert_eq!(ctrl.snapshot().outside_request_view().effective, "start-up");
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(
            written.get("outside_request").is_none(),
            "{found}: {written}"
        );
    }
}

/// A member named twice counts with its last value, as both agent engines read it, instead of
/// the document being refused and reinitialised.
#[test]
fn a_member_named_twice_counts_with_its_last_value() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    seed(
        &path,
        r#"{"mode":"off","mode":"block","outside_request":"block","outside_request":"log","revision":9}"#,
    );
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    let state = ctrl.snapshot();
    assert_eq!(state.mode, Mode::Block);
    assert_eq!(
        state.host_outside_request(),
        HostOutsideRequest::Set(OutsideRequest::Log)
    );
    assert_eq!(state.revision, 9, "not reinitialised");
}

const POLICY_LOG: &str = r#"{"version":1,"config":{"hardening":{"outside_request":"log"}}}"#;

/// The cloud's value travels inside the policy and leaves with it: withdrawing the policy, or
/// replacing it with one that does not carry the setting, leaves no cloud value behind.
#[test]
fn withdrawing_or_replacing_the_policy_leaves_no_stale_cloud_value() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    assert!(ctrl.set_policy(Some(POLICY_LOG.into())).unwrap());
    let view = ctrl.snapshot().outside_request_view();
    assert_eq!(
        (view.cloud, view.effective, view.source),
        (Some("log"), "log", "cloud")
    );
    assert_eq!(
        ctrl.snapshot().host_outside_request(),
        HostOutsideRequest::Unset,
        "not copied"
    );

    assert!(ctrl.set_policy(None).unwrap());
    let view = ctrl.snapshot().outside_request_view();
    assert_eq!(
        (view.cloud, view.effective),
        (None, "start-up"),
        "withdrawn"
    );

    assert!(ctrl.set_policy(Some(POLICY_LOG.into())).unwrap());
    for replacement in [
        r#"{"version":3}"#,
        r#"{"version":4,"config":{"hardening":{"outside_request":"sometimes"}}}"#,
        "not json",
    ] {
        assert!(ctrl.set_policy(Some(replacement.into())).unwrap());
        let view = ctrl.snapshot().outside_request_view();
        assert_eq!(
            (view.cloud, view.effective),
            (None, "start-up"),
            "{replacement}"
        );
    }
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(written.get("outside_request").is_none(), "{written}");
}

/// Policies and switches name the rules as they were called when a customer set them. The agent
/// knows which rule covers an old name now, so the daemon hands both on as they are.
#[test]
fn a_policy_and_a_switch_with_old_rule_names_reach_the_agent_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let rules = r#"{"version":7,"rules":[{"hook":"jndi","algorithm":"jndi_disable_all","action":"log"},{"hook":"xxe","expression":"algorithm == \"java8_xxe_external_entity_protocol\"","action":"ignore"}]}"#;
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    assert!(ctrl.set_policy(Some(rules.into())).unwrap());
    let off = [("request_expression_parameter".to_string(), false)];
    ctrl.update(None, Some(off.into_iter().collect())).unwrap();
    drop(ctrl);

    // A restart and a change of the mode write the file again.
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    ctrl.update(Some(Mode::Monitor), None).unwrap();
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(written["policy"], rules);
    assert_eq!(
        written["algorithms"],
        serde_json::json!({"request_expression_parameter": false})
    );
}

/// The host's value is its own: an unchanged policy and an unrelated policy edit keep it, the
/// cloud never overwrites it, a cloud `log` still decides while it is in force, and the host
/// can clear it.
#[test]
fn a_host_setting_stands_through_policy_changes_until_the_host_clears_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    ctrl.update_with(None, Some(Some(OutsideRequest::Log)), None, None)
        .unwrap();
    let rules = r#"{"version":1,"rules":[{"algorithm":"readFile_unwanted","action":"block"}]}"#;
    assert!(ctrl.set_policy(Some(rules.into())).unwrap());
    assert!(
        !ctrl.set_policy(Some(rules.into())).unwrap(),
        "unchanged policy"
    );
    let edited = r#"{"version":2,"rules":[{"algorithm":"sql_userinput","action":"block"}]}"#;
    assert!(
        ctrl.set_policy(Some(edited.into())).unwrap(),
        "unrelated edit"
    );
    let view = ctrl.snapshot().outside_request_view();
    assert_eq!(
        (view.host, view.effective, view.source),
        (Some("log"), "log", "host")
    );

    ctrl.update_with(None, Some(Some(OutsideRequest::Block)), None, None)
        .unwrap();
    assert!(ctrl.set_policy(Some(POLICY_LOG.into())).unwrap());
    let view = ctrl.snapshot().outside_request_view();
    assert_eq!(
        (view.host, view.cloud, view.effective, view.source),
        (Some("block"), Some("log"), "log", "cloud"),
        "both must allow blocking: the cloud's log decides, the host's block is kept"
    );
    assert!(ctrl.set_policy(None).unwrap());
    let view = ctrl.snapshot().outside_request_view();
    assert_eq!(
        (view.host, view.effective),
        (Some("block"), "block"),
        "the host's again"
    );

    ctrl.update_with(None, Some(None), None, None).unwrap();
    assert_eq!(
        ctrl.snapshot().host_outside_request(),
        HostOutsideRequest::Unset,
        "cleared"
    );
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(written.get("outside_request").is_none(), "{written}");

    // A restart reads the host's value back unchanged.
    ctrl.update_with(None, Some(Some(OutsideRequest::Log)), None, None)
        .unwrap();
    let reloaded = Controller::load_or_init(&path, Mode::Off).unwrap();
    assert_eq!(
        reloaded.snapshot().host_outside_request(),
        HostOutsideRequest::Set(OutsideRequest::Log)
    );
}

#[test]
fn the_applications_of_other_users_can_read_what_a_daemon_of_root_writes() {
    for (path, root, other) in [
        ("/tmp/ohmyrasp-control.json", 0o644, 0o600),
        ("/run/ohmyrasp/control.json", 0o644, 0o640),
        ("/opt/ohmyrasp/shared/control.json", 0o644, 0o640),
    ] {
        let path = Path::new(path);
        assert_eq!(crate::util::default_file_mode_of(path, 0), root);
        assert_eq!(crate::util::default_file_mode_of(path, 1000), other);
    }
}

#[test]
fn parse_file_mode_accepts_safe_modes_and_rejects_unsafe_ones() {
    assert_eq!(parse_file_mode("0640").unwrap(), 0o640);
    assert_eq!(parse_file_mode("640").unwrap(), 0o640);
    assert_eq!(parse_file_mode("0o600").unwrap(), 0o600);
    assert_eq!(parse_file_mode("0644").unwrap(), 0o644);
    for bad in [
        "", "  ", "0666", "0662", "0750", "0400", "999", "01000", "abc",
    ] {
        assert!(parse_file_mode(bad).is_err(), "{bad:?} must be rejected");
    }
}

#[cfg(unix)]
#[test]
fn control_file_supports_0640_cross_uid_mode_on_write_and_backup() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init_with_mode(&path, Mode::Block, 0o640).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);
    let bak_mode = std::fs::metadata(backup_path(&path))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(bak_mode, 0o640);

    ctrl.update(Some(Mode::Monitor), None).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);
}

#[cfg(unix)]
#[test]
fn control_file_rejects_symlink_via_o_nofollow() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("outside.txt");
    std::fs::write(&target, b"do not touch").unwrap();
    let link = dir.path().join("control.json");
    symlink(&target, &link).unwrap();

    let err = Controller::load_or_init(&link, Mode::Monitor)
        .err()
        .expect("symlink control file must fail");
    assert!(!err.to_string().is_empty());
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"do not touch",
        "symlink target must remain untouched"
    );
}

#[test]
fn backup_recovers_corrupted_truncated_or_invalid_utf8_control_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    ctrl.update(Some(Mode::Block), None).unwrap();
    ctrl.set_policy(Some("{\"version\":9}".into())).unwrap();
    let expected_rev = ctrl.snapshot().revision;
    assert!(backup_path(&path).exists());

    // Case 1: Truncated / corrupt JSON -> recovers from .bak.
    std::fs::write(&path, b"{\"mode\":\"block\",").unwrap();
    let recovered = Controller::load_or_init(&path, Mode::Off).unwrap();
    assert_eq!(recovered.snapshot().mode, Mode::Block);
    assert_eq!(recovered.snapshot().revision, expected_rev);
    assert_eq!(
        recovered.snapshot().policy.as_deref(),
        Some("{\"version\":9}")
    );

    // Case 2: Invalid UTF-8 -> recovers from .bak.
    std::fs::write(&path, [0xffu8, 0xfe, 0x00]).unwrap();
    let recovered = Controller::load_or_init(&path, Mode::Off).unwrap();
    assert_eq!(recovered.snapshot().mode, Mode::Block);
    assert_eq!(recovered.snapshot().revision, expected_rev);

    // Case 3: Missing primary file while .bak exists -> recovers from .bak.
    std::fs::remove_file(&path).unwrap();
    let recovered = Controller::load_or_init(&path, Mode::Off).unwrap();
    assert_eq!(recovered.snapshot().mode, Mode::Block);
    assert!(path.exists());
}

#[test]
fn corrupted_control_file_without_backup_refuses_to_clobber() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let corrupt = b"{\"mode\":\"block\", broken";
    seed(&path, corrupt);

    let err = Controller::load_or_init(&path, Mode::Monitor)
        .err()
        .expect("corrupted control file with no backup must fail");
    assert!(
        err.to_string().contains("refusing to clobber"),
        "unexpected error: {err:#}"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        corrupt,
        "corrupted file must not be overwritten"
    );

    // Invalid UTF-8 without backup also refuses to clobber.
    let bad_utf8 = [0xffu8, 0xfe, 0x7b];
    seed(&path, bad_utf8);
    assert!(Controller::load_or_init(&path, Mode::Monitor).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bad_utf8);
}

#[cfg(unix)]
#[test]
fn backup_rejects_foreign_uid_and_group_or_world_writable_files() {
    use std::os::unix::fs::PermissionsExt;

    // Pure metadata policy checks.
    assert!(is_trusted_backup_metadata(1000, 0o600, 1000));
    assert!(is_trusted_backup_metadata(1000, 0o640, 1000));
    assert!(!is_trusted_backup_metadata(1001, 0o600, 1000));
    assert!(!is_trusted_backup_metadata(1000, 0o660, 1000));
    assert!(!is_trusted_backup_metadata(1000, 0o642, 1000));
    assert!(!is_trusted_backup_metadata(1000, 0o666, 1000));

    // Real filesystem test: corrupt primary + group-writable .bak -> refused!
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.json");
    let bak = backup_path(&path);
    std::fs::write(&path, b"{corrupt").unwrap();
    std::fs::write(&bak, r#"{"mode":"off","revision":99}"#).unwrap();
    std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o660)).unwrap();

    assert!(
        Controller::load_or_init(&path, Mode::Block).is_err(),
        "group-writable .bak must be rejected instead of recovering"
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"{corrupt");

    // World-writable .bak is also rejected.
    std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o642)).unwrap();
    assert!(Controller::load_or_init(&path, Mode::Block).is_err());
}

/// The control file of a host that uses everything the daemon writes besides the policy: a
/// switch per algorithm, the host's `outside_request`, hot custom rules and the decision
/// model projection.
fn realistic_control_file(dir: &Path) -> PathBuf {
    let path = dir.join("control.json");
    let algorithms: serde_json::Map<String, serde_json::Value> = (0..40)
        .map(|n| (format!("algorithm_number_{n:02}"), (n % 3 != 0).into()))
        .collect();
    let custom_rules: Vec<serde_json::Value> = (0..20)
        .map(|n| {
            serde_json::json!({
                "id": format!("custom-{n}"),
                "hook": "sql",
                "pattern": "(?i)union\\s+select",
                "action": "log",
                "description": "a rule an operator wrote by hand and keeps on this host",
            })
        })
        .collect();
    seed(
        &path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "mode": "block",
            "outside_request": "log",
            "algorithms": algorithms,
            "custom_rules": custom_rules,
            "decision_model": {
                "enabled": true,
                "block_threshold": 0.9,
                "log_threshold": 0.5,
                "timeout_ms": 800,
                "fail_mode": "open",
                "trigger_mode": "suspicious",
                "require_suspicious": true,
                "enabled_hooks": ["sql", "command", "file", "ssrf", "deserialization"],
            },
            "revision": 7,
            "updated_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap(),
    );
    path
}

/// A policy document of exactly `bytes` compact bytes whose single rule has `description`
/// padded with `pad`.
fn policy_of_compact_size(bytes: usize, description: &str, pad: char) -> String {
    let build = |description: &str| {
        serde_json::json!({
            "policy_id": "pol_big",
            "version": 3,
            "status": "active",
            "rules": [{ "algorithm": "sqli", "action": "block", "description": description }],
        })
        .to_string()
    };
    let base = build(description).len();
    assert!(base <= bytes, "{base} > {bytes}");
    // A padding character may cost more than one byte once the document is compact.
    let unit = serde_json::to_string(&pad.to_string()).unwrap().len() - 2;
    let (count, odd) = ((bytes - base) / unit, (bytes - base) % unit);
    let padded = format!(
        "{description}{}{}",
        "x".repeat(odd),
        pad.to_string().repeat(count)
    );
    let text = build(&padded);
    assert_eq!(text.len(), bytes);
    text
}

/// What `text` costs inside the control file: the policy travels as a JSON string, so every
/// quote and backslash of the compact document is escaped once more.
fn escaped_cost(text: &str) -> usize {
    text.len() + text.bytes().filter(|b| matches!(b, b'"' | b'\\')).count()
}

const RULES_BUDGET_BYTES: usize = 524_288;

/// What the control file holds around the policy once it is written: its size less the
/// escaped policy.
fn envelope_of(path: &Path, policy: &str) -> usize {
    std::fs::read_to_string(path).unwrap().len() - escaped_cost(policy)
}

#[test]
fn a_policy_at_the_rules_budget_fits_the_control_file_unless_it_is_mostly_quotes_and_backslashes() {
    let dir = tempfile::tempdir().unwrap();
    let path = realistic_control_file(dir.path());
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();

    // Ordinary rules: quotes are a small share of the text.
    let ordinary = policy_of_compact_size(RULES_BUDGET_BYTES, "an ordinary rule note ", 'x');
    assert!(ctrl.set_policy(Some(ordinary.clone())).unwrap());
    let envelope = envelope_of(&path, &ordinary);
    assert!(
        envelope < 8 * 1024,
        "the document around the policy is {envelope} bytes"
    );
    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert!(on_disk.len() <= MAX_CONTROL_BYTES);
    let reloaded = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    assert_eq!(
        reloaded.snapshot().policy.as_deref(),
        Some(ordinary.as_str())
    );

    // Worst case: the budget spent on backslashes, which double again. The document is
    // refused whole, and the previous policy stays.
    let worst = policy_of_compact_size(RULES_BUDGET_BYTES, "", '\\');
    assert!(escaped_cost(&worst) + envelope > MAX_CONTROL_BYTES);
    let refusal = ctrl.set_policy(Some(worst)).unwrap_err();
    let refusal = refusal
        .downcast_ref::<ControlTooLarge>()
        .expect("ControlTooLarge");
    assert_eq!(refusal.limit_bytes, MAX_CONTROL_BYTES);
    assert!(refusal.size_bytes > MAX_CONTROL_BYTES);
    assert_eq!(ctrl.snapshot().policy.as_deref(), Some(ordinary.as_str()));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), on_disk);
}

#[test]
fn the_largest_policy_the_control_file_holds_is_set_by_its_quotes_and_backslashes() {
    let dir = tempfile::tempdir().unwrap();
    let path = realistic_control_file(dir.path());
    let ctrl = Controller::load_or_init(&path, Mode::Monitor).unwrap();
    // A first policy measures the envelope; revisions of equal width keep it.
    let first = policy_of_compact_size(300, "", ' ');
    ctrl.set_policy(Some(first.clone())).unwrap();
    let envelope = envelope_of(&path, &first);
    // `updated_at` is formatted without trailing zeros in the fraction, so the document
    // varies by a few bytes from write to write: keep that much clear of the limit.
    const TIMESTAMP_JITTER: usize = 16;
    let room = MAX_CONTROL_BYTES - envelope - TIMESTAMP_JITTER;

    // The policy costing `room` bytes in the file: backslashes cost four each (two in the
    // compact document, doubled again), the rest is plain padding.
    let bare = policy_of_compact_size(first.len() - 150, "", ' ');
    let spare = room - escaped_cost(&bare);
    let (backslashes, padding) = (spare / 4, spare % 4);
    let exact = policy_of_compact_size(
        bare.len() + backslashes * 2 + padding,
        &"\\".repeat(backslashes),
        'x',
    );
    assert_eq!(escaped_cost(&exact), room);
    assert!(ctrl.set_policy(Some(exact.clone())).unwrap());
    assert!(std::fs::read_to_string(&path).unwrap().len() <= MAX_CONTROL_BYTES);

    // Twenty more backslashes cost eighty bytes in the file, past the jitter and the limit.
    let past = policy_of_compact_size(exact.len() + 2 * 20, &"\\".repeat(backslashes + 20), 'x');
    let err = ctrl.set_policy(Some(past)).unwrap_err();
    assert!(err.downcast_ref::<ControlTooLarge>().is_some(), "{err}");
    assert_eq!(ctrl.snapshot().policy.as_deref(), Some(exact.as_str()));
}
