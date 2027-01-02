//! Tests against the agent-daemon contract fixtures, `java-agent/contracts/agent-daemon/`.
//!
//! The Java agent and this daemon share two files and no code. The fixtures are the one place
//! the format is written down as examples; the Java tests read the same files. See the
//! README beside them for the normalisation rules and for how to regenerate.
//!
//! * `control/*.json` are produced here, by the real [`Controller`], and compared byte for byte.
//! * `events/**` are produced by the agent's writers; every line goes through the daemon's real
//!   parsing path ([`AgentEvent::parse_line`]) and the body it would upload.
//!
//! What the daemon uploads is checked against the API here too: the bodies against
//! `api/api/openapi.yaml`, and the bodies at the structural limits the two share
//! (`control/limits.properties`) are written to `api/internal/httpapi/testdata/daemon_uploads/`,
//! which the API's edge test sends.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::cloud::{
    AgentRuntimeReport, BatchEventRequest, RuleOverheadSamplePayload, RuleOverheadTelemetryRequest,
    clamp_nonneg_i64, heartbeat_body, registration_body,
};
use crate::config::CloudConfig;
use crate::control::{ControlState, Controller, Mode, OutsideRequest};
use crate::model::MAX_RULE_OVERHEAD_SAMPLES_PER_REQUEST;
use crate::model::{
    AgentEvent, CloudIdentity, DiagnosticFormat, EventClass, MAX_DIAGNOSTIC_CHARS,
    MAX_RULE_TIMING_LABEL_CHARS, MAX_UPLOAD_DEPTH, MAX_UPLOAD_VALUES, json_values,
};
use crate::openapi;
use crate::store::EventStore;

/// What `updated_at` is replaced with in a golden control document.
const FIXED_UPDATED_AT: &str = "2026-01-01T00:00:00Z";

/// A cloud policy as the control plane serves it: JSON text the daemon passes through verbatim.
const POLICY: &str = r#"{"version":4,"status":"active","canary_percent":100,"rules":[{"algorithm":"sql_userinput","action":"block"}]}"#;

/// A cloud policy whose `config` carries the control plane's `protection.hardening` setting with
/// `outside_request` set to log, as `GetAgentPolicy` serves it, beside a rule that blocks a
/// context-dependent finding: outside a request that finding logs, inside one it blocks.
const POLICY_OUTSIDE_LOG: &str = r#"{"version":6,"status":"active","rules":[{"algorithm":"readFile_unwanted","action":"block"}],"config":{"hardening":{"mode":"monitor","outside_request":"log"}}}"#;

/// A policy whose text needs every kind of JSON string escape once it is carried as a string
/// member of the control file: quotes, backslash, newline, tab, a control character, and non-ASCII
/// text including a character outside the basic plane.
const ESCAPED_POLICY: &str = "{\"version\":5,\"status\":\"active\",\"rules\":[{\"algorithm\":\"sql_userinput\",\"action\":\"log\",\"note\":\"a \\\"quote\\\", back\\\\slash,\\nnew line,\\ttab,\\u0001 control, caf\u{e9} \u{1F600}\"}]}";

fn contracts() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../java-agent/contracts/agent-daemon")
}

fn updating() -> bool {
    std::env::var("OHMYRASP_CONTRACTS_UPDATE").is_ok_and(|v| v == "1")
}

/// The control file at `path` with its one volatile field fixed. The writer puts one member per
/// line, so the field is found line by line.
fn normalized_control(path: &Path) -> String {
    let text = fs::read_to_string(path).expect("control file written");
    let mut out = Vec::new();
    let mut found = 0;
    for line in text.lines() {
        match line.trim_start().strip_prefix("\"updated_at\": \"") {
            Some(rest) => {
                let value = rest.trim_end_matches(',').trim_end_matches('"');
                assert!(is_rfc3339_utc(value), "updated_at is RFC 3339 UTC: {value}");
                let comma = if line.ends_with(',') { "," } else { "" };
                out.push(format!("  \"updated_at\": \"{FIXED_UPDATED_AT}\"{comma}"));
                found += 1;
            }
            None => out.push(line.to_string()),
        }
    }
    assert_eq!(found, 1, "exactly one updated_at in {text}");
    out.join("\n")
}

/// `2026-06-06T12:00:00Z` or the same with a fractional second.
fn is_rfc3339_utc(value: &str) -> bool {
    let b = value.as_bytes();
    value.ends_with('Z')
        && b.len() >= 20
        && [4, 7].iter().all(|&i| b[i] == b'-')
        && b[10] == b'T'
        && [13, 16].iter().all(|&i| b[i] == b':')
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
}

/// Drives the real controller through the desired states and returns each document it wrote,
/// with the state the controller held when it wrote it.
fn control_documents() -> Vec<(&'static str, String, ControlState)> {
    let dir = tempfile::tempdir().unwrap();
    let mut docs = Vec::new();

    // The mode, from the first document the daemon writes on a fresh install.
    let path = dir.path().join("modes.json");
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    docs.push(("mode-block", normalized_control(&path), ctrl.snapshot()));
    ctrl.update(Some(Mode::Monitor), None).unwrap();
    docs.push(("mode-monitor", normalized_control(&path), ctrl.snapshot()));
    ctrl.update(Some(Mode::Off), None).unwrap();
    docs.push(("mode-off", normalized_control(&path), ctrl.snapshot()));

    // A switch turned off and one turned back on, then a cloud policy, then its withdrawal.
    let path = dir.path().join("policy.json");
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    let switches = [
        ("sql_userinput".to_string(), false),
        ("xss_userinput".to_string(), true),
    ];
    ctrl.update(None, Some(switches.into_iter().collect()))
        .unwrap();
    docs.push((
        "algorithms-switched",
        normalized_control(&path),
        ctrl.snapshot(),
    ));
    assert!(ctrl.set_policy(Some(POLICY.to_string())).unwrap());
    docs.push((
        "policy-installed",
        normalized_control(&path),
        ctrl.snapshot(),
    ));
    assert!(ctrl.set_policy(None).unwrap());
    docs.push((
        "policy-withdrawn",
        normalized_control(&path),
        ctrl.snapshot(),
    ));

    // A policy that needs every JSON string escape.
    let path = dir.path().join("escaped.json");
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    assert!(ctrl.set_policy(Some(ESCAPED_POLICY.to_string())).unwrap());
    docs.push(("policy-escaped", normalized_control(&path), ctrl.snapshot()));

    // Findings outside a request logged instead of blocked: set on the host's console, then by
    // the cloud, whose value travels in the policy and leaves with it.
    let path = dir.path().join("outside.json");
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    ctrl.update_with(None, Some(Some(OutsideRequest::Log)), None, None)
        .unwrap();
    docs.push((
        "outside-request-log",
        normalized_control(&path),
        ctrl.snapshot(),
    ));
    let path = dir.path().join("outside-policy.json");
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    assert!(
        ctrl.set_policy(Some(POLICY_OUTSIDE_LOG.to_string()))
            .unwrap()
    );
    docs.push((
        "outside-request-from-policy",
        normalized_control(&path),
        ctrl.snapshot(),
    ));
    assert!(ctrl.set_policy(None).unwrap());
    docs.push((
        "outside-request-policy-withdrawn",
        normalized_control(&path),
        ctrl.snapshot(),
    ));
    // The host says block and the cloud says log: blocking needs both, so the agents log, and the
    // host's member stays for when the cloud's policy no longer says log.
    let path = dir.path().join("outside-both.json");
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    ctrl.update_with(None, Some(Some(OutsideRequest::Block)), None, None)
        .unwrap();
    assert!(
        ctrl.set_policy(Some(POLICY_OUTSIDE_LOG.to_string()))
            .unwrap()
    );
    docs.push((
        "outside-request-host-and-policy",
        normalized_control(&path),
        ctrl.snapshot(),
    ));
    docs
}

fn assert_golden(relative: &str, actual: &str) {
    let file = contracts().join(relative);
    if updating() {
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, format!("{actual}\n")).unwrap();
        return;
    }
    let golden = fs::read_to_string(&file).unwrap_or_else(|e| panic!("{relative}: {e}"));
    assert_eq!(
        golden.trim_end_matches('\n'),
        actual,
        "{relative} no longer matches what the daemon writes. If the format change is intended, \
         regenerate with OHMYRASP_CONTRACTS_UPDATE=1 cargo test (see \
         java-agent/contracts/agent-daemon/README.md), review the diff, and run the agent tests too."
    );
}

/// `control/expected.properties`: what each document means, read by the Java tests too.
fn expected() -> std::collections::BTreeMap<String, String> {
    let text = fs::read_to_string(contracts().join("control/expected.properties")).unwrap();
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (k, v) = l
                .split_once('=')
                .unwrap_or_else(|| panic!("not key=value: {l}"));
            (k.trim().to_string(), v.trim().to_string())
        })
        .collect()
}

/// Asserts the manifest entry of `document` describes `state`.
fn assert_manifest(document: &str, state: &ControlState) {
    let expected = expected();
    let get = |field: &str| -> String {
        expected
            .get(&format!("{document}.{field}"))
            .cloned()
            .unwrap_or_default()
    };
    assert_eq!(get("mode"), state.mode.as_str(), "{document} mode");
    // What an agent started with the default (block) applies, and the two parties' values.
    let view = state.outside_request_view();
    let applied = if view.effective == "start-up" {
        "block"
    } else {
        view.effective
    };
    assert_eq!(
        get("outside_request"),
        applied,
        "{document} outside_request"
    );
    assert_eq!(
        get("outside_request.host"),
        view.host.unwrap_or("none"),
        "{document} outside_request.host"
    );
    assert_eq!(
        get("outside_request.cloud"),
        view.cloud.unwrap_or("none"),
        "{document} outside_request.cloud"
    );
    assert_eq!(
        get("revision"),
        state.revision.to_string(),
        "{document} revision"
    );
    let names = |want: bool| {
        state
            .algorithms
            .iter()
            .filter(|(_, enabled)| **enabled == want)
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(",")
    };
    let listed = |field: &str| {
        get(field)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(",")
    };
    assert_eq!(
        listed("disabled"),
        names(false),
        "{document} disabled switches"
    );
    assert_eq!(
        listed("enabled"),
        names(true),
        "{document} enabled switches"
    );
    match &state.policy {
        None => assert_eq!(get("policy"), "none", "{document} policy"),
        Some(text) => {
            assert_eq!(get("policy"), "control-file", "{document} policy");
            let version = serde_json::from_str::<Value>(text).unwrap()["version"].to_string();
            assert_eq!(get("policy.version"), version, "{document} policy version");
        }
    }
}

#[test]
fn the_controller_writes_the_golden_control_documents() {
    for (name, text, state) in control_documents() {
        assert_golden(&format!("control/{name}.json"), &text);
        assert_manifest(name, &state);
    }
}

#[test]
fn the_manifest_and_the_golden_control_documents_list_the_same_documents() {
    let documents: BTreeSet<String> = control_documents()
        .into_iter()
        .map(|(n, _, _)| n.to_string())
        .collect();
    let on_disk: BTreeSet<String> = json_names(&contracts().join("control"));
    let in_manifest: BTreeSet<String> = expected()
        .keys()
        .filter_map(|k| k.strip_suffix(".mode").map(str::to_string))
        .collect();
    assert_eq!(on_disk, documents, "control/*.json against the scenarios");
    assert_eq!(
        in_manifest, documents,
        "expected.properties against the scenarios"
    );
}

/// A restart: the daemon reads back what it wrote, keeps its state and rewrites the same bytes.
#[test]
fn the_daemon_reloads_its_own_golden_documents_unchanged() {
    for (name, _, state) in control_documents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.json");
        let golden = fs::read_to_string(contracts().join(format!("control/{name}.json"))).unwrap();
        crate::util::atomic_write_file(&path, golden.as_bytes(), 0o600).unwrap();

        let ctrl = Controller::load_or_init(&path, Mode::Off).unwrap();

        let reloaded = ctrl.snapshot();
        assert_eq!(reloaded.mode, state.mode, "{name} mode");
        assert_eq!(
            reloaded.outside_request, state.outside_request,
            "{name} outside_request"
        );
        assert_eq!(reloaded.algorithms, state.algorithms, "{name} switches");
        assert_eq!(reloaded.policy, state.policy, "{name} policy");
        assert_eq!(reloaded.revision, state.revision, "{name} revision");
        assert_eq!(
            fs::read_to_string(&path).unwrap().trim_end_matches('\n'),
            golden.trim_end_matches('\n'),
            "{name} is rewritten byte for byte"
        );
    }
}

/// `control/limits.properties`: the values both sides of the control file share.
pub(crate) fn limits() -> std::collections::BTreeMap<String, String> {
    let text = fs::read_to_string(contracts().join("control/limits.properties")).unwrap();
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (k, v) = l
                .split_once('=')
                .unwrap_or_else(|| panic!("not key=value: {l}"));
            (k.trim().to_string(), v.trim().to_string())
        })
        .collect()
}

/// The agents ignore a control file larger than the contract's limit, so the daemon must not
/// write one: its constant is the contract value.
#[test]
fn the_daemons_control_size_limit_is_the_contract_value() {
    assert_eq!(
        limits()["max_control_bytes"],
        crate::control::MAX_CONTROL_BYTES.to_string(),
        "MAX_CONTROL_BYTES in control.rs against control/limits.properties"
    );
}

/// The registered algorithms (`java-agent/rules/registry.json`): every one a host can switch.
fn registered_algorithms() -> Vec<String> {
    let text = fs::read_to_string(contracts().join("../../rules/registry.json")).unwrap();
    let registry: Value = serde_json::from_str(&text).unwrap();
    registry["rules"]
        .as_array()
        .expect("registry rules")
        .iter()
        .map(|rule| {
            rule["canonical_id"]
                .as_str()
                .expect("canonical_id")
                .to_string()
        })
        .collect()
}

/// The host the control plane budgets for, with its control file. It is a large host, not the
/// largest one: what its file holds around the cloud policy (its size less the policy's cost as
/// a JSON string, the policy's length plus one for each quote and backslash in it) is the room
/// the contract reserves, and a host that keeps more there has less room for a policy. The host:
///
/// - `mode` and the host's `outside_request`, a revision of 20 digits, a timestamp with a
///   9-digit fraction;
/// - a switch for every registered algorithm;
/// - [`MAX_CUSTOM_RULES`](crate::declarative::MAX_CUSTOM_RULES) custom rules, each as large as
///   the hand-written ones the daemon's tests keep;
/// - the decision-model projection with every semantic hook enabled and no URI lists.
///
/// Nothing bounds the members the daemon leaves to the host (longer custom rules, URI lists,
/// other switch names), so no host is the largest. A policy that does not fit the file of the
/// host it reaches is refused there, the previous document stays, and the refusal is reported.
pub(crate) fn reference_host(dir: &Path) -> (PathBuf, Controller) {
    let path = dir.join("control.json");
    let algorithms: serde_json::Map<String, Value> = registered_algorithms()
        .into_iter()
        .map(|name| (name, false.into()))
        .collect();
    let custom_rules: Vec<Value> = (0..crate::declarative::MAX_CUSTOM_RULES)
        .map(|n| {
            serde_json::json!({
                "id": format!("custom-{n:03}"),
                "hook": "sql",
                "pattern": "(?i)union\\s+select",
                "action": "log",
                "description": "a rule an operator wrote by hand and keeps on this host",
            })
        })
        .collect();
    let seed = serde_json::json!({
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
            "trigger_mode": "suspicious_miss",
            "require_suspicious": true,
            "enabled_hooks": crate::decision::SEMANTIC_HOOKS,
        },
        // The write below bumps it to u64::MAX.
        "revision": u64::MAX - 1,
        "updated_at": "2026-01-01T00:00:00Z",
    });
    crate::util::atomic_write_file(&path, &serde_json::to_vec_pretty(&seed).unwrap(), 0o600)
        .unwrap();
    let ctrl = Controller::load_or_init(&path, Mode::Block).unwrap();
    (path, ctrl)
}

/// The bytes of [`reference_host`]'s control file around a policy, measured on the real writer.
fn reference_envelope_bytes() -> usize {
    let dir = tempfile::tempdir().unwrap();
    let (path, ctrl) = reference_host(dir.path());
    // A policy of quotes and backslashes only: the cost of each byte is known.
    let policy = "\"\\".repeat(1000);
    ctrl.set_policy(Some(policy.clone())).unwrap();
    let state = ctrl.snapshot();
    assert_eq!(state.revision, u64::MAX);
    let cost = policy.len() + policy.bytes().filter(|b| matches!(b, b'"' | b'\\')).count();
    // The timestamp is as long as `updated_at` ever is: 20 bytes and a fraction of up to 9
    // digits, which the formatter writes without trailing zeros.
    let timestamp_slack = "2026-01-01T00:00:00.123456789Z".len() - state.updated_at.len();
    fs::read_to_string(&path).unwrap().len() - cost + timestamp_slack
}

/// The API keeps `control_envelope_bytes` clear of the control file's limit when it accepts a
/// policy version (`api/internal/control` `ControlFileEnvelopeBytes` reads the same file). It is
/// the envelope of the reference host rounded up to a KiB: the daemon growing what it writes
/// around a policy fails here until the contract says so, and the contract cannot reserve more
/// room than that host uses. It says nothing of hosts that keep more.
#[test]
fn the_contracts_control_envelope_is_what_the_daemon_writes_around_a_policy_on_the_reference_host()
{
    let envelope = reference_envelope_bytes();
    assert_eq!(
        limits()["control_envelope_bytes"],
        envelope.div_ceil(1024).saturating_mul(1024).to_string(),
        "control/limits.properties control_envelope_bytes against the {envelope} bytes the \
         reference host's control file holds around a policy"
    );
}

/// On the reference host, a policy that costs exactly what is left of the limit after
/// `control_envelope_bytes` installs, and the file the daemon writes is within the limit the
/// agents read.
#[test]
fn a_policy_costing_what_the_contract_leaves_installs_on_the_reference_host() {
    let reserved: usize = limits()["control_envelope_bytes"].parse().unwrap();
    // Plain text costs its length: no quote and no backslash.
    let policy = "x".repeat(crate::control::MAX_CONTROL_BYTES - reserved);
    let dir = tempfile::tempdir().unwrap();
    let (path, ctrl) = reference_host(dir.path());
    assert!(ctrl.set_policy(Some(policy.clone())).unwrap());
    let written = fs::metadata(&path).unwrap().len() as usize;
    assert!(
        written <= crate::control::MAX_CONTROL_BYTES,
        "the control file is {written} bytes"
    );
    assert_eq!(ctrl.snapshot().policy.as_deref(), Some(policy.as_str()));
}

/// The API refuses an event upload past its value count or depth, so the daemon keeps each one
/// within them: its constants are the contract values.
#[test]
fn the_daemons_upload_limits_are_the_contract_values() {
    let limits = limits();
    assert_eq!(
        limits["max_upload_values"],
        MAX_UPLOAD_VALUES.to_string(),
        "MAX_UPLOAD_VALUES in model.rs against control/limits.properties"
    );
    assert_eq!(
        limits["max_upload_depth"],
        MAX_UPLOAD_DEPTH.to_string(),
        "MAX_UPLOAD_DEPTH in model.rs against control/limits.properties"
    );
}

/// How deeply `value` nests: the depth of its deepest value, its own members at depth 1.
fn nesting(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.iter().map(|v| 1 + nesting(v)).max().unwrap_or(0),
        Value::Object(members) => members.values().map(|v| 1 + nesting(v)).max().unwrap_or(0),
        _ => 0,
    }
}

/// `levels` arrays around 0: a value that nests `levels` deep.
fn nested(levels: usize) -> Value {
    (0..levels).fold(serde_json::json!(0), |value, _| serde_json::json!([value]))
}

/// The bodies the daemon uploads at the structural limits it shares with the API, written to
/// `api/internal/httpapi/testdata/daemon_uploads/`, which the API's edge test sends
/// (TestTheDaemonsUploadsAtTheSharedLimitsPassTheEdge): one detection whose batch holds exactly
/// the values and depth the API takes, having left out what would not fit, its single-event
/// fallback, a registration, a heartbeat whose agent texts are as long as the daemon keeps them,
/// and a rule-overhead upload of as many samples as the daemon sends at once.
#[test]
fn the_daemons_uploads_at_the_shared_limits() {
    let ident = CloudIdentity {
        app_id: "app_default".into(),
        environment_id: "env_default".into(),
        agent_id: "agt_fixture".into(),
        policy_id: Some("pol_fixture".into()),
        policy_version: 1,
    };

    // A detection whose details fill what an event may hold: a member as deep as an attribute
    // may nest (12 below it, depth 16 in a batch), a list filling the values left, and a
    // member too deep, another too large and a request query too deep, which are left out.
    let deepest = nested(MAX_UPLOAD_DEPTH - 4);
    let fill = MAX_UPLOAD_VALUES - 5 - 11 - 1 - 4 - json_values(&deepest) - 1;
    let line = serde_json::json!({
        "kind": "detection", "timestamp": "2026-06-06T12:00:00Z", "hook": "sql",
        "algorithm": "sql_userinput", "action": "block", "confidence": 95, "message": "m",
        "request": {"method": "POST", "uri": "/orders", "query": nested(MAX_UPLOAD_DEPTH - 3)},
        "details": {
            "deepest": deepest,
            "fill": vec![0; fill],
            "too_deep": nested(MAX_UPLOAD_DEPTH - 3),
            "too_many": [0],
        },
    })
    .to_string();
    let event = AgentEvent::parse_line(1, RECEIVED_AT.into(), &line).unwrap();
    let policy = crate::identity_store::PolicyRef {
        id: ident.policy_id.clone(),
        version: ident.policy_version,
    };
    let item = event
        .to_cloud_batch_item(Some(&policy), "evt_fixture")
        .unwrap();
    let kept: BTreeSet<&str> = item.attributes.keys().map(String::as_str).collect();
    assert_eq!(
        kept,
        BTreeSet::from([
            "action",
            "attributes_omitted",
            "confidence",
            "detail.deepest",
            "detail.fill",
            "request.method",
            "request.uri",
        ]),
        "what fits is kept whole, the rest left out"
    );
    assert_eq!(item.attributes["attributes_omitted"], 3);
    let batch = serde_json::to_value(BatchEventRequest {
        application_id: &ident.app_id,
        environment_id: &ident.environment_id,
        agent_id: &ident.agent_id,
        events: std::slice::from_ref(&item),
    })
    .unwrap();
    assert_eq!(
        json_values(&batch),
        MAX_UPLOAD_VALUES,
        "the batch holds as many values as the API takes"
    );
    assert_eq!(
        nesting(&batch),
        MAX_UPLOAD_DEPTH,
        "the batch nests as deep as the API takes"
    );
    let fallback = item.to_single_event_body(&ident);
    assert!(json_values(&fallback) <= MAX_UPLOAD_VALUES && nesting(&fallback) <= MAX_UPLOAD_DEPTH);

    // An agent's start line with texts longer than the daemon keeps, each character one
    // encoders escape to six bytes.
    let long = r"\u0001".repeat(MAX_DIAGNOSTIC_CHARS + 1);
    let start = format!(
        r#"{{"event":"ohmyrasp-java17-agent-start","agent_line":"{long}","java_version":"{long}"}}"#
    );
    let info = AgentEvent::parse_line(2, RECEIVED_AT.into(), &start)
        .unwrap()
        .agent_info();
    assert_eq!(info.java_version.chars().count(), MAX_DIAGNOSTIC_CHARS);
    let heartbeat = heartbeat_body(Some(&AgentRuntimeReport {
        mode: Some("block".into()),
        outside_request: Some("log".into()),
        installed_policy_id: Some("pol_fixture".into()),
        installed_policy_version: Some(1),
        control_write_refused: Some(true),
        hook_misses_count: Some(clamp_nonneg_i64(u64::MAX)),
        hook_misses_suppressed: Some(clamp_nonneg_i64(u64::MAX)),
        agent_line: Some(info.line),
        java_version: Some(info.java_version),
        daemon_version: Some("0.0.0".into()),
    }));

    let registration = registration_body(&CloudConfig {
        environment_id: "env_default".into(),
        hostname: "fixture-host".into(),
        runtime: "java".into(),
        version: "0.0.0".into(),
        ..CloudConfig::default()
    });

    let label = "a".repeat(MAX_RULE_TIMING_LABEL_CHARS);
    let samples = vec![
        RuleOverheadSamplePayload {
            bucket_start: Some("2026-06-06T12:00:00Z".into()),
            policy_id: None,
            policy_version: None,
            rule_id: label.clone(),
            hook: label,
            executions: i64::MAX,
            blocked: i64::MAX,
            total_ns: i64::MAX,
            max_ns: i64::MAX,
        };
        MAX_RULE_OVERHEAD_SAMPLES_PER_REQUEST
    ];
    let telemetry = serde_json::to_value(RuleOverheadTelemetryRequest {
        application_id: &ident.app_id,
        environment_id: &ident.environment_id,
        agent_id: &ident.agent_id,
        samples: &samples,
    })
    .unwrap();

    for (name, body) in [
        ("batch", batch),
        ("fallback", fallback),
        ("heartbeat", heartbeat),
        ("registration", registration),
        ("telemetry", telemetry),
    ] {
        assert_upload_golden(name, &body.to_string());
    }
}

fn assert_upload_golden(name: &str, actual: &str) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../api/internal/httpapi/testdata/daemon_uploads")
        .join(format!("{name}.json"));
    if updating() {
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, format!("{actual}\n")).unwrap();
        return;
    }
    let golden = fs::read_to_string(&file).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert!(
        golden.trim_end_matches('\n') == actual,
        "daemon_uploads/{name}.json no longer matches what the daemon uploads. If the change is \
         intended, regenerate with OHMYRASP_CONTRACTS_UPDATE=1 cargo test, review the diff, and \
         run the API's edge test (go test ./internal/httpapi/)."
    );
}

/// `control/hand-edited/*.json`: documents an operator edited by hand to a spelling of the mode
/// the agents accept. The daemon must read each one as the manifest says (not reinitialise it)
/// and write the canonical word the next time it writes the file.
#[test]
fn the_daemon_reads_the_hand_edited_control_documents_and_writes_the_canonical_mode() {
    let dir = contracts().join("control/hand-edited");
    let text = fs::read_to_string(dir.join("expected.properties")).unwrap();
    let manifest: std::collections::BTreeMap<String, String> = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (k, v) = l
                .split_once('=')
                .unwrap_or_else(|| panic!("not key=value: {l}"));
            (k.trim().to_string(), v.trim().to_string())
        })
        .collect();
    let documents = json_names(&dir);
    let in_manifest: BTreeSet<String> = manifest
        .keys()
        .filter_map(|k| k.strip_suffix(".mode").map(str::to_string))
        .collect();
    assert_eq!(
        in_manifest, documents,
        "expected.properties against hand-edited/*.json"
    );
    assert!(
        documents.len() >= 10,
        "the spellings are there: {documents:?}"
    );

    let names = |value: &str| -> Vec<String> {
        value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    };
    for name in &documents {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("control.json");
        let raw = fs::read(dir.join(format!("{name}.json"))).unwrap();
        crate::util::atomic_write_file(&path, &raw, 0o600).unwrap();
        let original: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();

        // A reinitialised file would hold the default mode and revision 1; every document here
        // has a higher revision, so a wiped document shows.
        let ctrl = Controller::load_or_init(&path, Mode::Off).unwrap();

        let state = ctrl.snapshot();
        assert_eq!(
            state.mode.as_str(),
            manifest[&format!("{name}.mode")],
            "{name} mode"
        );
        assert_eq!(
            state.revision.to_string(),
            manifest[&format!("{name}.revision")],
            "{name} revision"
        );
        for (want, field) in [(false, "disabled"), (true, "enabled")] {
            let listed = names(&manifest[&format!("{name}.{field}")]);
            let held: Vec<String> = state
                .algorithms
                .iter()
                .filter(|(_, enabled)| **enabled == want)
                .map(|(n, _)| n.clone())
                .collect();
            assert_eq!(held, listed, "{name} {field} switches");
        }
        // `outside_request`: a word the agents accept is written back canonical; a value nobody
        // accepts (the agents keep what they had) is kept as found; absent or null stays absent
        // (the agents keep their start-up value). The daemon never invents one.
        let outside = &manifest[&format!("{name}.outside_request")];
        let found = original.get("outside_request").filter(|v| !v.is_null());
        let expected_member = match (found, outside.as_str()) {
            (None, _) => None,
            (Some(kept), "unknown") => Some(kept.clone()),
            (Some(_), word) => Some(Value::from(word)),
        };
        assert_eq!(
            state.outside_request, expected_member,
            "{name} outside_request"
        );
        // Rewritten with the canonical words and nothing else changed.
        let written: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            written["mode"],
            manifest[&format!("{name}.mode")].as_str(),
            "{name} rewritten mode"
        );
        assert_eq!(
            written.get("outside_request").cloned(),
            expected_member,
            "{name} rewritten outside_request"
        );
        for field in ["algorithms", "revision", "updated_at"] {
            assert_eq!(written[field], original[field], "{name} {field} kept");
        }
    }
}

fn json_names(dir: &Path) -> BTreeSet<String> {
    fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().into_string().unwrap();
            name.strip_suffix(".json").map(str::to_string)
        })
        .collect()
}

// ---- events ---------------------------------------------------------------

/// When the daemon ingested the line, in every parsed event of these tests.
const RECEIVED_AT: &str = "2026-06-06T12:00:01Z";

/// What the daemon reads from one golden event line.
struct Expect {
    file: &'static str,
    /// The `kind` the line has or the daemon infers from its `event` member.
    kind: &'static str,
    hook: &'static str,
    algorithm: &'static str,
    action: &'static str,
    confidence: i64,
    latency_us: Option<i64>,
    /// The `timestamp` the daemon parsed, as RFC 3339: a string as written, the backports'
    /// epoch milliseconds converted. Empty for a line with none, such as a start line.
    timestamp: &'static str,
    severity: &'static str,
    /// How the daemon distinguishes attacks, audit observations and operational records.
    class: EventClass,
}

#[rustfmt::skip]
fn expectations() -> Vec<Expect> {
    use EventClass::{Detection, Diagnostic, Lifecycle, Observation, Telemetry};
    let e = |file, kind, hook, algorithm, action, confidence, latency_us, timestamp, severity, class| Expect {
        file, kind, hook, algorithm, action, confidence, latency_us, timestamp, severity, class,
    };
    let at = "2026-01-01T00:00:00Z";
    vec![
        e("backport/observation-module-cache.json", "observation", "FileOutputStream.open", "java8_file_script_write", "observe", 90, None, at, "low", Observation),
        e("backport/observation-html.json", "observation", "MultipartUpload.filename", "fileUpload_multipart_html", "observe", 82, None, at, "low", Observation),
        e("primary/detection-block-request.json", "detection", "readfile", "read_private", "block", 95, Some(1234), at, "critical", Detection),
        e("primary/detection-monitor-no-request.json", "detection", "readfile", "read_private", "monitor", 95, Some(1234), at, "critical", Detection),
        // The strings that mark a diagnostic, inside the escaped data of a detection: still a detection.
        e("primary/detection-reserved-strings.json", "detection", "attack", "known_attack", "monitor", 95, Some(1234), at, "critical", Detection),
        e("primary/telemetry.json", "telemetry", "http_request", "hook_latency", "observe", 0, Some(1234), at, "low", Telemetry),
        e("primary/telemetry-rule-timing.json", "telemetry", "", "", "", 0, None, at, "low", Telemetry),
        e("primary/lifecycle-start.json", "lifecycle", "", "", "", 0, None, at, "low", Lifecycle),
        // The backports write `"event":"ohmyrasp-detection"` and no `kind`, and the time as epoch
        // milliseconds.
        // javaN is a fixture placeholder. Only real agent identifiers qualify below.
        e("backport/detection-background.json", "detection", "FileOutputStream.open", "javaN_file_script_write", "log", 90, None, at, "critical", Detection),
        e("backport/detection-block-request.json", "detection", "ProcessBuilder.start", "javaN_command_execution_shell_meta", "block", 85, None, at, "high", Detection),
        e("backport/detection-monitor-no-request.json", "detection", "ProcessBuilder.start", "javaN_command_execution_exploit_primitive", "log", 95, None, at, "critical", Detection),
        e("backport/detection-reserved-strings.json", "detection", "ProcessBuilder.start", "javaN_command_execution_exploit_primitive", "log", 95, None, at, "critical", Detection),
        e("backport/telemetry.json", "telemetry", "http_request", "hook_latency", "observe", 0, Some(1234), at, "low", Telemetry),
        e("backport/telemetry-rule-timing.json", "telemetry", "", "", "", 0, None, at, "low", Telemetry),
        // The start line has no `kind` and no `timestamp`: the daemon reads it from its `event`
        // member as a lifecycle line, which is not a detection.
        e("backport/agent-start-java8.json", "lifecycle", "", "", "", 0, None, "", "low", Lifecycle),
        e("backport/agent-start-java11.json", "lifecycle", "", "", "", 0, None, "", "low", Lifecycle),
        e("backport/agent-start-java17.json", "lifecycle", "", "", "", 0, None, "", "low", Lifecycle),
        // A hook that did not apply, and the line that says no more are written: no `algorithm` or
        // `action`, so neither is a detection. The backports name them in `event`, not `kind`.
        e("primary/diagnostic-hook-miss.json", "diagnostic", "", "", "", 0, None, at, "low", Diagnostic),
        e("primary/diagnostic-hook-miss-suppressed.json", "diagnostic", "", "", "", 0, None, at, "low", Diagnostic),
        e("primary/diagnostic-hook-failure.json", "diagnostic", "UseFile", "", "", 0, None, at, "low", Diagnostic),
        e("primary/diagnostic-control-refused.json", "diagnostic", "", "", "", 0, None, at, "low", Diagnostic),
        e("backport/hook-miss.json", "diagnostic", "", "", "", 0, None, at, "low", Diagnostic),
        e("backport/hook-miss-suppressed.json", "diagnostic", "", "", "", 0, None, at, "low", Diagnostic),
    ]
}

fn golden_events() -> Vec<(String, String)> {
    let mut found = Vec::new();
    for dir in ["primary", "backport"] {
        let path = contracts().join("events").join(dir);
        let mut names: Vec<_> = fs::read_dir(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".json"))
            .collect();
        names.sort();
        for name in names {
            let text = fs::read_to_string(path.join(&name)).unwrap();
            let line = text.strip_suffix('\n').unwrap_or(&text);
            assert!(!line.contains('\n'), "events/{dir}/{name} is one line");
            // The cache rule accepts only real backport lines. Use Java 8 for
            // the shared routing/schema suite and exercise all lines below.
            let example = if dir == "backport" && name == "observation-module-cache.json" {
                line.replace("javaN_file_script_write", "java8_file_script_write")
            } else {
                line.to_owned()
            };
            found.push((format!("{dir}/{name}"), example));
        }
    }
    found
}

fn identity() -> CloudIdentity {
    CloudIdentity {
        app_id: "app1".into(),
        environment_id: "env1".into(),
        agent_id: "agent1".into(),
        policy_id: Some("pol1".into()),
        policy_version: 3,
    }
}

/// The policy [`identity`] names, as the events received under it keep it.
fn policy() -> crate::identity_store::PolicyRef {
    crate::identity_store::PolicyRef {
        id: Some("pol1".into()),
        version: 3,
    }
}

#[test]
fn every_golden_event_line_parses_to_what_the_daemon_reads() {
    let expectations = expectations();
    let events = golden_events();
    let listed: BTreeSet<&str> = expectations.iter().map(|e| e.file).collect();
    let on_disk: BTreeSet<&str> = events.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        on_disk, listed,
        "events/** against the expectations in contract_tests.rs"
    );

    for (name, line) in &events {
        let want = expectations.iter().find(|e| e.file == name).unwrap();
        let event = AgentEvent::parse_line(7, RECEIVED_AT.into(), line)
            .unwrap_or_else(|| panic!("{name}: the daemon rejects the line"));
        assert_eq!(event.kind, want.kind, "{name} kind");
        assert_eq!(event.hook, want.hook, "{name} hook");
        assert_eq!(event.algorithm, want.algorithm, "{name} algorithm");
        assert_eq!(event.action, want.action, "{name} action");
        assert_eq!(event.confidence, want.confidence, "{name} confidence");
        assert_eq!(event.latency_us, want.latency_us, "{name} latency_us");
        assert_eq!(event.timestamp, want.timestamp, "{name} timestamp");
        assert_eq!(event.severity(), want.severity, "{name} severity");
        assert_eq!(event.class(), want.class, "{name} class");
        assert_eq!(
            event.is_detection(),
            want.class == EventClass::Detection,
            "{name} is_detection"
        );
        assert_eq!(event.is_block(), want.action == "block", "{name} is_block");
        assert_eq!(
            event.raw,
            serde_json::from_str::<Value>(line).unwrap(),
            "{name} raw line kept verbatim"
        );
    }
}

#[test]
fn module_cache_audit_on_each_backport_line() {
    let path = contracts().join("events/backport/observation-module-cache.json");
    let template = fs::read_to_string(path).unwrap();
    assert!(
        AgentEvent::parse_line(7, RECEIVED_AT.into(), &template)
            .unwrap()
            .is_detection()
    );
    for line in ["java8", "java11", "java17"] {
        let algorithm = format!("{line}_file_script_write");
        let text = template.replace("javaN_file_script_write", &algorithm);
        let event = AgentEvent::parse_line(7, RECEIVED_AT.into(), &text).unwrap();
        assert_eq!(event.class(), EventClass::Observation);
        let item = event.to_cloud_batch_item(Some(&policy()), "cache").unwrap();
        assert_eq!(item.algorithm, algorithm);
        assert_eq!(item.event_type, "hook");
        assert_eq!(item.severity, "low");
        for field in ["path", "member", "decision_basis"] {
            assert_eq!(
                item.attributes[&format!("detail.{field}")],
                event.raw["details"][field]
            );
        }
    }
}

#[test]
fn deployment_severity_on_each_backport_line() {
    let (_, template) = golden_events()
        .into_iter()
        .find(|(name, _)| name == "backport/detection-background.json")
        .unwrap();
    for line in ["java8", "java11", "java17"] {
        let raw = template.replace("javaN_", &format!("{line}_"));
        let event = AgentEvent::parse_line(7, RECEIVED_AT.into(), &raw).unwrap();
        assert_eq!(event.severity(), "high", "{line}");
        assert_eq!(event.confidence, 90);
        assert!(!event.is_block());
    }
}

/// The writers escape what an application controls, so the strings the daemon reads at the top level
/// to recognise a diagnostic (`"kind":"diagnostic"`, `"event":"ohmyrasp-hook-miss"`) can only be
/// inside a string of a detection. The two fixtures hold them there, written by the real writers;
/// the daemon reads their top level only and keeps them detections, recorded and uploaded.
#[test]
fn reserved_strings_inside_escaped_detection_data_do_not_make_a_diagnostic() {
    for name in [
        "primary/detection-reserved-strings.json",
        "backport/detection-reserved-strings.json",
    ] {
        let (_, line) = golden_events()
            .into_iter()
            .find(|(file, _)| file == name)
            .unwrap_or_else(|| panic!("{name} is missing"));
        for reserved in [
            r#"\"kind\":\"diagnostic\""#,
            r#"\"event\":\"ohmyrasp-hook-miss\""#,
            r#"\"diagnostic\":\"hook_miss\""#,
        ] {
            assert!(
                line.contains(reserved),
                "{name} holds {reserved} inside a string of the detection: {line}"
            );
        }
        let event = AgentEvent::parse_line(7, RECEIVED_AT.into(), &line).unwrap();
        assert_eq!(event.class(), EventClass::Detection, "{name}");
        assert!(
            event.raw.get("diagnostic").is_none(),
            "{name}: no top-level member"
        );
        assert_ne!(
            event.raw.get("kind").and_then(Value::as_str),
            Some("diagnostic"),
            "{name}"
        );

        let store = EventStore::new(10);
        let mut offered = 0;
        crate::route(event, &store, |_| offered += 1);
        let stats = store.stats();
        assert_eq!(
            (offered, stats.detections, stats.retained),
            (1, 1, 1),
            "{name}"
        );
        assert_eq!(stats.diagnostics, 0, "{name}");
    }
}

/// What the daemon uploads for detections and observations, and nothing the agent
/// redacted. Telemetry is never uploaded (`main.rs` routes it to the latency panel only).
#[test]
fn golden_detection_and_observation_uploads_match_the_schema() {
    let expectations = expectations();
    for (name, line) in golden_events() {
        let event = AgentEvent::parse_line(7, RECEIVED_AT.into(), &line).unwrap();
        let want = expectations.iter().find(|e| e.file == name).unwrap();
        let expected_type = match want.class {
            EventClass::Detection => "attack",
            EventClass::Observation => "hook",
            _ => continue,
        };
        let item = event.to_cloud_batch_item(Some(&policy()), "").unwrap();
        assert_eq!(item.event_type, expected_type, "{name}");
        assert_eq!(item.severity, want.severity, "{name}");
        let body = item.to_single_event_body(&identity());
        if event.is_detection() {
            assert_eq!(body, event.to_cloud_attack(&identity()), "{name}");
        }
        let raw: Value = serde_json::from_str(&line).unwrap();

        openapi::assert_matches("SecurityEventInput", &body);

        assert_eq!(
            body["hook"],
            raw["hook"].as_str().unwrap_or(""),
            "{name} hook"
        );
        assert_eq!(
            body["algorithm"],
            raw["algorithm"].as_str().unwrap_or(""),
            "{name} algorithm"
        );
        let message = raw["message"]
            .as_str()
            .filter(|m| !m.is_empty())
            .unwrap_or("agent event");
        assert_eq!(body["message"], message, "{name} message");
        // Every detection line has a time, so `occurred_at` is the time the agent wrote and not
        // the time the daemon read the line.
        assert_eq!(body["occurred_at"], want.timestamp, "{name} occurred_at");
        assert_ne!(body["occurred_at"], RECEIVED_AT, "{name} occurred_at");

        let attributes = body["attributes"].as_object().unwrap();
        assert_eq!(
            attributes["action"],
            raw["action"].as_str().unwrap_or(""),
            "{name} action"
        );
        assert_eq!(
            attributes["confidence"],
            raw["confidence"].as_i64().unwrap_or(0),
            "{name} confidence"
        );
        assert_eq!(
            attributes.get("latency_us"),
            raw.get("latency_us"),
            "{name} latency_us"
        );
        for (key, value) in raw
            .get("details")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            assert_eq!(
                attributes[&format!("detail.{key}")],
                *value,
                "{name} detail.{key}"
            );
        }
        for key in ["method", "uri", "query", "remote_addr"] {
            assert_eq!(
                attributes.get(&format!("request.{key}")),
                raw.get("request").and_then(|r| r.get(key)),
                "{name} request.{key}"
            );
        }
        // Parameters and headers stay local: only the method, URI, query string and peer are forwarded.
        let members: BTreeSet<&String> = attributes
            .keys()
            .filter(|k| k.starts_with("request."))
            .collect();
        assert!(
            members.iter().all(|k| [
                "request.method",
                "request.uri",
                "request.query",
                "request.remote_addr"
            ]
            .contains(&k.as_str())),
            "{name}: {members:?}"
        );
    }
}

/// Only detections reach the attack log and its callback. The WAL path for
/// observations and diagnostics runs separately, before local routing.
#[test]
fn only_golden_detections_are_recorded_as_attacks() {
    let expectations = expectations();
    for (name, line) in golden_events() {
        let want = expectations.iter().find(|e| e.file == name).unwrap();
        let store = EventStore::new(10);
        let mut offered = Vec::new();
        let event = AgentEvent::parse_line(7, RECEIVED_AT.into(), &line).unwrap();
        crate::route(event, &store, |event| offered.push(event));

        let stats = store.stats();
        let is_detection = want.class == EventClass::Detection;
        assert_eq!(offered.len(), usize::from(is_detection), "{name} offered");
        assert_eq!(
            stats.detections,
            u64::from(is_detection),
            "{name} detections"
        );
        assert_eq!(stats.total, u64::from(is_detection), "{name} total");
        assert_eq!(
            stats.observations,
            u64::from(want.class == EventClass::Observation),
            "{name} observations"
        );
        assert_eq!(
            stats.retained,
            usize::from(is_detection),
            "{name} attack log"
        );
        assert_eq!(
            stats.blocks,
            u64::from(is_detection && want.action == "block"),
            "{name} blocks"
        );
        assert_eq!(
            stats.telemetry,
            u64::from(want.class == EventClass::Telemetry),
            "{name} telemetry"
        );
        assert!(stats.ignored_kinds.is_empty(), "{name} is a known kind");
        // A diagnostic is counted in the status view; the suppressed line only sets the flag, and
        // a failure of the agent itself is no miss.
        let is_diagnostic = want.class == EventClass::Diagnostic;
        let suppressed = name.contains("suppressed");
        let is_miss = is_diagnostic && name.contains("hook-miss") && !suppressed;
        assert_eq!(
            stats.diagnostics,
            u64::from(is_diagnostic),
            "{name} diagnostics"
        );
        assert_eq!(
            stats.hook_misses.len(),
            usize::from(is_miss),
            "{name} hook_misses"
        );
        assert_eq!(
            stats.hook_misses_suppressed,
            is_diagnostic && suppressed,
            "{name} hook_misses_suppressed"
        );
        assert_eq!(stats.hook_misses_dropped, 0, "{name} hook_misses_dropped");
        if want.class == EventClass::Lifecycle {
            let agent = stats
                .agent
                .unwrap_or_else(|| panic!("{name}: no agent entry"));
            if name == "primary/lifecycle-start.json" {
                assert_eq!(agent.line, "java21", "{name} line");
                assert_eq!(agent.java_version, "21.0.0", "{name} java_version");
            } else {
                assert_eq!(
                    agent.line,
                    name.trim_start_matches("backport/agent-start-")
                        .trim_end_matches(".json")
                );
                assert_eq!(agent.java_version, "1.8.0_402", "{name} java_version");
            }
            assert_eq!(agent.seen_at, RECEIVED_AT, "{name} seen_at");
        } else {
            assert!(
                stats.agent.is_none(),
                "{name}: only a start line describes the agent"
            );
        }
    }
}

/// A hook-miss line says the same things whichever writer it comes from, and the suppressed lines are told apart from it.
#[test]
fn the_two_writers_hook_miss_lines_read_the_same() {
    let events: std::collections::BTreeMap<String, String> = golden_events().into_iter().collect();
    let read = |name: &str| {
        AgentEvent::parse_line(7, RECEIVED_AT.into(), &events[name])
            .unwrap_or_else(|| panic!("{name}: the daemon rejects the line"))
    };
    let primary = read("primary/diagnostic-hook-miss.json");
    let backport = read("backport/hook-miss.json");
    let (p, b) = (primary.hook_miss().unwrap(), backport.hook_miss().unwrap());
    assert_eq!(p.format, DiagnosticFormat::Primary);
    assert_eq!(b.format, DiagnosticFormat::Backport);
    for (miss, unit, class, looked_for, found, jar) in [
        (
            &p,
            "EvaluateHookModule",
            "org.apache.struts2.ognl.OgnlUtil",
            "getValue(Ljava/lang/String;Ljava/util/Map;Ljava/lang/Object;)Ljava/lang/Object;",
            "getValue(Ljava/util/function/Supplier;Ljava/util/Map;Ljava/lang/Object;)Ljava/lang/Object;",
            "struts2-core-9.9.9.jar",
        ),
        (
            &b,
            "JavaNJdbcTransformer",
            "org.apache.ibatis.executor.statement.BaseStatementHandler",
            "prepare(Ljava/sql/Connection;Ljava/lang/Integer;)Ljava/sql/Statement;",
            "prepare(Ljava/sql/Connection;Ljava/time/Duration;)Ljava/sql/Statement;",
            "mybatis-9.9.9.jar",
        ),
    ] {
        assert_eq!(miss.unit, unit);
        assert_eq!(miss.class, class);
        assert_eq!(miss.reason, "no_agent_call");
        assert_eq!(miss.exception, None);
        assert_eq!(miss.looked_for, [looked_for]);
        assert_eq!(miss.found, [found]);
        assert_eq!(miss.code_source.as_deref(), Some(jar));
        let path = format!("/opt/app/lib/{jar}");
        assert_eq!(miss.code_source_path.as_deref(), Some(path.as_str()));
        assert_eq!(miss.implementation_version.as_deref(), Some("9.9.9"));
    }
    assert!(!primary.is_hook_miss_suppressed() && !backport.is_hook_miss_suppressed());

    for name in [
        "primary/diagnostic-hook-miss-suppressed.json",
        "backport/hook-miss-suppressed.json",
    ] {
        let event = read(name);
        assert!(event.is_hook_miss_suppressed(), "{name}");
        assert!(event.hook_miss().is_none(), "{name}");
        assert_eq!(event.raw["limit"], 32, "{name} limit");
    }
}

/// The redaction the agent applies to `parameters` and `headers` reaches the daemon intact and is
/// not undone on the way to the cloud.
#[test]
fn the_redacted_request_is_not_uploaded_with_its_secrets() {
    let line = golden_events()
        .into_iter()
        .find(|(n, _)| n == "primary/detection-block-request.json")
        .unwrap()
        .1;
    let event = AgentEvent::parse_line(7, RECEIVED_AT.into(), &line).unwrap();
    let request = &event.raw["request"];
    assert_eq!(
        request["parameters"]["password"],
        serde_json::json!(["[redacted]"])
    );
    assert_eq!(request["headers"]["authorization"], "Bearer [redacted]");
    assert_eq!(request["headers"]["cookie"], "[redacted]");

    let uploaded = event.to_cloud_attack(&identity()).to_string();
    assert!(
        !uploaded.contains("eyJhbGci"),
        "the bearer token is not uploaded"
    );
    assert!(
        !uploaded.contains("JSESSIONID"),
        "the cookie is not uploaded"
    );
    // The agent redacts the values of sensitive parameters inside the query string as well, so
    // the `request.query` the daemon uploads has the marker where the password was.
    assert_eq!(
        event.to_cloud_attack(&identity())["attributes"]["request.query"],
        "folder=reports&password=[redacted]"
    );
    assert!(
        !uploaded.contains("hunter2"),
        "the password in the query string is not uploaded"
    );
}

#[test]
fn golden_rule_timing_and_lifecycle_metadata_parse_for_primary_and_backport() {
    let events = golden_events();
    for name in [
        "primary/telemetry-rule-timing.json",
        "backport/telemetry-rule-timing.json",
    ] {
        let (_, line) = events.iter().find(|(n, _)| n == name).unwrap();
        let event = AgentEvent::parse_line(1, RECEIVED_AT.into(), line).unwrap();
        assert_eq!(event.class(), EventClass::Telemetry, "{name}");
        let batch = event
            .rule_timing()
            .unwrap_or_else(|| panic!("{name} must parse as rule_timing"));
        assert_eq!(batch.window_ms, 30_000, "{name}");
        assert_eq!(
            batch.bucket_start.as_deref(),
            Some("2026-01-01T00:00:00Z"),
            "{name} source minute bucket"
        );
        assert_eq!(batch.rules.len(), 1, "{name}");
        assert_eq!(batch.rules[0].hook, "sql", "{name}");
        let rule = if name.starts_with("primary") {
            "query_grammar"
        } else {
            "sql_userinput"
        };
        assert_eq!(batch.rules[0].algorithm, rule, "{name}");
        assert_eq!(batch.rules[0].executions, 2, "{name}");
        assert_eq!(batch.rules[0].blocked, 1, "{name}");
        assert_eq!(batch.rules[0].total_ns, 15_000, "{name}");
        assert_eq!(batch.rules[0].max_ns, 10_000, "{name}");
    }

    let (_, primary_start) = events
        .iter()
        .find(|(n, _)| n == "primary/lifecycle-start.json")
        .unwrap();
    let start_event = AgentEvent::parse_line(2, RECEIVED_AT.into(), primary_start).unwrap();
    let primary_info = start_event.agent_info();
    assert_eq!(primary_info.line, "java21");
    assert_eq!(primary_info.java_version, "21.0.0");
    assert_eq!(primary_info.startup_mode.as_deref(), Some("block"));
    assert_eq!(
        primary_info.startup_outside_request.as_deref(),
        Some("block")
    );

    for name in [
        "backport/agent-start-java8.json",
        "backport/agent-start-java11.json",
        "backport/agent-start-java17.json",
    ] {
        let (_, line) = events.iter().find(|(n, _)| n == name).unwrap();
        let ev = AgentEvent::parse_line(3, RECEIVED_AT.into(), line).unwrap();
        let info = ev.agent_info();
        assert!(!info.line.is_empty(), "{name}");
        assert!(
            info.startup_mode.is_some(),
            "{name} must expose startup_mode"
        );
        assert!(
            info.startup_outside_request.is_some(),
            "{name} must expose startup_outside_request"
        );
    }
}
