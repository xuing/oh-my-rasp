//! The budget the control plane accepts a policy version under, replayed through the daemon: a
//! document served at that budget installs through the production pull and install path on the
//! reference host ([`crate::contract_tests::reference_host`]), and a restart reads it back.

use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::{BatchMock, make_harness, mock_batch_control_plane, open_state, queue_policy};
use crate::cloud::CloudClient;
use crate::config::CloudConfig;
use crate::control::{Controller, MAX_CONTROL_BYTES, Mode};
use crate::identity_store::{DocumentPolicy, document_policy};

/// What the API keeps for the served document besides its rules: `api/internal/control`
/// `PolicyDocumentEnvelopeBytes`. Only the API holds it (`control/limits.properties` does not);
/// the rules cost what the control file's limit leaves after it and `control_envelope_bytes`.
const SERVED_DOCUMENT_ENVELOPE_BYTES: usize = 2 << 10;

/// The largest rules document the API accepts, in compact bytes: `api/internal/control`
/// `MaxEncodedRulesBytes`.
const MAX_COMPACT_RULES_BYTES: usize = 512 << 10;

/// Hook for the document the API's own boundary test serves at the budget: the exact bytes of
/// the response body, written under `api/` by the API's half of this round. While no file is
/// there, the document derived below stands alone.
const API_SERVED_POLICY_AT_BUDGET: &str =
    "../api/internal/httpapi/testdata/served_policy_at_budget.json";

/// What `text` costs as part of the control file's JSON string: its length, plus one for each
/// quote, backslash and newline. An encoded document holds no other byte the string escapes: its
/// one raw control character is the encoder's final newline.
fn escaped_cost(text: &str) -> usize {
    text.len()
        + text
            .bytes()
            .filter(|b| matches!(b, b'"' | b'\\' | b'\n'))
            .count()
}

/// The rules member as the API's encoder writes it (Go's `encoding/json`: U+2028 as `\u2028`,
/// `<` and `>` as `\u003c` and `\u003e`, control characters escaped, other non-ASCII as UTF-8),
/// costing exactly `cost` in the control file. One rule mixes every kind of escape; the other
/// is padded with escaped quotes, which cost four bytes in the file for two in the document.
fn rules_costing(cost: usize) -> String {
    let mixed = r#"{"action":"block","algorithm":"sql_userinput","description":"tab\tline\ncontrol\u0001 é 😀 sep\u2028 \u003cscript\u003e back\\slash \"quoted\"","expression":"algorithm == \"sql_userinput\"","hook":"sql","id":"rul_mixed","name":"Mixed","severity":"high","tags":["edge"]}"#;
    let padded = |padding: &str| {
        format!(
            r#"[{mixed},{{"action":"log","algorithm":"sql_userinput","description":"{padding}","expression":"true","hook":"sql","id":"rul_pad","name":"Pad","severity":"low","tags":[]}}]"#
        )
    };
    let left = cost - escaped_cost(&padded(""));
    let padding = format!("{}{}", r#"\""#.repeat(left / 4), "a".repeat(left % 4));
    padded(&padding)
}

/// The document the API serves for a version whose rules are `rules`, holding around them
/// exactly what the API reserves for that. It is the recorded active answer
/// (`api/internal/httpapi/testdata/agent_contract/policy_active.json`) with what the API's
/// envelope test serves besides (a 20-byte policy id, the widest version and timestamps, the
/// default decision model, which an operator enabled on every semantic hook, so the agents'
/// projection of it is the reference host's) and an allowlist entry an operator stored, as long
/// as the rest of the reservation.
fn served_document(rules: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../api/internal/httpapi/testdata/agent_contract/policy_active.json");
    let recorded: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut body = recorded["body"].clone();
    body["policy_id"] = json!("pol_0123456789abcdef");
    body["version"] = json!(2_147_483_647);
    body["created_at"] = json!("2026-12-20T00:00:00.123456789Z");
    body["published_at"] = json!("2026-12-20T00:00:00.123456789Z");
    body["config"]["decision_model"] = json!({
        "api_key_configured": false,
        "block_threshold": 0.85,
        "enabled": true,
        "enabled_hooks": crate::decision::SEMANTIC_HOOKS,
        "endpoint": "https://api.typesafe.ai/v1/systemone",
        "fail_mode": "open",
        "log_threshold": 0.5,
        "model": "jev-latest",
        "provider": "jev",
        "require_suspicious": true,
        "timeout_ms": 1500,
        "trigger_mode": "suspicious_miss",
        "uri_allowlist": [],
        "uri_excludelist": [],
    });
    body["rules"] = json!("__RULES__");
    let mut with_entry = |entry: &str| {
        body["config"]["allowlist"]["entries"] = json!([entry]);
        format!("{}\n", body).replace(r#""__RULES__""#, rules)
    };
    let around = escaped_cost(&with_entry("")) - escaped_cost(rules);
    with_entry(&"a".repeat(SERVED_DOCUMENT_ENVELOPE_BYTES - around))
}

/// What the control file has for a served document: its limit less what the daemon writes
/// around the policy.
fn document_budget() -> usize {
    let limits = crate::contract_tests::limits();
    let max: usize = limits["max_control_bytes"].parse().unwrap();
    let envelope: usize = limits["control_envelope_bytes"].parse().unwrap();
    max - envelope
}

/// The documents served at the budget: the one derived from the contract here, and the API's
/// own when its boundary test has written it.
fn documents_at_budget() -> Vec<(&'static str, String)> {
    let rules_budget = document_budget() - SERVED_DOCUMENT_ENVELOPE_BYTES;
    let rules = rules_costing(rules_budget);
    assert_eq!(escaped_cost(&rules), rules_budget);
    assert!(rules.len() <= MAX_COMPACT_RULES_BYTES, "{}", rules.len());
    assert!(
        serde_json::from_str::<Value>(&rules).is_ok(),
        "the rules are JSON"
    );
    let derived = served_document(&rules);
    assert_eq!(escaped_cost(&derived), document_budget());
    let mut documents = vec![("derived from the contract", derived)];
    let api = Path::new(env!("CARGO_MANIFEST_DIR")).join(API_SERVED_POLICY_AT_BUDGET);
    match std::fs::read_to_string(&api) {
        Ok(text) => documents.push(("served by the API's boundary test", text)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => eprintln!(
            "{} is not there yet: only the derived document is replayed",
            api.display()
        ),
        Err(err) => panic!("reading {}: {err}", api.display()),
    }
    documents
}

/// A document served at the budget installs on the reference host through the pull and install
/// path the daemon runs (the decision broker attached, its evaluate endpoint bound), the agents
/// get the decision model the document serves, the control file stays within what they read,
/// and a restart reads the same policy back as installed.
#[tokio::test]
async fn a_policy_served_at_the_budget_installs_on_the_reference_host_and_survives_a_restart() {
    for (origin, served) in documents_at_budget() {
        let DocumentPolicy::Named(named) = document_policy(&served) else {
            panic!("the document {origin} names its policy");
        };
        let cost = escaped_cost(&served);
        let rules_budget = document_budget() - SERVED_DOCUMENT_ENVELOPE_BYTES;
        assert!(
            cost > rules_budget,
            "{origin}: the document costs {cost} bytes, no more than its rules alone may"
        );
        let mock = Arc::new(Mutex::new(BatchMock::default()));
        let addr = mock_batch_control_plane(mock.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (path, controller) = crate::contract_tests::reference_host(dir.path());
        let host_projection = serde_json::to_value(controller.snapshot().decision_model).unwrap();
        let controller = Arc::new(controller);
        let broker = crate::decision::DecisionBroker::disabled();
        broker.set_bound_addr("127.0.0.1:9".parse().unwrap());
        controller.attach_decision_broker(Arc::new(broker));
        queue_policy(&mock, std::slice::from_ref(&served));
        {
            let (mut control, _shipper, _outbox, _status) =
                make_harness(dir.path(), addr, Some(controller.clone()));
            control.ensure_registered().await;
            assert_eq!(
                control.installed.current(),
                Some(named.clone()),
                "{origin}: {:?}",
                controller.status()
            );
        }
        let written = std::fs::read(&path).unwrap();
        assert!(
            written.len() <= MAX_CONTROL_BYTES,
            "{origin}: the control file is {} bytes",
            written.len()
        );
        // The whole projection the served document makes for the agents, threshold and
        // timeout included: the reference host's own differ, so one kept is told apart.
        let expected = {
            let broker = crate::decision::DecisionBroker::disabled();
            broker.set_bound_addr("127.0.0.1:9".parse().unwrap());
            serde_json::to_value(
                broker
                    .prepare_cloud_policy(Some(served.clone()))
                    .agent_control(),
            )
            .unwrap()
        };
        let projection =
            serde_json::from_slice::<Value>(&written).unwrap()["decision_model"].clone();
        assert_ne!(
            host_projection, expected,
            "{origin}: the host's own would pass unseen"
        );
        assert_eq!(projection, expected, "{origin}");

        drop(controller);
        let restarted = Controller::load_or_init(&path, Mode::Monitor).unwrap();
        assert_eq!(
            restarted.snapshot().policy.as_deref(),
            Some(served.as_str()),
            "{origin}"
        );
        assert_eq!(
            serde_json::to_value(&restarted.snapshot().decision_model).unwrap(),
            expected,
            "{origin}: after a restart"
        );
        let cfg = CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            ..CloudConfig::default()
        };
        let client = CloudClient::new(cfg.clone()).unwrap();
        let state = open_state(dir.path(), &cfg, &client, Some(&restarted));
        assert_eq!(state.installed.current(), Some(named), "{origin}");
    }
}
