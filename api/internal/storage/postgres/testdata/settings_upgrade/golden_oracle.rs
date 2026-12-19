//! Reads cloud policies as the daemon does and prints what it takes from their
//! config. Compiled into a copy of the daemon (decision/golden_oracle.rs); the
//! daemon's own code is untouched.
//!
//! GOLDEN_IN: one "<id><TAB><policy json>" per line. GOLDEN_OUT: one JSON
//! object per line. Each policy is offered to a broker with two different host
//! configurations, because what the daemon makes of a decision model patch can
//! depend on them.

use super::*;
use crate::control::OutsideRequest;
use serde_json::json;
use std::io::Write;

fn custom_host() -> DecisionModelConfig {
    DecisionModelConfig {
        enabled: false,
        provider: "generic_http".into(),
        endpoint: "https://host.example.com/score".into(),
        model: "host-model".into(),
        block_threshold: 0.9,
        log_threshold: 0.1,
        timeout_ms: 2000,
        fail_mode: "closed".into(),
        trigger_mode: "both".into(),
        require_suspicious: false,
        enabled_hooks: vec!["sql".into()],
        ..DecisionModelConfig::default()
    }
}

fn patch_json(patch: &DecisionModelPatch) -> Value {
    let mut out = serde_json::Map::new();
    macro_rules! member {
        ($name:literal, $field:ident) => {
            if let Some(value) = &patch.$field {
                out.insert($name.into(), json!(value));
            }
        };
    }
    member!("enabled", enabled);
    member!("provider", provider);
    member!("endpoint", endpoint);
    member!("model", model);
    member!("block_threshold", block_threshold);
    member!("log_threshold", log_threshold);
    member!("timeout_ms", timeout_ms);
    member!("fail_mode", fail_mode);
    member!("trigger_mode", trigger_mode);
    member!("require_suspicious", require_suspicious);
    member!("enabled_hooks", enabled_hooks);
    member!("uri_allowlist", uri_allowlist);
    member!("uri_excludelist", uri_excludelist);
    Value::Object(out)
}

#[test]
fn golden_readings() {
    let (Ok(input), Ok(output)) = (std::env::var("GOLDEN_IN"), std::env::var("GOLDEN_OUT")) else {
        return;
    };
    let mut out = std::fs::File::create(output).expect("output file");
    for line in std::fs::read_to_string(input).expect("input file").lines() {
        let (id, policy) = line.split_once('\t').expect("id and policy");
        let doc: Value = serde_json::from_str(policy).expect("policy json");
        let outside_request = OutsideRequest::of_policy(policy).map(OutsideRequest::as_str);

        // What the broker decodes the model into, the way prepare_cloud_policy
        // does it: the credential members go first.
        let model = doc.get("config").and_then(|c| c.get("decision_model")).cloned();
        let decision_model = match model {
            None => json!({"present": false}),
            Some(mut value) => {
                if let Some(object) = value.as_object_mut() {
                    object.remove("api_key");
                    object.remove("clear_api_key");
                }
                match serde_json::from_value::<DecisionModelPatch>(value) {
                    Ok(patch) => {
                        let mut refused = serde_json::Map::new();
                        for (name, host) in [("default", DecisionModelConfig::default()), ("custom", custom_host())] {
                            let broker = DecisionBroker::new(host).expect("broker");
                            let pending = broker.prepare_cloud_policy(Some(policy.to_string()));
                            refused.insert(name.into(), json!(pending.rejection_reason()));
                        }
                        json!({"present": true, "patch": patch_json(&patch), "refused_by_host": refused})
                    }
                    Err(error) => json!({"present": true, "decode_error": error.to_string()}),
                }
            }
        };
        let reading = json!({"id": id, "daemon": {"outside_request": outside_request, "decision_model": decision_model}});
        writeln!(out, "{reading}").expect("write");
    }
}
