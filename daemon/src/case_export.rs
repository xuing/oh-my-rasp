//! Sanitized offline regression-case exporter for the local daemon console
//! (`GET /api/events/export-cases`).
//!
//! Converts in-memory ring detection events (including semantic broker observations)
//! into strictly secret-redacted feedback cases consumed by `scripts/import_feedback.py`.

use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::model::{AgentEvent, EventClass};
use crate::peer;
use crate::util::now_rfc3339;

const REDACTED: &str = "<REDACTED>";

#[derive(Debug, Deserialize)]
pub struct ExportCasesQuery {
    pub limit: Option<usize>,
    pub kind: Option<String>,
    pub hook: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ExportedCase {
    pub schema_version: u32,
    pub source: &'static str,
    pub kind: String,
    pub event_id: String,
    pub case_name: String,
    pub hook: String,
    pub algorithm: String,
    pub rule_family: String,
    pub action: String,
    pub confidence: i64,
    pub message: String,
    pub attributes: Value,
    pub redacted_fields: Vec<String>,
    pub toml_preview: String,
    pub exported_at: String,
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    [
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "private_key",
        "credential",
        "session",
        "auth",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

static REDACTIONS: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
    [
        (r#"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"#, "<REDACTED>"),
        (r#"(?i)\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]+"#, "${1}<REDACTED>"),
        (r#"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@:]+:[^/\s@]*@"#, "${1}<REDACTED>@"),
        (r#"(?i)([?&](?:JSESSIONID|password|passwd|api_key|secret_key)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s&;,"'<>}\]]+)"#, "${1}<REDACTED>"),
        (r#"(?i)\b((?:JSESSIONID|password|passwd|api_key|secret_key)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s;,"'<>}\]]+)"#, "${1}<REDACTED>"),
        (r#"\beyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+"#, "<REDACTED>"),
        (r#"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"#, "<REDACTED>"),
        (r#"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"#, "<REDACTED>"),
    ]
    .into_iter()
    .map(|(pattern, replacement)| (Regex::new(pattern).expect("valid redaction pattern"), replacement))
    .collect()
});

/// `text` without the secrets that an exported case leaves out.
pub fn redact(text: &str) -> String {
    redact_string(text, "", &mut BTreeSet::new())
}

fn redact_string(input: &str, field: &str, redacted: &mut BTreeSet<String>) -> String {
    let mut out = input.to_owned();
    for (pattern, replacement) in REDACTIONS.iter() {
        if let std::borrow::Cow::Owned(value) = pattern.replace_all(&out, *replacement) {
            redacted.insert(field.to_owned());
            out = value;
        }
    }
    out
}

fn redact_value(val: &Value, path: &str, redacted: &mut BTreeSet<String>, depth: usize) -> Value {
    if depth > 8 {
        return Value::Null;
    }
    match val {
        Value::String(s) => Value::String(redact_string(s, path, redacted)),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let key = redact_string(k, path, redacted);
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if is_sensitive_key(k) {
                    redacted.insert(child);
                    out.insert(key, Value::String(REDACTED.to_string()));
                } else {
                    out.insert(key, redact_value(v, &child, redacted, depth + 1));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .enumerate()
                .map(|(i, item)| redact_value(item, &format!("{path}[{i}]"), redacted, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn is_semantic_event(ev: &AgentEvent) -> bool {
    if ev.algorithm.ends_with("_semantic_decision") {
        return true;
    }
    ev.raw
        .get("details")
        .and_then(Value::as_object)
        .is_some_and(|d| {
            d.contains_key("decision_probability") || d.contains_key("semantic_adjudication")
        })
}

fn strip_backport_prefix(algorithm: &str) -> String {
    for prefix in ["java8_", "java11_", "java17_"] {
        if let Some(rest) = algorithm.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    algorithm.to_string()
}

pub fn export_cases(events: &[AgentEvent], query: &ExportCasesQuery) -> Value {
    let kind = match query.kind.as_deref().map(str::trim) {
        Some("benign") => "benign".to_string(),
        _ => "attack".to_string(),
    };
    let semantic_only = query
        .source
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("semantic"));
    let exported_at = now_rfc3339();
    let mut cases = Vec::new();

    for ev in events {
        if ev.class() != EventClass::Detection {
            continue;
        }
        if semantic_only && !is_semantic_event(ev) {
            continue;
        }
        let mut redacted = BTreeSet::new();
        let msg = redact_string(&ev.message, "message", &mut redacted);
        let mut attrs_map = Map::new();
        if let Some(req) = ev.raw.get("request") {
            let mut req = redact_value(req, "request", &mut redacted, 0);
            if let Some(members) = req.as_object_mut() {
                let removed = peer::remove_from(members).into_iter();
                redacted.extend(removed.map(|path| format!("request.{path}")));
            }
            attrs_map.insert("request".to_string(), req);
        }
        if let Some(details) = ev.raw.get("details") {
            attrs_map.insert(
                "details".to_string(),
                redact_value(details, "details", &mut redacted, 0),
            );
        }
        let algorithm = redact_string(&ev.algorithm, "algorithm", &mut redacted);
        let hook = redact_string(&ev.hook, "hook", &mut redacted);
        let action = redact_string(&ev.action, "action", &mut redacted);
        let rule_family = strip_backport_prefix(&algorithm);
        let case_name = format!("daemon-{}-seq-{}", kind, ev.seq);
        let expect = if kind == "benign" { "allow" } else { "match" };
        let toml_preview = format!(
            "# Exported sanitized daemon case\n[[case]]\nname = {:?}\nkind = {:?}\nhook = {:?}\nrule_family = {:?}\nexpect = {:?}\n",
            case_name, kind, hook, rule_family, expect
        );
        cases.push(ExportedCase {
            schema_version: 1,
            source: "daemon",
            kind: kind.clone(),
            event_id: format!("daemon-seq-{}", ev.seq),
            case_name,
            hook,
            algorithm,
            rule_family,
            action,
            confidence: ev.confidence,
            message: msg,
            attributes: Value::Object(attrs_map),
            redacted_fields: redacted.into_iter().collect(),
            toml_preview,
            exported_at: exported_at.clone(),
        });
    }

    json!({
        "schema_version": 1,
        "count": cases.len(),
        "cases": cases,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_redaction_corpus() {
        // The API exports detector inputs as observed since events r3 and no
        // longer shares this corpus; the daemon's scrubbing export keeps it
        // until its export follows the API's (plan D6).
        let samples: Vec<[String; 2]> =
            serde_json::from_str(include_str!("../testdata/case_export_redaction.json")).unwrap();
        for [input, expected] in samples {
            let line = json!({"kind":"detection","hook":"request","algorithm":"request_scanner",
                "message":input,"details":{"query":input}})
            .to_string();
            let event = AgentEvent::parse_line(1, "2026-12-02T00:00:00Z".into(), &line).unwrap();
            let export = export_cases(
                &[event],
                &ExportCasesQuery {
                    kind: Some("benign".into()),
                    limit: None,
                    source: None,
                    hook: None,
                },
            );
            assert_eq!(export["cases"][0]["message"], expected);
            assert!(
                export["cases"][0]["redacted_fields"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("message"))
            );
            println!("EXPORT_SAMPLE {export}");
        }
    }

    /// Who sent the request is left out wherever the request says it, and the case names what it left out.
    #[test]
    fn an_exported_case_does_not_say_who_sent_the_request() {
        let line = json!({"kind":"detection","hook":"sql","algorithm":"sql_userinput","action":"log",
            "request":{"method":"GET","uri":"/api/orders","remote_addr":"203.0.113.7","headers":{
                "X-Forwarded-For":"203.0.113.7, 10.0.0.1","forwarded":"for=203.0.113.7","X-REAL-IP":"203.0.113.7",
                "user-agent":"curl/8.0"}},
            "details":{"query":"SELECT 1"}})
        .to_string();
        let event = AgentEvent::parse_line(1, "2026-12-02T00:00:00Z".into(), &line).unwrap();
        let export = export_cases(
            &[event],
            &ExportCasesQuery {
                kind: None,
                limit: None,
                source: None,
                hook: None,
            },
        );
        assert!(!export.to_string().contains("203.0.113.7"), "{export}");
        let case = &export["cases"][0];
        assert_eq!(
            case["attributes"]["request"],
            json!({"method":"GET","uri":"/api/orders","headers":{"user-agent":"curl/8.0"}})
        );
        assert_eq!(
            case["redacted_fields"],
            json!([
                "request.headers.X-Forwarded-For",
                "request.headers.X-REAL-IP",
                "request.headers.forwarded",
                "request.remote_addr"
            ])
        );
    }

    #[test]
    fn export_cases_redacts_secrets_and_filters_semantic_findings() {
        let line1 = r#"{"kind":"detection","hook":"sql","algorithm":"java8_sql_statement_injection","action":"block","confidence":95,"message":"Blocked Bearer tok123456 from alice@corp.example.com","request":{"method":"POST","uri":"/api/orders","headers":{"authorization":"Bearer secret-hdr","cookie":"JSESSIONID=abc"}},"details":{"query":"https://user:pass123@db.internal/app"}}"#;
        let line2 = r#"{"kind":"detection","hook":"command","algorithm":"command_semantic_decision","action":"log","confidence":88,"message":"Semantic observe","details":{"decision_probability":"0.710"}}"#;
        let ev1 = AgentEvent::parse_line(1, "2026-12-02T00:00:00Z".into(), line1).unwrap();
        let ev2 = AgentEvent::parse_line(2, "2026-12-02T00:00:01Z".into(), line2).unwrap();

        let all = export_cases(
            &[ev1.clone(), ev2.clone()],
            &ExportCasesQuery {
                limit: Some(50),
                kind: Some("benign".into()),
                hook: None,
                source: Some("all".into()),
            },
        );
        assert_eq!(all["count"], 2);
        let serialized = all.to_string();
        for secret in [
            "tok123456",
            "secret-hdr",
            "JSESSIONID=abc",
            "pass123",
            "alice@corp.example.com",
        ] {
            assert!(
                !serialized.contains(secret),
                "leaked secret {secret} in {serialized}"
            );
        }
        assert_eq!(all["cases"][0]["rule_family"], "sql_statement_injection");

        let semantic_only = export_cases(
            &[ev1, ev2],
            &ExportCasesQuery {
                limit: Some(50),
                kind: Some("attack".into()),
                hook: None,
                source: Some("semantic".into()),
            },
        );
        assert_eq!(semantic_only["count"], 1);
        assert_eq!(
            semantic_only["cases"][0]["algorithm"],
            "command_semantic_decision"
        );
    }
}
