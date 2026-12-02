//! Sanitized offline regression-case exporter for the local daemon console
//! (`GET /api/events/export-cases`).
//!
//! Converts in-memory ring detection events (including semantic broker observations)
//! into strictly secret-redacted feedback cases consumed by `scripts/import_feedback.py`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::model::{AgentEvent, EventClass};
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

fn redact_string(input: &str, field: &str, redacted: &mut BTreeSet<String>) -> String {
    let mut out = input.to_string();
    let mut changed = false;

    // 1. Strip PEM private key blocks.
    if out.contains("-----BEGIN ") && out.contains("PRIVATE KEY-----") {
        out = REDACTED.to_string();
        changed = true;
    }

    // 2. Strip Bearer / Basic credentials.
    for scheme in ["Bearer ", "bearer ", "Basic ", "basic "] {
        if let Some(idx) = out.find(scheme) {
            let start = idx + scheme.len();
            let end = out[start..]
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',')
                .map_or(out.len(), |off| start + off);
            if end > start {
                out.replace_range(start..end, REDACTED);
                changed = true;
            }
        }
    }

    // 3. Strip inline URL userinfo (`://user:pass@`).
    if let Some(scheme_pos) = out.find("://") {
        let after = scheme_pos + 3;
        if let Some(at_rel) = out[after..].find('@') {
            let auth = &out[after..after + at_rel];
            if auth.contains(':') && !auth.contains('/') && !auth.contains(' ') {
                out.replace_range(after..after + at_rel, REDACTED);
                changed = true;
            }
        }
    }

    // 4. Strip compact JWTs (`eyJ...eyJ...sig`).
    let tokens: Vec<String> = out
        .split_whitespace()
        .map(|tok| {
            let trimmed = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'));
            let parts: Vec<&str> = trimmed.split('.').collect();
            if parts.len() == 3
                && parts[0].starts_with("eyJ")
                && parts[1].starts_with("eyJ")
                && parts[2].len() >= 8
            {
                changed = true;
                tok.replace(trimmed, REDACTED)
            } else if trimmed.contains('@')
                && trimmed.contains('.')
                && !trimmed.contains("://")
                && !trimmed.starts_with(REDACTED)
            {
                changed = true;
                tok.replace(trimmed, "redacted@example.invalid")
            } else if (trimmed.starts_with("AKIA") || trimmed.starts_with("ASIA"))
                && trimmed.len() == 20
                && trimmed.chars().all(|c| c.is_ascii_alphanumeric())
            {
                changed = true;
                tok.replace(trimmed, REDACTED)
            } else {
                tok.to_string()
            }
        })
        .collect();
    if changed && out != REDACTED {
        // Rejoin only when token-level substitution actually triggered.
        let rejoined = tokens.join(" ");
        if rejoined != out && !out.contains('\n') {
            out = rejoined;
        }
    }

    if changed {
        redacted.insert(field.to_string());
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
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if is_sensitive_key(k) {
                    redacted.insert(child);
                    out.insert(k.clone(), Value::String(REDACTED.to_string()));
                } else {
                    out.insert(k.clone(), redact_value(v, &child, redacted, depth + 1));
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
            attrs_map.insert(
                "request".to_string(),
                redact_value(req, "request", &mut redacted, 0),
            );
        }
        if let Some(details) = ev.raw.get("details") {
            attrs_map.insert(
                "details".to_string(),
                redact_value(details, "details", &mut redacted, 0),
            );
        }
        let rule_family = strip_backport_prefix(&ev.algorithm);
        let case_name = format!("daemon-{}-seq-{}", kind, ev.seq);
        let expect = if kind == "benign" { "allow" } else { "match" };
        let toml_preview = format!(
            "# Exported sanitized daemon case\n[[case]]\nname = {:?}\nkind = {:?}\nhook = {:?}\nrule_family = {:?}\nexpect = {:?}\n",
            case_name, kind, ev.hook, rule_family, expect
        );
        cases.push(ExportedCase {
            schema_version: 1,
            source: "daemon",
            kind: kind.clone(),
            event_id: format!("daemon-seq-{}", ev.seq),
            case_name,
            hook: ev.hook.clone(),
            algorithm: ev.algorithm.clone(),
            rule_family,
            action: ev.action.clone(),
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
