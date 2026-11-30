//! Event model: the daemon-internal representation of a Java-agent event and
//! its translation to the cloud control-plane wire format.
//!
//! The agent writes one JSON object per line via its `JsonEventLogger`. The
//! canonical detection shape is:
//!
//! ```json
//! {
//!   "timestamp": "2026-06-06T12:00:00Z",
//!   "hook": "ProcessBuilder.start",
//!   "algorithm": "command_injection",
//!   "action": "block",
//!   "confidence": 95,
//!   "message": "...",
//!   "request": { "method": "...", "uri": "...", "query": "...",
//!                "parameters": {...}, "headers": {...} },
//!   "details": { ... }
//! }
//! ```
//!
//! Newer agents additionally emit `kind` ("detection" | "telemetry") and
//! `latency_us` (the in-hook detection latency). Every field is optional here:
//! the daemon never rejects a line for missing structure, and the full original
//! object is retained verbatim in [`AgentEvent::raw`] so the console can show it
//! exactly as produced.
//!
//! Agents already deployed write other shapes, which [`AgentEvent::parse_line`]
//! reads as they are: a detection with an `event` member
//! (`"event":"ohmyrasp-detection"`), no `kind` and a numeric epoch-millisecond
//! `timestamp`, and a start line (`"event":"ohmyrasp-java8-agent-start"`) that is
//! not a detection. See [`EventClass`] for how a line is classified.
//!
//! An agent also reports, as a diagnostic line, a hook that was meant to instrument a loaded
//! library class and did not apply (a library release renamed or changed a hooked method). The
//! primary agent writes `"kind":"diagnostic"` with a `diagnostic` member (`hook_miss`, or
//! `hook_miss_suppressed` once its per-JVM limit is reached); the backport agents have no `kind`
//! and say it with `event` (`ohmyrasp-hook-miss`, `ohmyrasp-hook-miss-suppressed`).
//! [`AgentEvent::hook_miss`] reads the first as a bounded, typed [`HookMiss`]. A diagnostic is
//! not a detection: it stays in the local status view and the daemon log. A record that has the
//! shape of a detection (an `algorithm` with an `action`, or `"kind":"detection"`) is a detection
//! whatever else it says: a diagnostic is only a line the agent wrote as one, with no detection
//! members, and a conflicting record is never allowed to take a detection out of the attack log and
//! the upload.

use serde::Serialize;
use serde_json::{Map, Value, json};

/// What a line is, as far as the daemon is concerned. Only a [`Detection`](Self::Detection) is
/// recorded as an attack and offered to the uploader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventClass {
    /// A security detection: the attack log, the detection counters and the upload.
    Detection,
    /// A latency sample: the latency panel only.
    Telemetry,
    /// An agent lifecycle line (the start line): the agent entry of the local status view only.
    Lifecycle,
    /// An agent diagnostic: a hook that did not apply. The local status view and the daemon log
    /// only; never recorded as a detection, never uploaded.
    Diagnostic,
    /// Any other `kind` (a later agent version may add more), or a line that says nothing the
    /// daemon can classify: counted per kind, never recorded as a detection, never uploaded.
    Ignored,
}

/// The most characters of a string member the typed view of a diagnostic keeps.
pub const MAX_DIAGNOSTIC_CHARS: usize = 512;
/// The most entries of a list member (`looked_for`, `found`) the typed view of a diagnostic keeps.
pub const MAX_DIAGNOSTIC_LIST: usize = 16;

/// Which writer produced a diagnostic line: the primary agent names it in a `diagnostic` member
/// next to `"kind":"diagnostic"`; a backport agent has no `kind` and names it in `event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticFormat {
    Primary,
    Backport,
}

/// A hook that did not apply to a loaded library class, as the agent reported it. Every string is
/// cut to [`MAX_DIAGNOSTIC_CHARS`] characters and every list to [`MAX_DIAGNOSTIC_LIST`] entries,
/// so a malformed line cannot make the daemon keep an arbitrary amount of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookMiss {
    /// Which writer produced the line.
    pub format: DiagnosticFormat,
    /// The hook unit: a hook module of the primary agent, a transformer of a backport agent.
    pub unit: String,
    /// The library class the hook was meant for.
    pub class: String,
    /// `no_agent_call`, `not_transformed` or `transform_failed`; empty when the line has none.
    pub reason: String,
    /// The exception text, when the reason is `transform_failed`.
    pub exception: Option<String>,
    /// The method descriptors the hook looks for.
    pub looked_for: Vec<String>,
    /// How many more the agent left out of `looked_for` (it lists at most 16), when it says.
    pub looked_for_omitted: Option<u64>,
    /// The method descriptors the class has instead.
    pub found: Vec<String>,
    /// How many more the agent left out of `found`, when it says.
    pub found_omitted: Option<u64>,
    pub code_source: Option<String>,
    pub code_source_path: Option<String>,
    pub implementation_version: Option<String>,
}

/// One ingested agent event.
#[derive(Debug, Clone, Serialize)]
pub struct AgentEvent {
    /// Daemon-assigned monotonic sequence number.
    pub seq: u64,
    /// RFC3339 timestamp of when the daemon ingested the line.
    pub received_at: String,
    /// The line's `kind`; when it has none, the kind inferred from its `event` member and fields:
    /// `"detection"`, `"lifecycle"`, `"diagnostic"`, or `"unknown"`. Any value is kept as written.
    pub kind: String,
    pub timestamp: String,
    pub hook: String,
    pub algorithm: String,
    pub action: String,
    pub confidence: i64,
    pub message: String,
    /// In-hook detection latency in microseconds, when reported.
    pub latency_us: Option<i64>,
    /// The full original line, parsed but otherwise untouched.
    pub raw: Value,
}

impl AgentEvent {
    /// Parse one NDJSON line into an event. Returns `None` for blank lines or
    /// lines that are not a JSON object.
    pub fn parse_line(seq: u64, received_at: String, line: &str) -> Option<Self> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let raw: Value = serde_json::from_str(trimmed).ok()?;
        if !raw.is_object() {
            return None;
        }
        Some(Self {
            seq,
            received_at,
            kind: kind_field(&raw),
            timestamp: timestamp_field(&raw),
            hook: str_field(&raw, "hook").unwrap_or_default(),
            algorithm: str_field(&raw, "algorithm").unwrap_or_default(),
            action: str_field(&raw, "action").unwrap_or_default(),
            confidence: int_field(&raw, "confidence").unwrap_or(0),
            message: str_field(&raw, "message").unwrap_or_default(),
            latency_us: int_field(&raw, "latency_us"),
            raw,
        })
    }

    /// How the daemon treats this line; see [`EventClass`].
    pub fn class(&self) -> EventClass {
        match self.kind.as_str() {
            "detection" => EventClass::Detection,
            "telemetry" => EventClass::Telemetry,
            "lifecycle" => EventClass::Lifecycle,
            "diagnostic" => EventClass::Diagnostic,
            _ => EventClass::Ignored,
        }
    }

    /// Which diagnostic this line is, when it is one: the writer and the name (`hook_miss` or
    /// `hook_miss_suppressed`). The primary agent's line is named by its `diagnostic` member, a
    /// backport agent's by `event`; a line with a `kind` is never read through `event`.
    fn diagnostic_name(&self) -> Option<(DiagnosticFormat, &'static str)> {
        if self.kind != "diagnostic" {
            return None;
        }
        if self.raw.get("kind").is_some() {
            match self.raw.get("diagnostic").and_then(Value::as_str) {
                Some("hook_miss") => Some((DiagnosticFormat::Primary, "hook_miss")),
                Some("hook_miss_suppressed") => {
                    Some((DiagnosticFormat::Primary, "hook_miss_suppressed"))
                }
                _ => None,
            }
        } else {
            match str_field(&self.raw, "event").as_deref() {
                Some(HOOK_MISS_EVENT) => Some((DiagnosticFormat::Backport, "hook_miss")),
                Some(HOOK_MISS_SUPPRESSED_EVENT) => {
                    Some((DiagnosticFormat::Backport, "hook_miss_suppressed"))
                }
                _ => None,
            }
        }
    }

    /// The typed view of a hook-miss line; `None` for any other line, including the suppressed
    /// line (see [`is_hook_miss_suppressed`](Self::is_hook_miss_suppressed)). A member the line
    /// lacks reads as empty (or `None` for the optional ones): the daemon does not reject a line
    /// for missing structure.
    pub fn hook_miss(&self) -> Option<HookMiss> {
        let (format, name) = self.diagnostic_name()?;
        if name != "hook_miss" {
            return None;
        }
        let text = |key: &str| str_field(&self.raw, key).map(|v| truncate_chars(&v));
        let list = |key: &str| -> Vec<String> {
            self.raw
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .take(MAX_DIAGNOSTIC_LIST)
                .map(truncate_chars)
                .collect()
        };
        Some(HookMiss {
            format,
            unit: text("unit").unwrap_or_default(),
            class: text("class").unwrap_or_default(),
            reason: text("reason").unwrap_or_default(),
            exception: text("exception"),
            looked_for: list("looked_for"),
            looked_for_omitted: int_field(&self.raw, "looked_for_omitted")
                .and_then(|n| u64::try_from(n).ok()),
            found: list("found"),
            found_omitted: int_field(&self.raw, "found_omitted")
                .and_then(|n| u64::try_from(n).ok()),
            code_source: text("code_source"),
            code_source_path: text("code_source_path"),
            implementation_version: text("implementation_version"),
        })
    }

    /// True for the line an agent writes once, after its per-JVM limit of hook-miss lines, to say
    /// that further ones are not written.
    pub fn is_hook_miss_suppressed(&self) -> bool {
        matches!(self.diagnostic_name(), Some((_, "hook_miss_suppressed")))
    }

    /// True when this event is a security detection: not telemetry, not a lifecycle line and
    /// not a kind the daemon does not know.
    pub fn is_detection(&self) -> bool {
        self.class() == EventClass::Detection
    }

    /// For an ignored line, the label its counter is kept under: the `kind`, else the `event`.
    pub fn ignored_label(&self) -> String {
        match str_field(&self.raw, "event") {
            Some(event) if self.kind == "unknown" => format!("event:{event}"),
            _ => self.kind.clone(),
        }
    }

    /// What a lifecycle line says about the agent: its line (`java8`, `java11`, `java17`; absent
    /// when the line's `event` has another shape) and the JVM it runs in.
    pub fn agent_info(&self) -> AgentInfo {
        let line = str_field(&self.raw, "event")
            .and_then(|e| {
                e.strip_prefix("ohmyrasp-")
                    .and_then(|rest| rest.strip_suffix("-agent-start"))
                    .map(str::to_string)
            })
            .unwrap_or_default();
        AgentInfo {
            line,
            java_version: str_field(&self.raw, "java_version").unwrap_or_default(),
            java_vendor: str_field(&self.raw, "java_vendor").unwrap_or_default(),
            seen_at: self.received_at.clone(),
        }
    }

    /// True when the agent blocked the request for this event.
    pub fn is_block(&self) -> bool {
        self.action.eq_ignore_ascii_case("block")
    }

    /// Map confidence to the control-plane severity bucket (mirrors the Java
    /// `ControlPlaneClient.severity`).
    pub fn severity(&self) -> &'static str {
        match self.confidence {
            c if c >= 90 => "critical",
            c if c >= 75 => "high",
            c if c >= 50 => "medium",
            _ => "low",
        }
    }

    /// Build the `/events/attack` request body, enriching the agent event with
    /// the cloud identity owned by the daemon.
    pub fn to_cloud_attack(&self, ident: &CloudIdentity) -> Value {
        let mut attributes = Map::new();
        attributes.insert("action".into(), Value::String(self.action.clone()));
        attributes.insert("confidence".into(), json!(self.confidence));
        if let Some(latency) = self.latency_us {
            attributes.insert("latency_us".into(), json!(latency));
        }
        // Flatten the agent's `details` map as `detail.<k>` attributes.
        if let Some(details) = self.raw.get("details").and_then(Value::as_object) {
            for (k, v) in details {
                attributes.insert(format!("detail.{k}"), v.clone());
            }
        }
        // Carry the request context, when the detection had an active request.
        if let Some(request) = self.raw.get("request").and_then(Value::as_object) {
            for key in ["method", "uri", "query"] {
                if let Some(v) = request.get(key) {
                    attributes.insert(format!("request.{key}"), v.clone());
                }
            }
        }

        let mut body = Map::new();
        body.insert("application_id".into(), Value::String(ident.app_id.clone()));
        body.insert(
            "environment_id".into(),
            Value::String(ident.environment_id.clone()),
        );
        body.insert("agent_id".into(), Value::String(ident.agent_id.clone()));
        if let Some(policy_id) = &ident.policy_id {
            body.insert("policy_id".into(), Value::String(policy_id.clone()));
            if ident.policy_version > 0 {
                body.insert("policy_version".into(), json!(ident.policy_version));
            }
        }
        body.insert("hook".into(), Value::String(self.hook.clone()));
        body.insert("algorithm".into(), Value::String(self.algorithm.clone()));
        body.insert("severity".into(), Value::String(self.severity().into()));
        body.insert(
            "message".into(),
            Value::String(if self.message.is_empty() {
                "agent event".into()
            } else {
                self.message.clone()
            }),
        );
        body.insert(
            "occurred_at".into(),
            Value::String(if self.timestamp.is_empty() {
                self.received_at.clone()
            } else {
                self.timestamp.clone()
            }),
        );
        body.insert("attributes".into(), Value::Object(attributes));
        Value::Object(body)
    }

    /// Build the `/events/attack` request body and attach the deterministic
    /// `client_event_id` inside `attributes` (keeping top-level keys strictly
    /// within the `SecurityEventInput` OpenAPI schema).
    pub fn to_cloud_attack_with_id(&self, ident: &CloudIdentity, client_event_id: &str) -> Value {
        let mut body = self.to_cloud_attack(ident);
        if !client_event_id.is_empty()
            && let Some(attrs) = body.get_mut("attributes").and_then(Value::as_object_mut)
        {
            attrs.insert(
                "client_event_id".into(),
                Value::String(client_event_id.to_string()),
            );
        }
        body
    }
}

/// The agent as its last lifecycle (start) line described it, for the local status view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AgentInfo {
    /// `java8`, `java11` or `java17`; empty when the line does not say.
    pub line: String,
    pub java_version: String,
    pub java_vendor: String,
    /// When the daemon read the line.
    pub seen_at: String,
}

/// Cloud identity assigned during registration and refreshed by heartbeats.
#[derive(Debug, Clone, Default)]
pub struct CloudIdentity {
    pub app_id: String,
    pub environment_id: String,
    pub agent_id: String,
    pub policy_id: Option<String>,
    pub policy_version: i64,
}

/// The `event` of a backport agent's hook-miss line.
const HOOK_MISS_EVENT: &str = "ohmyrasp-hook-miss";
/// The `event` of a backport agent's line saying that further hook-miss lines are suppressed.
const HOOK_MISS_SUPPRESSED_EVENT: &str = "ohmyrasp-hook-miss-suppressed";

/// `text` cut to [`MAX_DIAGNOSTIC_CHARS`] characters, on a character boundary.
fn truncate_chars(text: &str) -> String {
    match text.char_indices().nth(MAX_DIAGNOSTIC_CHARS) {
        Some((end, _)) => text[..end].to_string(),
        None => text.to_string(),
    }
}

/// Whether a record has the shape of a detection: a non-empty `algorithm` and a non-empty `action`.
fn detection_shaped(raw: &Value) -> bool {
    let has = |key: &str| str_field(raw, key).is_some_and(|v| !v.is_empty());
    has("algorithm") && has("action")
}

/// The kind of a line that has no `kind`. The backport agents write a start line
/// (`ohmyrasp-<line>-agent-start`), hook-miss diagnostics (`ohmyrasp-hook-miss`,
/// `ohmyrasp-hook-miss-suppressed`) and detections with `"event":"ohmyrasp-detection"`; an older
/// primary agent wrote detections with neither. A start line is lifecycle. A line with an
/// `algorithm` and an `action` is a detection, and it stays one when its `event` names a
/// diagnostic: the diagnostic events are recognised only on a line that has no detection members,
/// as the agents write them, so a record can never lose its detection routing by carrying one.
/// Anything else says nothing the daemon can classify.
fn infer_kind(raw: &Value) -> &'static str {
    let event = str_field(raw, "event");
    if let Some(event) = &event
        && event.starts_with("ohmyrasp-")
        && event.ends_with("-agent-start")
    {
        return "lifecycle";
    }
    if event.as_deref() == Some("ohmyrasp-detection") || detection_shaped(raw) {
        return "detection";
    }
    if matches!(
        event.as_deref(),
        Some(HOOK_MISS_EVENT | HOOK_MISS_SUPPRESSED_EVENT)
    ) {
        return "diagnostic";
    }
    "unknown"
}

/// The label an ignored line is counted under when its `kind` is present but not a string.
pub const NON_STRING_KIND: &str = "(non-string)";

/// The `kind` as written, or inferred when the line has none. A `kind` that is present and not a
/// string is a writer saying something the daemon cannot read: it is never inferred from the other
/// members, which would let a malformed line pass as a detection. A `"kind":"diagnostic"` on a
/// record that has the shape of a detection is read as the detection it is shaped like: the agents'
/// diagnostics carry no `algorithm` or `action`.
fn kind_field(raw: &Value) -> String {
    match raw.get("kind") {
        Some(Value::String(kind)) if kind == "diagnostic" && detection_shaped(raw) => {
            "detection".to_string()
        }
        Some(Value::String(kind)) => kind.clone(),
        Some(_) => NON_STRING_KIND.to_string(),
        None => infer_kind(raw).into(),
    }
}

/// The `timestamp` as an RFC 3339 string: a string as written, a number as epoch milliseconds.
/// Empty when the line has none or the value cannot be read, so the daemon's read time stands in.
fn timestamp_field(raw: &Value) -> String {
    match raw.get("timestamp") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| {
                number
                    .as_f64()
                    .filter(|f| f.is_finite())
                    .map(|f| f.floor() as i64)
            })
            .and_then(crate::util::epoch_millis_rfc3339)
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn str_field(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_string)
}

fn int_field(value: &Value, key: &str) -> Option<i64> {
    let v = value.get(key)?;
    v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `kind` that is not a string is not a detection, whatever else the line carries.
    #[test]
    fn a_kind_that_is_not_a_string_is_ignored_and_not_inferred() {
        for kind in ["5", "null", "true", "[\"detection\"]", "{\"a\":1}"] {
            let line = format!(
                r#"{{"kind":{kind},"event":"ohmyrasp-detection","hook":"h","algorithm":"a","action":"block"}}"#
            );
            let ev = AgentEvent::parse_line(1, "t".into(), &line).expect("parsed");
            assert_eq!(ev.class(), EventClass::Ignored, "kind {kind}");
            assert!(!ev.is_detection(), "kind {kind}");
            assert_eq!(ev.ignored_label(), NON_STRING_KIND, "kind {kind}");
        }
        // No `kind` at all is still inferred, as older agents rely on.
        let kindless = r#"{"hook":"h","algorithm":"a","action":"block"}"#;
        let ev = AgentEvent::parse_line(1, "t".into(), kindless).expect("parsed");
        assert!(ev.is_detection());
    }

    #[test]
    fn parses_canonical_detection() {
        let line = r#"{"timestamp":"2026-06-06T12:00:00Z","hook":"ProcessBuilder.start","algorithm":"command_injection","action":"block","confidence":95,"message":"rce","request":{"method":"POST","uri":"/x","query":"a=1","parameters":{},"headers":{}},"details":{"command":"id"}}"#;
        let ev = AgentEvent::parse_line(1, "2026-06-06T12:00:01Z".into(), line).expect("parsed");
        assert_eq!(ev.hook, "ProcessBuilder.start");
        assert_eq!(ev.algorithm, "command_injection");
        assert!(ev.is_block());
        assert!(ev.is_detection());
        assert_eq!(ev.severity(), "critical");
    }

    #[test]
    fn skips_blank_and_non_object() {
        assert!(AgentEvent::parse_line(1, "t".into(), "   ").is_none());
        assert!(AgentEvent::parse_line(1, "t".into(), "[1,2,3]").is_none());
        assert!(AgentEvent::parse_line(1, "t".into(), "not json").is_none());
    }

    #[test]
    fn enriches_cloud_attack_body() {
        let line = r#"{"hook":"sql","algorithm":"sqli","action":"log","confidence":60,"message":"m","details":{"q":"' or 1=1"},"request":{"method":"GET","uri":"/a","query":"id=1"}}"#;
        let ev = AgentEvent::parse_line(7, "2026-06-06T00:00:00Z".into(), line).unwrap();
        let ident = CloudIdentity {
            app_id: "app1".into(),
            environment_id: "env1".into(),
            agent_id: "agent1".into(),
            policy_id: Some("pol1".into()),
            policy_version: 3,
        };
        let body = ev.to_cloud_attack(&ident);
        assert_eq!(body["application_id"], json!("app1"));
        assert_eq!(body["agent_id"], json!("agent1"));
        assert_eq!(body["severity"], json!("medium"));
        assert_eq!(body["policy_version"], json!(3));
        assert_eq!(body["attributes"]["detail.q"], json!("' or 1=1"));
        assert_eq!(body["attributes"]["request.uri"], json!("/a"));
    }

    #[test]
    fn latency_is_extracted_and_telemetry_recognised() {
        let line = r#"{"kind":"telemetry","hook":"sql","algorithm":"sqli","action":"log","confidence":0,"latency_us":42}"#;
        let ev = AgentEvent::parse_line(1, "t".into(), line).unwrap();
        assert_eq!(ev.latency_us, Some(42));
        assert!(!ev.is_detection());
    }

    fn parse(line: &str) -> AgentEvent {
        AgentEvent::parse_line(1, "2026-06-06T12:00:01Z".into(), line).expect("parsed")
    }

    #[test]
    fn a_line_without_kind_is_classified_by_its_event_member() {
        for line in ["java8", "java11", "java17"] {
            let ev = parse(&format!(
                r#"{{"event":"ohmyrasp-{line}-agent-start","mode":"premain","java_version":"1.8.0_402"}}"#
            ));
            assert_eq!(ev.class(), EventClass::Lifecycle, "{line} start line");
            assert!(!ev.is_detection());
            assert_eq!(ev.agent_info().line, line);
            assert_eq!(ev.agent_info().java_version, "1.8.0_402");
        }
        let detection = parse(r#"{"event":"ohmyrasp-detection","hook":"h","action":"log"}"#);
        assert_eq!(detection.class(), EventClass::Detection, "event only");
        let older = parse(r#"{"hook":"h","algorithm":"a","action":"block"}"#);
        assert_eq!(older.class(), EventClass::Detection, "algorithm and action");
        // A start line is a lifecycle line even when it carries an action-like member.
        let start = parse(r#"{"event":"ohmyrasp-java8-agent-start","algorithm":"a","action":"b"}"#);
        assert_eq!(start.class(), EventClass::Lifecycle);
    }

    #[test]
    fn a_line_that_says_nothing_the_daemon_knows_is_not_a_detection() {
        let other_event = parse(r#"{"event":"ohmyrasp-java8-agent-shutdown"}"#);
        assert_eq!(other_event.class(), EventClass::Ignored);
        assert_eq!(
            other_event.ignored_label(),
            "event:ohmyrasp-java8-agent-shutdown"
        );
        let bare = parse(r#"{"hook":"h"}"#);
        assert_eq!(bare.class(), EventClass::Ignored);
        assert_eq!(bare.ignored_label(), "unknown");
    }

    #[test]
    fn an_unknown_kind_is_not_a_detection_even_when_it_looks_like_one() {
        let line =
            r#"{"kind":"profile","hook":"h","algorithm":"a","action":"block","confidence":99}"#;
        let ev = parse(line);
        assert_eq!(ev.kind, "profile");
        assert_eq!(ev.class(), EventClass::Ignored);
        assert!(!ev.is_detection());
        assert_eq!(ev.ignored_label(), "profile");
        // The kind decides: a detection-shaped `event` does not override it.
        let ev = parse(r#"{"kind":"profile","event":"ohmyrasp-detection"}"#);
        assert_eq!(ev.class(), EventClass::Ignored);
    }

    /// A record that has the shape of a detection is one whatever its `event` or a `diagnostic` kind
    /// says: no record can take a detection out of the attack log and the upload by carrying one.
    #[test]
    fn a_record_with_the_shape_of_a_detection_is_a_detection_whatever_else_it_says() {
        for line in [
            // Kindless, with a diagnostic event: it was a detection before the diagnostics existed.
            r#"{"event":"ohmyrasp-hook-miss","hook":"h","algorithm":"a","action":"block"}"#,
            r#"{"event":"ohmyrasp-hook-miss-suppressed","algorithm":"a","action":"block"}"#,
            // An explicit diagnostic kind on a detection-shaped record.
            r#"{"kind":"diagnostic","diagnostic":"hook_miss","hook":"h","algorithm":"a","action":"block"}"#,
            r#"{"kind":"diagnostic","event":"ohmyrasp-detection","algorithm":"a","action":"block"}"#,
            // An explicit detection kind wins over any event.
            r#"{"kind":"detection","event":"ohmyrasp-hook-miss"}"#,
            r#"{"kind":"detection","event":"ohmyrasp-hook-miss-suppressed","diagnostic":"hook_miss"}"#,
        ] {
            let ev = parse(line);
            assert_eq!(ev.kind, "detection", "{line}");
            assert_eq!(ev.class(), EventClass::Detection, "{line}");
            assert!(ev.is_detection(), "{line}");
            assert!(
                ev.hook_miss().is_none() && !ev.is_hook_miss_suppressed(),
                "{line}"
            );
        }
        // An empty member is not a detection member.
        let ev = parse(r#"{"event":"ohmyrasp-hook-miss","algorithm":"a","action":""}"#);
        assert_eq!(ev.class(), EventClass::Diagnostic);
    }

    /// A diagnostic is a line the agent wrote as one: no detection members, and either the primary
    /// agent's `kind` or a backport agent's recognised `event`.
    #[test]
    fn a_diagnostic_is_a_line_written_as_one() {
        for line in [
            r#"{"kind":"diagnostic","diagnostic":"hook_miss","unit":"U","class":"a.B"}"#,
            r#"{"event":"ohmyrasp-hook-miss","unit":"U","class":"a.B"}"#,
            r#"{"event":"ohmyrasp-hook-miss-suppressed","limit":32}"#,
            r#"{"kind":"diagnostic","event":"ohmyrasp-detection"}"#,
        ] {
            let ev = parse(line);
            assert_eq!(ev.kind, "diagnostic", "{line}");
            assert_eq!(ev.class(), EventClass::Diagnostic, "{line}");
            assert!(!ev.is_detection(), "{line}");
        }
        // An event that only resembles one is not a diagnostic.
        let ev = parse(r#"{"event":"ohmyrasp-hook-miss-later","unit":"U"}"#);
        assert_eq!(ev.class(), EventClass::Ignored);
        // A non-string kind is still ignored, not read through the other members.
        let ev = parse(r#"{"kind":5,"event":"ohmyrasp-hook-miss"}"#);
        assert_eq!(ev.class(), EventClass::Ignored);
        assert!(ev.hook_miss().is_none());
        // A start line stays a lifecycle line, as before the diagnostics existed.
        let start = parse(r#"{"event":"ohmyrasp-java8-agent-start","algorithm":"a","action":"b"}"#);
        assert_eq!(start.class(), EventClass::Lifecycle);
    }

    #[test]
    fn the_two_writers_hook_miss_lines_read_the_same() {
        let members = r#""unit":"U","class":"a.B","reason":"transform_failed","exception":"boom","looked_for":["m()V"],"found":["n()V","o()V"],"code_source":"x.jar","implementation_version":"1.2""#;
        let primary = parse(&format!(
            r#"{{"kind":"diagnostic","diagnostic":"hook_miss",{members}}}"#
        ));
        let backport = parse(&format!(r#"{{"event":"ohmyrasp-hook-miss",{members}}}"#));
        let (p, b) = (primary.hook_miss().unwrap(), backport.hook_miss().unwrap());
        assert_eq!(p.format, DiagnosticFormat::Primary);
        assert_eq!(b.format, DiagnosticFormat::Backport);
        assert_eq!(
            HookMiss {
                format: b.format,
                ..p.clone()
            },
            b
        );
        assert_eq!((p.unit.as_str(), p.class.as_str()), ("U", "a.B"));
        assert_eq!(p.reason, "transform_failed");
        assert_eq!(p.exception.as_deref(), Some("boom"));
        assert_eq!(p.looked_for, ["m()V"]);
        assert_eq!(p.found, ["n()V", "o()V"]);
        assert_eq!(p.code_source.as_deref(), Some("x.jar"));
        assert_eq!(p.code_source_path, None);
        assert_eq!(p.implementation_version.as_deref(), Some("1.2"));
        assert!(!primary.is_hook_miss_suppressed());
    }

    #[test]
    fn the_suppressed_line_is_told_apart_from_a_hook_miss() {
        for line in [
            r#"{"kind":"diagnostic","diagnostic":"hook_miss_suppressed","limit":32}"#,
            r#"{"event":"ohmyrasp-hook-miss-suppressed","limit":32}"#,
        ] {
            let ev = parse(line);
            assert_eq!(ev.class(), EventClass::Diagnostic);
            assert!(ev.is_hook_miss_suppressed(), "{line}");
            assert!(ev.hook_miss().is_none(), "{line}");
        }
        // A diagnostic of another name is a diagnostic that is neither.
        let other = parse(r#"{"kind":"diagnostic","diagnostic":"later_one"}"#);
        assert_eq!(other.class(), EventClass::Diagnostic);
        assert!(other.hook_miss().is_none() && !other.is_hook_miss_suppressed());
    }

    #[test]
    fn a_hook_miss_is_bounded_and_tolerates_missing_members() {
        let long = "\u{e9}".repeat(10_000);
        let many: Vec<String> = (0..100).map(|i| format!("m{i}()V")).collect();
        let line = json!({
            "kind": "diagnostic", "diagnostic": "hook_miss",
            "unit": long, "class": long, "exception": long, "code_source": long,
            "looked_for": many, "found": [long, 5, null, "x"],
        })
        .to_string();
        let miss = parse(&line).hook_miss().unwrap();
        let cut = "\u{e9}".repeat(MAX_DIAGNOSTIC_CHARS);
        assert_eq!(miss.unit, cut);
        assert_eq!(miss.class, cut);
        assert_eq!(miss.exception.as_deref(), Some(cut.as_str()));
        assert_eq!(miss.code_source.as_deref(), Some(cut.as_str()));
        assert_eq!(miss.looked_for.len(), MAX_DIAGNOSTIC_LIST);
        assert_eq!(miss.looked_for[0], "m0()V");
        assert_eq!(
            miss.found,
            [cut, "x".to_string()],
            "non-strings are skipped"
        );

        // What the agent says it left out is kept apart from the lists.
        let counted = parse(
            r#"{"kind":"diagnostic","diagnostic":"hook_miss","looked_for":["m()V"],"looked_for_omitted":3,"found":[],"found_omitted":"x"}"#,
        )
        .hook_miss()
        .unwrap();
        assert_eq!(counted.looked_for_omitted, Some(3));
        assert_eq!(counted.found_omitted, None, "a non-number is no count");
        assert_eq!(
            counted.looked_for,
            ["m()V"],
            "the list holds no marker element"
        );

        let bare = parse(r#"{"kind":"diagnostic","diagnostic":"hook_miss"}"#)
            .hook_miss()
            .unwrap();
        assert_eq!(
            (
                bare.unit.as_str(),
                bare.class.as_str(),
                bare.reason.as_str()
            ),
            ("", "", "")
        );
        assert!(bare.looked_for.is_empty() && bare.exception.is_none());
    }

    #[test]
    fn timestamp_is_a_string_or_epoch_milliseconds() {
        let at = |value: &str| parse(&format!(r#"{{"kind":"detection","timestamp":{value}}}"#));
        assert_eq!(
            at(r#""2026-06-06T12:00:00Z""#).timestamp,
            "2026-06-06T12:00:00Z"
        );
        assert_eq!(at("1767225600000").timestamp, "2026-01-01T00:00:00Z");
        assert_eq!(at("1767225600123").timestamp, "2026-01-01T00:00:00.123Z");
        assert_eq!(at("1767225600000.0").timestamp, "2026-01-01T00:00:00Z");
        assert_eq!(at("0").timestamp, "1970-01-01T00:00:00Z");
        // Unreadable values keep the fallback: an empty timestamp, so `occurred_at` is the read time.
        for bad in ["-1", "1e30", "true", "null", "[1]", "{}"] {
            assert_eq!(at(bad).timestamp, "", "{bad}");
        }
        let ident = CloudIdentity::default();
        let body = at("-1").to_cloud_attack(&ident);
        assert_eq!(body["occurred_at"], "2026-06-06T12:00:01Z");
        let body = at("1767225600000").to_cloud_attack(&ident);
        assert_eq!(body["occurred_at"], "2026-01-01T00:00:00Z");
    }
}
