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
//!                "remote_addr": "...", "parameters": {...}, "headers": {...} },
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
//! shape of a detection and a diagnostic marker is treated as a detection
//! whatever else it says: a diagnostic is only a line the agent wrote as one, with no detection
//! members, and a conflicting record is never allowed to take a detection out of the attack log and
//! the upload. Only explicit filename and module-cache audit shapes become hook observations.

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::identity_store::PolicyRef;

/// What a line is, as far as the daemon is concerned. Only a [`Detection`](Self::Detection) is
/// recorded as an attack. Observations and new hook misses have separate upload types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventClass {
    /// A security detection: the attack log, the detection counters and the upload.
    Detection,
    /// An explicit audit observation, forwarded as a hook and counted separately.
    Observation,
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
/// Maximum number of per-rule timing entries accepted from one `rule_timing` telemetry line.
pub const MAX_RULE_TIMING_ENTRIES_PER_LINE: usize = 512;
/// Maximum character length of `hook` or `algorithm` labels inside `rule_timing` telemetry.
pub const MAX_RULE_TIMING_LABEL_CHARS: usize = 128;
/// Maximum samples per `POST /api/v1/telemetry/rule-overhead` request (matching API limit).
pub const MAX_RULE_OVERHEAD_SAMPLES_PER_REQUEST: usize = 500;

/// The most JSON values, and the deepest nesting, of an event upload the API reads (a value's
/// depth is the members and items on the way to it, the document's own members at depth 1): it
/// refuses a larger or deeper body whole. `max_upload_values` and `max_upload_depth` of
/// `java-agent/contracts/agent-daemon/control/limits.properties` hold them, and a test compares
/// these with it.
pub const MAX_UPLOAD_VALUES: usize = 65_536;
pub const MAX_UPLOAD_DEPTH: usize = 16;
/// The values of a batch besides its events: the document, its three identity strings and the
/// list of events.
pub const BATCH_ENVELOPE_VALUES: usize = 5;
/// The values of a batch item besides its attributes' values: the item, its other nine members
/// at most and the attributes object.
const BATCH_ITEM_VALUES: usize = 11;
/// How deep an attribute's value lies in a batch: in the list of events, in an item, in its
/// attributes.
const ATTRIBUTE_DEPTH: usize = 4;
/// The values an event's attributes may hold: a batch of that event alone, with its
/// `attributes_omitted` count, is then within [`MAX_UPLOAD_VALUES`]. A single-event upload
/// holds fewer values, less deeply, than the batch of that event.
const MAX_ATTRIBUTE_VALUES: usize =
    MAX_UPLOAD_VALUES - BATCH_ENVELOPE_VALUES - BATCH_ITEM_VALUES - 1;

/// One per-rule timing entry from an agent's `rule_timing` telemetry window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleTimingSample {
    pub hook: String,
    pub algorithm: String,
    pub executions: u64,
    pub blocked: u64,
    pub total_ns: u64,
    pub max_ns: u64,
}

/// Parsed `kind: "telemetry", telemetry: "rule_timing"` spool record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleTimingBatch {
    pub window_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_start: Option<String>,
    pub rules: Vec<RuleTimingSample>,
}

/// Which writer produced a diagnostic line: the primary agent names it in a `diagnostic` member
/// next to `"kind":"diagnostic"`; a backport agent has no `kind` and names it in `event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticFormat {
    Primary,
    Backport,
}

/// What an agent said about the control file that it does not follow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ControlRefused {
    pub path: String,
    pub reason: String,
    /// What the agent does meanwhile, whatever the file says.
    pub mode: String,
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
    /// Includes `"observation"` only for a verified audit shape.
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
            kind: kind_field(&raw, trimmed),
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
            "observation" => EventClass::Observation,
            "telemetry" => EventClass::Telemetry,
            "lifecycle" => EventClass::Lifecycle,
            "diagnostic" => EventClass::Diagnostic,
            _ => EventClass::Ignored,
        }
    }

    /// WAL replay parses the stored JSON again. A conflicting observation (including
    /// duplicate JSON keys) must remain an attack after serialization removes duplicates.
    pub fn wal_payload(&self) -> Value {
        let mut raw = self.raw.clone();
        if self.is_detection() && observation_marker(&raw) {
            raw["kind"] = json!("detection");
        }
        raw
    }

    /// Which diagnostic this line is, when it is one: the writer and the name (`hook_miss`,
    /// `hook_miss_suppressed` or `control_refused`). The primary agent's line is named by its `diagnostic` member, a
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
                Some("control_refused") => Some((DiagnosticFormat::Primary, "control_refused")),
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

    /// What an agent says when it does not follow its control file.
    pub fn control_refused(&self) -> Option<ControlRefused> {
        let (_, "control_refused") = self.diagnostic_name()? else {
            return None;
        };
        let text = |key: &str| truncate_chars(&str_field(&self.raw, key).unwrap_or_default());
        Some(ControlRefused {
            path: text("path"),
            reason: text("reason"),
            mode: text("mode"),
        })
    }

    /// True for the line an agent writes once, after its per-JVM limit of hook-miss lines, to say
    /// that further ones are not written.
    pub fn is_hook_miss_suppressed(&self) -> bool {
        matches!(self.diagnostic_name(), Some((_, "hook_miss_suppressed")))
    }

    /// Parse a 5.1 per-rule timing telemetry line (`kind: "telemetry"`,
    /// `telemetry: "rule_timing"`). Returns `None` for `hook_latency` telemetry
    /// lines and for all non-telemetry classes.
    pub fn rule_timing(&self) -> Option<RuleTimingBatch> {
        if self.class() != EventClass::Telemetry {
            return None;
        }
        if self.raw.get("telemetry").and_then(Value::as_str) != Some("rule_timing") {
            return None;
        }
        let window_ms = u64_field(&self.raw, "window_ms").unwrap_or(0);
        let mut rules = Vec::new();
        if let Some(items) = self.raw.get("rules").and_then(Value::as_array) {
            for item in items.iter().take(MAX_RULE_TIMING_ENTRIES_PER_LINE) {
                if !item.is_object() {
                    continue;
                }
                let Some(hook) = str_field(item, "hook")
                    .map(|s| truncate_to(s.trim(), MAX_RULE_TIMING_LABEL_CHARS))
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let Some(algorithm) = str_field(item, "algorithm")
                    .map(|s| truncate_to(s.trim(), MAX_RULE_TIMING_LABEL_CHARS))
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let Some(executions) = u64_field(item, "executions") else {
                    continue;
                };
                let blocked = u64_field(item, "blocked").unwrap_or(0);
                let total_ns = u64_field(item, "total_ns").unwrap_or(0);
                let max_ns = u64_field(item, "max_ns").unwrap_or(0);
                rules.push(RuleTimingSample {
                    hook,
                    algorithm,
                    executions,
                    blocked,
                    total_ns,
                    max_ns,
                });
            }
        }
        let bucket_start = crate::util::rfc3339_to_minute(&self.timestamp);
        Some(RuleTimingBatch {
            window_ms,
            bucket_start,
            rules,
        })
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

    /// What a lifecycle line says about the agent: its line (`primary`, `java8`, `java11`, `java17`),
    /// JVM info, and startup mode metadata, each cut to [`MAX_DIAGNOSTIC_CHARS`] characters: the
    /// heartbeat carries the line and JVM version, whose body the API bounds.
    pub fn agent_info(&self) -> AgentInfo {
        let text = |key: &str| str_field(&self.raw, key).map(|value| truncate_chars(&value));
        let line = text("agent_line")
            .filter(|s| !s.is_empty())
            .or_else(|| text("line").filter(|s| !s.is_empty()))
            .or_else(|| {
                text("event").and_then(|e| {
                    e.strip_prefix("ohmyrasp-")
                        .and_then(|rest| rest.strip_suffix("-agent-start"))
                        .map(str::to_string)
                })
            })
            .unwrap_or_default();
        AgentInfo {
            line,
            java_version: text("java_version").unwrap_or_default(),
            java_vendor: text("java_vendor").unwrap_or_default(),
            startup_mode: text("startup_mode").filter(|s| !s.is_empty()),
            startup_outside_request: text("startup_outside_request").filter(|s| !s.is_empty()),
            seen_at: self.received_at.clone(),
        }
    }

    /// True when the agent blocked the request for this event.
    pub fn is_block(&self) -> bool {
        self.action.eq_ignore_ascii_case("block")
    }

    /// A scope is asserted by the agent. A missing request alone says nothing about
    /// where the operation came from. Conflicting or malformed evidence never qualifies.
    fn background_observation(&self) -> bool {
        if !self.is_detection()
            || self.action != "log"
            || self.raw.get("evidence_scope").and_then(Value::as_str) != Some("background")
            || self.raw.get("confidence").and_then(Value::as_i64) != Some(self.confidence)
        {
            return false;
        }
        // Only the two explicit agent formats qualify, even if a conflicting
        // diagnostic would still be routed and retained as a detection.
        let primary_format = match (self.raw.get("kind"), self.raw.get("event")) {
            (Some(kind), None) if kind == "detection" => true,
            (None, Some(event)) if event == "ohmyrasp-detection" => false,
            _ => return false,
        };
        if primary_format != self.raw.get("request").is_some() {
            return false;
        }
        if let Some(request) = self.raw.get("request") {
            let Some(fields) = request.as_object() else {
                return false;
            };
            if fields.len() != 5
                || !fields.iter().all(|(key, value)| match key.as_str() {
                    "method" | "uri" | "query" => value == "",
                    "parameters" | "headers" => value.as_object().is_some_and(Map::is_empty),
                    _ => false,
                })
            {
                return false;
            }
        }
        let Some(details) = self.raw.get("details").and_then(Value::as_object) else {
            return false;
        };
        if ["policy_basis", "input_field", "input_value", "operand"]
            .iter()
            .any(|key| details.contains_key(*key))
            || ["requestControlled", "request_controlled"]
                .iter()
                .any(|key| {
                    details
                        .get(*key)
                        .is_some_and(|v| v != "false" && v != false)
                })
        {
            return false;
        }

        let allowed = |primary: &str, backport: &str| match self.algorithm.split_once('_') {
            Some(("java8" | "java11" | "java17", rule)) => !primary_format && rule == backport,
            _ => primary_format && self.algorithm == primary,
        };
        match details.get("decision_basis") {
            Some(Value::String(basis)) => match basis.as_str() {
                "deployment_artifact" | "source_webroot" => {
                    allowed("writeFile_script", "file_script_write")
                }
                "local_entity" => allowed("xxe_protocol", "xxe_external_entity_protocol"),
                "jmx_connector_lookup" => allowed("jndi_disable_all", "jndi_remote_lookup"),
                "script_evaluation" => {
                    allowed("script_runtime", "command_execution_exploit_primitive")
                }
                _ => false,
            },
            None => allowed("java_compile_runtime", "java_compile_runtime_execution"),
            _ => false,
        }
    }

    /// Keep confidence and detection routing intact. Only explicitly scoped,
    /// eligible observations move from critical to high.
    pub fn severity(&self) -> &'static str {
        if self.class() == EventClass::Observation {
            return "low";
        }
        match self.confidence {
            90..=95 if self.background_observation() => "high",
            c if c >= 90 => "critical",
            c if c >= 75 => "high",
            c if c >= 50 => "medium",
            _ => "low",
        }
    }

    /// The attributes a detection is uploaded with: its action, confidence and latency, the
    /// method, URI, query and peer of the request it had (`request.<k>`), and each member of the
    /// agent's `details` (`detail.<k>`). What the agent reported is kept whole or not at all:
    /// a member that would take the event past the API's upload limits ([`MAX_UPLOAD_DEPTH`],
    /// and [`MAX_UPLOAD_VALUES`] for a batch of it alone) is left out, the request's first, and
    /// `attributes_omitted` counts what was.
    fn detection_attributes(&self) -> Map<String, Value> {
        let mut attributes = Map::new();
        attributes.insert("action".into(), Value::String(self.action.clone()));
        attributes.insert("confidence".into(), json!(self.confidence));
        if let Some(scope) = self
            .raw
            .get("evidence_scope")
            .filter(|v| *v == "background")
        {
            attributes.insert("evidence_scope".into(), scope.clone());
        }
        if let Some(latency) = self.latency_us {
            attributes.insert("latency_us".into(), json!(latency));
        }
        let request = self.raw.get("request").and_then(Value::as_object);
        let request = ["method", "uri", "query", "remote_addr"]
            .into_iter()
            .filter_map(|key| Some((format!("request.{key}"), request?.get(key)?)));
        let details = self
            .raw
            .get("details")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(key, value)| (format!("detail.{key}"), value));
        let mut values_left = MAX_ATTRIBUTE_VALUES - attributes.len();
        let mut omitted = 0;
        for (name, value) in request.chain(details) {
            match values_within(value, MAX_UPLOAD_DEPTH - ATTRIBUTE_DEPTH, values_left) {
                Some(values) => {
                    values_left -= values;
                    attributes.insert(name, value.clone());
                }
                None => omitted += 1,
            }
        }
        if omitted > 0 {
            attributes.insert("attributes_omitted".into(), json!(omitted));
        }
        attributes
    }

    /// Build the `/events/attack` request body, enriching the agent event with
    /// the cloud identity owned by the daemon.
    pub fn to_cloud_attack(&self, ident: &CloudIdentity) -> Value {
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
        body.insert(
            "attributes".into(),
            Value::Object(self.detection_attributes()),
        );
        Value::Object(body)
    }

    /// Build the `/events/attack` request body and attach the deterministic
    /// `client_event_id` inside `attributes` (keeping top-level keys strictly
    /// within the `SecurityEventInput` OpenAPI schema).
    #[cfg_attr(not(test), allow(dead_code))]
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

    /// Build a `SecurityEventBatchItem` for `POST /api/v1/events/batch`.
    ///
    /// - Security detections become `type: "attack"`. Audit observations become `type: "hook"`.
    /// - Deduplicated `HookMiss` diagnostics become `type: "error"`, `hook: "diagnostic"`,
    ///   `algorithm: "hook_miss"` (never `type: "attack"`).
    /// - All other event classes (`Telemetry`, `Lifecycle`, `Ignored`, and
    ///   `hook_miss_suppressed`) return `None` and are never uploaded via `/events/batch`.
    ///
    /// `policy` is the policy the event is reported under: the one installed when it was
    /// received, which is not necessarily the one installed now.
    pub fn to_cloud_batch_item(
        &self,
        policy: Option<&PolicyRef>,
        client_event_id: &str,
    ) -> Option<BatchEventItem> {
        let trimmed_id = client_event_id.trim();
        let client_event_id =
            (!trimmed_id.is_empty()).then(|| truncate_to(trimmed_id, MAX_CLIENT_EVENT_ID_CHARS));
        let (policy_id, policy_version) = match policy {
            Some(PolicyRef {
                id: Some(pid),
                version,
            }) if !pid.is_empty() => (Some(pid.clone()), (*version > 0).then_some(*version)),
            _ => (None, None),
        };
        let occurred_at = if self.timestamp.is_empty() {
            self.received_at.clone()
        } else {
            self.timestamp.clone()
        };

        match self.class() {
            kind @ (EventClass::Detection | EventClass::Observation) => Some(BatchEventItem {
                client_event_id,
                event_type: if kind == EventClass::Observation {
                    "hook"
                } else {
                    "attack"
                }
                .into(),
                policy_id,
                policy_version,
                hook: self.hook.clone(),
                algorithm: self.algorithm.clone(),
                severity: self.severity().into(),
                message: if self.message.is_empty() {
                    "agent event".into()
                } else {
                    self.message.clone()
                },
                occurred_at,
                attributes: self.detection_attributes(),
            }),
            EventClass::Diagnostic => {
                let miss = self.hook_miss()?;
                let mut attributes = Map::new();
                attributes.insert("diagnostic".into(), Value::String("hook_miss".into()));
                attributes.insert(
                    "format".into(),
                    Value::String(match miss.format {
                        DiagnosticFormat::Primary => "primary".into(),
                        DiagnosticFormat::Backport => "backport".into(),
                    }),
                );
                attributes.insert("unit".into(), Value::String(miss.unit.clone()));
                attributes.insert("class".into(), Value::String(miss.class.clone()));
                attributes.insert("reason".into(), Value::String(miss.reason.clone()));
                if let Some(exception) = &miss.exception {
                    attributes.insert("exception".into(), Value::String(exception.clone()));
                }
                if !miss.looked_for.is_empty() {
                    attributes.insert("looked_for".into(), json!(miss.looked_for));
                }
                if let Some(omitted) = miss.looked_for_omitted {
                    attributes.insert("looked_for_omitted".into(), json!(omitted));
                }
                if !miss.found.is_empty() {
                    attributes.insert("found".into(), json!(miss.found));
                }
                if let Some(omitted) = miss.found_omitted {
                    attributes.insert("found_omitted".into(), json!(omitted));
                }
                if let Some(code_source) = &miss.code_source {
                    attributes.insert("code_source".into(), Value::String(code_source.clone()));
                }
                if let Some(code_source_path) = &miss.code_source_path {
                    attributes.insert(
                        "code_source_path".into(),
                        Value::String(code_source_path.clone()),
                    );
                }
                if let Some(version) = &miss.implementation_version {
                    attributes.insert(
                        "implementation_version".into(),
                        Value::String(version.clone()),
                    );
                }
                let message = if !self.message.is_empty() {
                    truncate_chars(&self.message)
                } else {
                    format!(
                        "Hook {} did not apply to {} ({})",
                        if miss.unit.is_empty() {
                            "unknown"
                        } else {
                            miss.unit.as_str()
                        },
                        if miss.class.is_empty() {
                            "unknown"
                        } else {
                            miss.class.as_str()
                        },
                        if miss.reason.is_empty() {
                            "hook_miss"
                        } else {
                            miss.reason.as_str()
                        }
                    )
                };
                Some(BatchEventItem {
                    client_event_id,
                    event_type: "error".into(),
                    policy_id,
                    policy_version,
                    hook: "diagnostic".into(),
                    algorithm: "hook_miss".into(),
                    severity: "medium".into(),
                    message,
                    occurred_at,
                    attributes,
                })
            }
            EventClass::Telemetry | EventClass::Lifecycle | EventClass::Ignored => None,
        }
    }
}

/// Maximum `client_event_id` length accepted by the control plane `/api/v1/events/batch`.
pub const MAX_CLIENT_EVENT_ID_CHARS: usize = 128;

/// One item inside `POST /api/v1/events/batch` (`SecurityEventBatchItem` in `api/api/openapi.yaml`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BatchEventItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_event_id: Option<String>,
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<i64>,
    pub hook: String,
    pub algorithm: String,
    pub severity: String,
    pub message: String,
    pub occurred_at: String,
    pub attributes: Map<String, Value>,
}

impl BatchEventItem {
    /// Convert this batch item into the legacy single-event `SecurityEventInput` body for
    /// `POST /api/v1/events/{type}`, carrying `client_event_id` inside `attributes`.
    pub fn to_single_event_body(&self, ident: &CloudIdentity) -> Value {
        let mut attributes = self.attributes.clone();
        if let Some(id) = &self.client_event_id
            && !id.is_empty()
        {
            attributes.insert("client_event_id".into(), Value::String(id.clone()));
        }
        let mut body = Map::new();
        body.insert("application_id".into(), Value::String(ident.app_id.clone()));
        body.insert(
            "environment_id".into(),
            Value::String(ident.environment_id.clone()),
        );
        body.insert("agent_id".into(), Value::String(ident.agent_id.clone()));
        if let Some(policy_id) = &self.policy_id {
            body.insert("policy_id".into(), Value::String(policy_id.clone()));
            if let Some(version) = self.policy_version
                && version > 0
            {
                body.insert("policy_version".into(), json!(version));
            }
        }
        body.insert("hook".into(), Value::String(self.hook.clone()));
        body.insert("algorithm".into(), Value::String(self.algorithm.clone()));
        body.insert("severity".into(), Value::String(self.severity.clone()));
        body.insert("message".into(), Value::String(self.message.clone()));
        body.insert(
            "occurred_at".into(),
            Value::String(self.occurred_at.clone()),
        );
        body.insert("attributes".into(), Value::Object(attributes));
        Value::Object(body)
    }
}

/// The agent as its last lifecycle (start) line described it, for the local status view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AgentInfo {
    /// `primary`, `java8`, `java11` or `java17`; empty when the line does not say.
    pub line: String,
    pub java_version: String,
    pub java_vendor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_outside_request: Option<String>,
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

/// The JSON values `value` holds, itself included.
pub fn json_values(value: &Value) -> usize {
    1 + match value {
        Value::Array(items) => items.iter().map(json_values).sum(),
        Value::Object(members) => members.values().map(json_values).sum(),
        _ => 0,
    }
}

/// The JSON values `value` holds, itself included, when they are at most `limit` and nest at
/// most `depth` levels below it; `None` otherwise, found without counting past the limit.
fn values_within(value: &Value, depth: usize, limit: usize) -> Option<usize> {
    let mut used = 1;
    let mut count = |child: &Value| {
        used += values_within(child, depth.checked_sub(1)?, limit.checked_sub(used)?)?;
        Some(())
    };
    match value {
        Value::Array(items) => items.iter().try_for_each(&mut count)?,
        Value::Object(members) => members.values().try_for_each(&mut count)?,
        _ => {}
    }
    (used <= limit).then_some(used)
}

/// `text` cut to [`MAX_DIAGNOSTIC_CHARS`] characters, on a character boundary.
fn truncate_chars(text: &str) -> String {
    truncate_to(text, MAX_DIAGNOSTIC_CHARS)
}

/// `text` cut to `max_chars` characters, on a character boundary.
fn truncate_to(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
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

fn observation_marker(raw: &Value) -> bool {
    raw.get("kind").is_some_and(|v| v == "observation")
        || raw
            .get("event")
            .is_some_and(|v| v == "ohmyrasp-observation")
}

/// Parse only prospective audits twice. A typed decode rejects duplicate routing
/// keys that a JSON map would collapse, e.g. conflicting block and observe actions.
fn html_observation(raw: &Value, line: &str) -> bool {
    #[derive(serde::Deserialize)]
    struct Audit {
        kind: Option<String>,
        event: Option<String>,
        hook: String,
        algorithm: String,
        action: String,
        confidence: i64,
        details: Details,
    }
    #[derive(serde::Deserialize)]
    struct Details {
        decision_basis: String,
    }
    let Ok(audit) = serde_json::from_str::<Audit>(line) else {
        return false;
    };
    if audit.action != "observe"
        || audit.algorithm != "fileUpload_multipart_html"
        || audit.details.decision_basis != "html_filename_only"
        || ["diagnostic", "telemetry", "evidence_scope"]
            .iter()
            .any(|k| raw.get(*k).is_some())
    {
        return false;
    }
    match (audit.kind.as_deref(), audit.event.as_deref()) {
        (Some("observation"), None) => {
            raw.get("event").is_none() && audit.hook == "fileUpload" && audit.confidence == 90
        }
        (None, Some("ohmyrasp-observation")) => {
            raw.get("kind").is_none()
                && audit.hook == "MultipartUpload.filename"
                && audit.confidence == 82
        }
        _ => false,
    }
}

/// Check only the lexical evidence sent by the agent. The daemon may be on a
/// different filesystem and must not resolve the supplied path or open it.
fn module_cache_path(path: &str, member: &str) -> bool {
    use regex::Regex;
    use std::sync::LazyLock;

    // Require at least one module directory between the cache and the member.
    static CACHE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"/\.(?:[A-Za-z0-9_-]+-)?cache(?:/[A-Za-z0-9_-]+)+$")
            .expect("valid cache segment")
    });
    static CLASS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[A-Za-z_$][A-Za-z0-9_$]*(?:/[A-Za-z_$][A-Za-z0-9_$]*)+\.class$")
            .expect("valid class entry")
    });
    let Some(root) = path
        .strip_suffix(member)
        .and_then(|prefix| prefix.strip_suffix('/'))
    else {
        return false;
    };
    if !root.starts_with('/')
        || path.encode_utf16().count() > 1024
        || member.len() > 512
        || root.contains(['\\', '%', ':'])
        || root.chars().any(char::is_control)
        || !CACHE.is_match(root)
        || !CLASS.is_match(member)
        || !member.contains("/html/")
    {
        return false;
    }
    // Exactly one html segment, already required inside the package. A
    // deployment segment anywhere else (including before the cache) conflicts.
    let mut html = false;
    let Some(stem) = path[1..].strip_suffix(".class") else {
        return false;
    };
    for part in stem.split('/') {
        match part.to_ascii_lowercase().as_str() {
            "html" if !html => html = true,
            "" | "." | ".." | "webapp" | "webapps" | "webroot" | "root" | "www" | "wwwroot"
            | "htdocs" | "html" | "public" | "static" | "upload" | "uploads" | "web-inf" => {
                return false;
            }
            _ => {}
        }
    }
    html
}

/// A separate typed decode rejects duplicate fields even when the last value
/// would look eligible in the parsed map. Preserve the existing HTML contract.
fn module_cache_observation(raw: &Value, line: &str) -> bool {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Audit {
        kind: Option<String>,
        event: Option<String>,
        hook: String,
        algorithm: String,
        action: String,
        confidence: i64,
        details: Details,
        request: Option<Request>,
        #[serde(rename = "message")]
        _message: Option<String>,
        #[serde(rename = "timestamp")]
        _timestamp: Option<serde::de::IgnoredAny>,
        #[serde(rename = "latency_us")]
        _latency_us: Option<u64>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Details {
        decision_basis: String,
        path: String,
        member: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        method: String,
        uri: String,
        query: String,
        parameters: Map<String, Value>,
        headers: Map<String, Value>,
    }

    let Ok(audit) = serde_json::from_str::<Audit>(line) else {
        return false;
    };
    if audit.action != "observe"
        || audit.confidence != 90
        || audit.details.decision_basis != "module_cache_class"
        || !module_cache_path(&audit.details.path, &audit.details.member)
    {
        return false;
    }
    match (audit.kind.as_deref(), audit.event.as_deref()) {
        (Some("observation"), None) => {
            raw.get("event").is_none()
                && audit.hook == "writeFile"
                && audit.algorithm == "writeFile_script"
                && raw["request"].is_object()
                && audit.request.is_some_and(|r| {
                    r.method.is_empty()
                        && r.uri.is_empty()
                        && r.query.is_empty()
                        && r.parameters.is_empty()
                        && r.headers.is_empty()
                })
        }
        (None, Some("ohmyrasp-observation")) => {
            raw.get("kind").is_none()
                && raw.get("request").is_none()
                && audit.hook == "FileOutputStream.open"
                && matches!(
                    audit.algorithm.as_str(),
                    "java8_file_script_write"
                        | "java11_file_script_write"
                        | "java17_file_script_write"
                )
        }
        _ => false,
    }
}

/// The `kind` as written, or inferred when the line has none. A `kind` that is present and not a
/// string is a writer saying something the daemon cannot read: it is never inferred from the other
/// members, which would let a malformed line pass as a detection. A `"kind":"diagnostic"` on a
/// record that has the shape of a detection is read as the detection it is shaped like: the agents'
/// diagnostics carry no `algorithm` or `action`.
fn kind_field(raw: &Value, line: &str) -> String {
    if observation_marker(raw) {
        let valid = match raw["details"]["decision_basis"].as_str() {
            Some("html_filename_only") => html_observation(raw, line),
            Some("module_cache_class") => module_cache_observation(raw, line),
            _ => false,
        };
        return if valid { "observation" } else { "detection" }.into();
    }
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

fn u64_field(value: &Value, key: &str) -> Option<u64> {
    let v = value.get(key)?;
    v.as_u64()
        .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
        .or_else(|| {
            v.as_f64()
                .filter(|f| f.is_finite() && *f >= 0.0 && *f <= u64::MAX as f64)
                .map(|f| f as u64)
        })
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
    fn only_exact_html_observations_can_leave_the_attack_route() {
        let primary = json!({
            "kind":"observation", "hook":"fileUpload", "algorithm":"fileUpload_multipart_html",
            "action":"observe", "confidence":90, "details":{"decision_basis":"html_filename_only"}
        });
        let backport = json!({
            "event":"ohmyrasp-observation", "hook":"MultipartUpload.filename",
            "algorithm":"fileUpload_multipart_html", "action":"observe", "confidence":82,
            "details":{"decision_basis":"html_filename_only", "operand":"[redacted]"}
        });
        for valid in [&primary, &backport] {
            let event = parse(&valid.to_string());
            assert_eq!(event.class(), EventClass::Observation);
            assert_eq!(event.wal_payload(), *valid);
            assert!(!event.is_detection() && !event.is_block());
            for conflict in [
                json!({"action":"block"}),
                json!({"action":"log"}),
                json!({"algorithm":"other"}),
                json!({"hook":"other"}),
                json!({"confidence":99}),
                json!({"details":{}}),
                json!({"details":{"decision_basis":"other"}}),
                json!({"diagnostic":"hook_miss"}),
                json!({"evidence_scope":"background"}),
                json!({"kind":"detection"}),
                json!({"event":"ohmyrasp-detection"}),
                json!({"kind":"observation","event":"ohmyrasp-observation"}),
            ] {
                let mut raw = valid.clone();
                raw.as_object_mut()
                    .unwrap()
                    .extend(conflict.as_object().unwrap().clone());
                let event = parse(&raw.to_string());
                assert_eq!(event.class(), EventClass::Detection, "{raw}");
                assert_eq!(
                    parse(&event.wal_payload().to_string()).class(),
                    EventClass::Detection
                );
                assert_eq!(
                    event.to_cloud_batch_item(None, "id").unwrap().event_type,
                    "attack"
                );
            }
        }
        for line in [
            r#"{"kind":"detection","kind":"observation","hook":"fileUpload","algorithm":"fileUpload_multipart_html","action":"observe","confidence":90,"details":{"decision_basis":"html_filename_only"}}"#,
            r#"{"event":"ohmyrasp-observation","hook":"MultipartUpload.filename","algorithm":"fileUpload_multipart_html","action":"block","action":"observe","confidence":82,"details":{"decision_basis":"html_filename_only"}}"#,
            r#"{"kind":"observation","hook":"fileUpload","algorithm":"fileUpload_multipart_html","action":"observe","confidence":90,"details":{"decision_basis":"other","decision_basis":"html_filename_only"}}"#,
        ] {
            let event = parse(line);
            assert!(event.is_detection());
            assert!(parse(&event.wal_payload().to_string()).is_detection());
        }
    }

    fn cache_event() -> Value {
        json!({
            "kind":"observation", "hook":"writeFile", "algorithm":"writeFile_script",
            "action":"observe", "confidence":90,
            "request":{"method":"","uri":"","query":"","headers":{},"parameters":{}},
            "details":{"decision_basis":"module_cache_class",
                "path":"/tmp/module-check/.example-lib-cache/reports/org/example/html/AdminList.class",
                "member":"org/example/html/AdminList.class"}
        })
    }

    fn assert_attack(line: &str) {
        let event = parse(line);
        assert!(event.is_detection(), "{line}");
        assert!(parse(&event.wal_payload().to_string()).is_detection());
    }

    #[test]
    fn module_cache_requires_an_exact_background_writer_and_empty_request() {
        let primary = cache_event();
        let backport = json!({
            "event":"ohmyrasp-observation", "action":"observe", "confidence":90,
            "hook":"FileOutputStream.open", "algorithm":"java11_file_script_write",
            "details":primary["details"]
        });
        for valid in [&primary, &backport] {
            let event = parse(&valid.to_string());
            assert_eq!(event.class(), EventClass::Observation);
            assert_eq!(event.wal_payload(), *valid);
            for (key, value) in [
                ("action", json!("block")),
                ("confidence", json!(91)),
                ("event", json!("ohmyrasp-detection")),
                ("kind", json!("detection")),
                ("hook", json!("other")),
                ("request", json!(null)),
                ("algorithm", json!("javaN_file_script_write")),
                ("evidence_scope", json!("background")),
            ] {
                let mut invalid = valid.clone();
                invalid[key] = value;
                assert_attack(&invalid.to_string());
            }
            for (key, value) in [
                ("decision_basis", "deployment_artifact"),
                ("requestControlled", "true"),
                ("member", "org/example/html/adminlist.class"),
            ] {
                let mut invalid = valid.clone();
                invalid["details"][key] = json!(value);
                assert_attack(&invalid.to_string());
            }
        }
        for (source, key) in [(&primary, "uri"), (&backport, "method")] {
            let mut invalid = source.clone();
            invalid["request"][key] = json!("present");
            assert_attack(&invalid.to_string());
        }
        let mut missing = primary.clone();
        missing.as_object_mut().unwrap().remove("request");
        assert_attack(&missing.to_string());
        for field in ["path", "member", "method", "request", "action"] {
            let key = format!(r#""{field}":"#);
            let extra = format!(r#""{field}":"conflict",{key}"#);
            assert_attack(&primary.to_string().replacen(&key, &extra, 1));
        }
    }

    #[test]
    fn module_cache_requires_complete_bounded_paths() {
        let member = format!(
            "org/html/{}.class",
            "A".repeat(512 - "org/html/.class".len())
        );
        let base = "/tmp/.cache/";
        let prefix = format!(
            "{base}{}/",
            "a".repeat(1024 - base.len() - member.len() - 1)
        );
        assert!(module_cache_path(&format!("{prefix}{member}"), &member));
        assert!(!module_cache_path(&format!("/x{prefix}{member}"), &member));
        let long = format!("a{member}");
        assert!(!module_cache_path(&format!("{base}reports/{long}"), &long));
    }

    #[test]
    fn module_cache_rejects_ambiguous_paths_and_deployment_segments() {
        let valid =
            |root: &str, member: &str| module_cache_path(&format!("{root}/{member}"), member);
        let member = "org/example/html/Part$1.class";
        let root = "/tmp/.cache/reports";
        assert!(valid(root, member));
        assert!(valid("/opt/.lib_A2-cache/reports", member));
        for bad in [
            "relative/.cache/reports",
            "//tmp/.cache/reports",
            "/tmp/.cache",
            "/tmp/.cache/",
            "/tmp/.cache/./abc",
            "/tmp/.cache/../abc",
            "/tmp/.cache/a%20b",
            "/tmp/.cache/a:b",
            "/tmp/.cache/a\\b",
            "/tmp/.cache/a\nb",
            "/tmp/.-cache/reports",
            "/tmp/.a.b-cache/reports",
        ] {
            assert!(!valid(bad, member), "{bad}");
        }
        for seg in [
            "webapp", "WebApps", "WEBROOT", "ROOT", "www", "wwwroot", "htdocs", "html", "public",
            "static", "upload", "uploads", "WEB-INF",
        ] {
            assert!(!valid(&format!("/tmp/{seg}/.cache/reports"), member));
            assert!(!valid(root, &format!("org/{seg}/html/X.class")));
        }
        for bad in [
            "html/A.class",
            "org/html.class",
            "org/html/.class",
            "org/html/9A.class",
            "org/html/html.class",
            "org/html/ROOT.class",
            "org//html/A.class",
            "/org/html/A.class",
            "org/html/X.Y.class",
            "org/é/html/A.class",
            "org/html/A.CLASS",
            "org/htmL/X.class",
            "org/a-b/html/A.class",
        ] {
            assert!(!valid(root, bad), "{bad}");
        }
        assert!(!module_cache_path(&format!("{root}{member}"), member));
    }

    fn background_event(algorithm: &str, basis: Option<&str>) -> Value {
        let mut raw = json!({
            "hook": "sample", "algorithm": algorithm, "action": "log",
            "confidence": 95, "evidence_scope": "background", "details": {}
        });
        if algorithm.starts_with("java8_")
            || algorithm.starts_with("java11_")
            || algorithm.starts_with("java17_")
        {
            raw["event"] = json!("ohmyrasp-detection");
        } else {
            raw["kind"] = json!("detection");
            raw["request"] = json!({"method":"","uri":"","query":"","parameters":{},"headers":{}});
        }
        if let Some(basis) = basis {
            raw["details"]["decision_basis"] = json!(basis);
        }
        raw
    }

    #[test]
    fn background_scope_applies_only_to_explicit_rule_and_basis_pairs() {
        let pairs = [
            (
                "writeFile_script",
                "file_script_write",
                Some("deployment_artifact"),
            ),
            (
                "writeFile_script",
                "file_script_write",
                Some("source_webroot"),
            ),
            (
                "xxe_protocol",
                "xxe_external_entity_protocol",
                Some("local_entity"),
            ),
            (
                "jndi_disable_all",
                "jndi_remote_lookup",
                Some("jmx_connector_lookup"),
            ),
            (
                "script_runtime",
                "command_execution_exploit_primitive",
                Some("script_evaluation"),
            ),
            (
                "java_compile_runtime",
                "java_compile_runtime_execution",
                None,
            ),
        ];
        for (primary, backport, basis) in pairs {
            for rule in [
                primary.to_owned(),
                format!("java8_{backport}"),
                format!("java11_{backport}"),
                format!("java17_{backport}"),
            ] {
                for (_, _, candidate) in pairs {
                    let raw = background_event(&rule, candidate);
                    let eligible = candidate == basis
                        || (primary == "writeFile_script"
                            && matches!(candidate, Some("deployment_artifact" | "source_webroot")));
                    assert_eq!(
                        parse(&raw.to_string()).severity(),
                        if eligible { "high" } else { "critical" },
                        "{rule} {candidate:?}"
                    );
                }
            }
            for invalid in [
                backport.to_owned(),
                format!("java21_{backport}"),
                format!("java17_{primary}"),
                format!("java8_java8_{backport}"),
            ] {
                assert_eq!(
                    parse(&background_event(&invalid, basis).to_string()).severity(),
                    "critical"
                );
            }
        }
    }

    #[test]
    fn ambiguous_evidence_keeps_the_original_bucket() {
        let original = background_event("java11_jndi_remote_lookup", Some("jmx_connector_lookup"));
        for key in ["event", "details", "evidence_scope"] {
            let mut raw = original.clone();
            raw.as_object_mut().unwrap().remove(key);
            assert_eq!(parse(&raw.to_string()).severity(), "critical");
        }
        for conflicting in [
            json!({"action":"block"}),
            json!({"action":"LOG"}),
            json!({"kind":"diagnostic"}),
            json!({"kind":"telemetry"}),
            json!({"event":"ohmyrasp-hook-miss"}),
            json!({"evidence_scope":true}),
            json!({"evidence_scope":"other"}),
            json!({"confidence":95.5}),
            json!({"confidence":101}),
            json!({"confidence":100}),
            json!({"details":{"decision_basis":"jmx_connector_lookup", "input_field":"name"}}),
            json!({"details":{"decision_basis":"protected_host_entity"}}),
            json!({"details":{"decision_basis":"jmx_connector_lookup", "requestControlled":"true"}}),
            json!({"details":{"decision_basis":"jmx_connector_lookup", "request_controlled":true}}),
            json!({"details":{"decision_basis":"jmx_connector_lookup", "policy_basis":"explicit"}}),
        ] {
            let mut raw = original.clone();
            raw.as_object_mut()
                .unwrap()
                .extend(conflicting.as_object().unwrap().clone());
            assert_eq!(
                parse(&raw.to_string()).severity(),
                "critical",
                "{conflicting}"
            );
        }
        let original = background_event("jndi_disable_all", Some("jmx_connector_lookup"));
        for request in [
            json!(null),
            json!(""),
            json!([]),
            json!({"method":"HEAD"}),
            json!({"uri":"/"}),
            json!({"query":"x"}),
            json!({"parameters":{"key":[]}}),
            json!({"headers":{"X":"a"}}),
            json!({"method":null}),
            json!({"headers":[]}),
            json!({"unrecognized":""}),
        ] {
            let mut raw = original.clone();
            if request.is_object() {
                raw["request"]
                    .as_object_mut()
                    .unwrap()
                    .extend(request.as_object().unwrap().clone());
            } else {
                raw["request"] = request;
            }
            assert_eq!(parse(&raw.to_string()).severity(), "critical");
        }
        let mut compiler = background_event("java_compile_runtime", None);
        for details in [
            json!(null),
            json!([]),
            json!({"decision_basis":null}),
            json!({"decision_basis":""}),
        ] {
            compiler["details"] = details;
            assert_eq!(parse(&compiler.to_string()).severity(), "critical");
        }
    }

    #[test]
    fn background_scope_preserves_upload_routing_confidence_and_lower_buckets() {
        let ident = CloudIdentity::default();
        let mut raw = background_event("writeFile_script", Some("deployment_artifact"));
        for (confidence, expected) in [
            (49, "low"),
            (50, "medium"),
            (75, "high"),
            (90, "high"),
            (95, "high"),
        ] {
            raw["confidence"] = json!(confidence);
            let event = parse(&raw.to_string());
            let body = event.to_cloud_attack_with_id(&ident, "evt");
            let item = event.to_cloud_batch_item(None, "evt").unwrap();
            assert_eq!(event.raw, raw);
            assert_eq!(item.event_type, "attack");
            assert_eq!(item.severity, expected);
            assert_eq!(item.to_single_event_body(&ident), body);
            assert_eq!(body["attributes"]["confidence"], confidence);
            assert_eq!(body["attributes"]["evidence_scope"], "background");
            assert_eq!(body["attributes"]["action"], "log");
            assert_eq!(
                body["attributes"]["detail.decision_basis"],
                "deployment_artifact"
            );
            assert!(body.get("evidence_scope").is_none());
        }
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

    #[test]
    fn batch_item_matches_single_event_attack_and_maps_hook_miss_to_error() {
        let ident = CloudIdentity {
            app_id: "app1".into(),
            environment_id: "env1".into(),
            agent_id: "agent1".into(),
            policy_id: Some("pol1".into()),
            policy_version: 3,
        };
        let policy = PolicyRef {
            id: Some("pol1".into()),
            version: 3,
        };

        // 1. Detection -> type "attack", and single-event conversion matches to_cloud_attack_with_id.
        let det = parse(
            r#"{"timestamp":"2026-06-06T12:00:00Z","hook":"sql","algorithm":"sqli","action":"block","confidence":92,"message":"sqli","latency_us":17,"details":{"q":"1=1"},"request":{"method":"GET","uri":"/x","query":"a=1"}}"#,
        );
        let item = det
            .to_cloud_batch_item(Some(&policy), "evt_123")
            .expect("detection batch item");
        assert_eq!(item.event_type, "attack");
        assert_eq!(item.client_event_id.as_deref(), Some("evt_123"));
        assert_eq!(item.hook, "sql");
        assert_eq!(item.algorithm, "sqli");
        assert_eq!(item.severity, "critical");
        assert_eq!(
            item.to_single_event_body(&ident),
            det.to_cloud_attack_with_id(&ident, "evt_123")
        );

        // 2. HookMiss (primary and backport) -> type "error", hook "diagnostic", algorithm "hook_miss", NEVER "attack".
        for line in [
            r#"{"timestamp":"2026-06-06T12:00:00Z","kind":"diagnostic","diagnostic":"hook_miss","unit":"SqlHookModule","class":"org.example.Foo","reason":"no_agent_call","code_source":"foo.jar","implementation_version":"1.2.3","looked_for":["m()V"],"found":["n()V"]}"#,
            r#"{"timestamp":1767225600000,"event":"ohmyrasp-hook-miss","unit":"JavaNJdbcTransformer","class":"org.example.Bar","reason":"transform_failed","exception":"boom"}"#,
        ] {
            let ev = parse(line);
            let item = ev
                .to_cloud_batch_item(Some(&policy), "evt_hm")
                .expect("hook_miss batch item");
            assert_eq!(item.event_type, "error");
            assert_ne!(item.event_type, "attack");
            assert_eq!(item.hook, "diagnostic");
            assert_eq!(item.algorithm, "hook_miss");
            assert_eq!(item.severity, "medium");
            assert!(!item.message.is_empty());
            assert_eq!(item.attributes["diagnostic"], json!("hook_miss"));
        }

        // 3. Suppressed diagnostic, telemetry, lifecycle, and ignored never become batch items.
        for non_batch in [
            r#"{"kind":"diagnostic","diagnostic":"hook_miss_suppressed","limit":32}"#,
            r#"{"kind":"telemetry","hook":"http_request","algorithm":"hook_latency","latency_us":10}"#,
            r#"{"event":"ohmyrasp-java17-agent-start","java_version":"17.0.1","agent_args":"secret=hunter2"}"#,
            r#"{"kind":"unknown_future_kind"}"#,
        ] {
            let ev = parse(non_batch);
            assert!(
                ev.to_cloud_batch_item(Some(&policy), "evt_skip").is_none(),
                "{non_batch} must not produce a batch item"
            );
        }
    }

    /// The heartbeat carries the agent's line and JVM version, and the API bounds its body, so
    /// a start line's texts are kept to the characters a diagnostic's are, however long the
    /// agent wrote them.
    #[test]
    fn a_start_lines_texts_are_cut_as_a_diagnostics_are() {
        let long = "9".repeat(20_000);
        let ev = parse(&format!(
            r#"{{"event":"ohmyrasp-java17-agent-start","agent_line":"{long}","java_version":"{long}","java_vendor":"{long}","startup_mode":"{long}","startup_outside_request":"{long}"}}"#
        ));
        let info = ev.agent_info();
        for text in [
            &info.line,
            &info.java_version,
            &info.java_vendor,
            info.startup_mode.as_ref().unwrap(),
            info.startup_outside_request.as_ref().unwrap(),
        ] {
            assert_eq!(text, &"9".repeat(MAX_DIAGNOSTIC_CHARS));
        }
    }

    #[test]
    fn agent_info_never_retains_agent_args() {
        let ev = parse(
            r#"{"event":"ohmyrasp-java17-agent-start","java_version":"17.0.10","java_vendor":"Temurin","agent_args":"token=hunter2,cloud_secret=topsecret"}"#,
        );
        let info = ev.agent_info();
        assert_eq!(info.line, "java17");
        assert_eq!(info.java_version, "17.0.10");
        let serialized = serde_json::to_string(&info).unwrap();
        assert!(!serialized.contains("agent_args"));
        assert!(!serialized.contains("hunter2"));
        assert!(!serialized.contains("topsecret"));
    }

    #[test]
    fn parses_rule_timing_telemetry_without_interfering_with_hook_latency_or_detections() {
        let rt_line = r#"{"timestamp":"2026-06-06T12:00:30Z","kind":"telemetry","telemetry":"rule_timing","window_ms":30000,"rules":[{"hook":"sql","algorithm":"sql_regex","executions":1500,"blocked":4,"total_ns":75000000,"max_ns":850000},{"hook":"command","algorithm":"command_userinput","executions":200,"blocked":0,"total_ns":4000000,"max_ns":120000},{"hook":"","algorithm":"skip_empty_hook","executions":10},{"hook":"sql","algorithm":"skip_neg","executions":-1}]}"#;
        let ev = parse(rt_line);
        assert_eq!(ev.class(), EventClass::Telemetry);
        assert!(!ev.is_detection());
        assert!(ev.to_cloud_batch_item(None, "evt_rt").is_none());

        let batch = ev.rule_timing().expect("parsed rule_timing batch");
        assert_eq!(batch.window_ms, 30_000);
        assert_eq!(batch.rules.len(), 2);
        assert_eq!(
            batch.rules[0],
            RuleTimingSample {
                hook: "sql".into(),
                algorithm: "sql_regex".into(),
                executions: 1500,
                blocked: 4,
                total_ns: 75_000_000,
                max_ns: 850_000,
            }
        );
        assert_eq!(
            batch.rules[1],
            RuleTimingSample {
                hook: "command".into(),
                algorithm: "command_userinput".into(),
                executions: 200,
                blocked: 0,
                total_ns: 4_000_000,
                max_ns: 120_000,
            }
        );

        // Existing hook_latency telemetry remains untouched and does NOT parse as rule_timing.
        let hl = parse(
            r#"{"timestamp":"2026-01-01T00:00:00Z","kind":"telemetry","hook":"http_request","algorithm":"hook_latency","action":"observe","confidence":0,"latency_us":1234}"#,
        );
        assert_eq!(hl.class(), EventClass::Telemetry);
        assert_eq!(hl.latency_us, Some(1234));
        assert!(hl.rule_timing().is_none());

        // Detection lines never parse as rule_timing even if carrying a telemetry property.
        let det = parse(
            r#"{"kind":"detection","telemetry":"rule_timing","hook":"sql","algorithm":"sqli","action":"block","rules":[{"hook":"sql","algorithm":"sqli","executions":1}]}"#,
        );
        assert_eq!(det.class(), EventClass::Detection);
        assert!(det.rule_timing().is_none());
    }
}
