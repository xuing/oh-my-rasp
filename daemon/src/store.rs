//! In-memory event store for the console: a bounded ring of recent events plus
//! rolling counters and a latency reservoir for the "business impact" panel.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::model::{
    AgentEvent, AgentInfo, ControlRefused, HookMiss, RuleTimingBatch, RuleTimingSample,
};
use crate::util::{self, now_rfc3339};

const LATENCY_SAMPLES: usize = 2000;
/// Maximum distinct `(hook, algorithm)` pairs tracked in per-rule timing aggregation.
pub const MAX_RULE_TIMING_KEYS: usize = 512;
/// The most distinct labels `ignored_kinds` keeps; a line of any further kind is counted under
/// [`OTHER_IGNORED`]. A spool producer that writes a new kind on every line cannot grow the map.
const MAX_IGNORED_LABELS: usize = 32;
/// The longest a label is, in characters, before it is used.
const MAX_IGNORED_LABEL_CHARS: usize = 64;
/// Where the kinds past [`MAX_IGNORED_LABELS`] are counted.
pub const OTHER_IGNORED: &str = "(other)";
/// The most distinct hook misses `hook_misses` keeps, each by its unit, class and the identity of the
/// code it came from (file name, path and `Implementation-Version`). A line for a further new miss
/// is only counted in `hook_misses_dropped`, a count of lines, so many JVMs, each reporting its own
/// set, cannot grow the list.
const MAX_HOOK_MISSES: usize = 64;
/// Maximum distinct keys retained in each of `by_hook`, `by_algorithm`, and `by_action`.
/// Further distinct keys are aggregated under [`OTHER_IGNORED`] (`"(other)"`) so a noisy or
/// malicious spool cannot grow the maps unboundedly.
const MAX_COUNTER_KEYS: usize = 512;
/// Maximum JVM lifecycle (`agent-start`) entries retained in `agents`.
const MAX_AGENTS: usize = 32;
/// An agent repeats every minute that it does not follow its control file. Without a line for this
/// long, it follows the file again or its JVM has ended.
const CONTROL_REFUSED_FOR: Duration = Duration::from_secs(150);

/// What the store did with one diagnostic line, for the caller that logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticOutcome {
    /// A hook miss no earlier line named: it is now in `hook_misses`.
    NewHookMiss,
    /// The first line saying that an agent stopped reporting further misses: it set
    /// `hook_misses_suppressed`.
    FirstSuppression,
    /// An agent does not follow its control file, which no line of the last minutes said, or said
    /// with another reason.
    ControlRefused,
    /// Anything else: a repeat, a miss past the bound, a later suppression line, another diagnostic.
    Counted,
}

pub struct EventStore {
    capacity: usize,
    inner: Mutex<Inner>,
}

#[derive(Debug, Clone, Default)]
struct RuleTimingAccum {
    executions: u64,
    blocked: u64,
    total_ns: u64,
    max_ns: u64,
}

/// Persistent dedup identity for a forwarded `HookMiss` (capped at [`MAX_HOOK_MISSES`] = 64).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookMissKey {
    pub unit: String,
    pub class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_source_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implementation_version: Option<String>,
}

impl HookMissKey {
    pub fn from_miss(miss: &HookMiss) -> Self {
        Self {
            unit: miss.unit.clone(),
            class: miss.class.clone(),
            code_source: miss.code_source.clone(),
            code_source_path: miss.code_source_path.clone(),
            implementation_version: miss.implementation_version.clone(),
        }
    }
}

struct Inner {
    events: VecDeque<AgentEvent>,
    total: u64,
    detections: u64,
    observations: u64,
    blocks: u64,
    telemetry: u64,
    by_hook: HashMap<String, u64>,
    by_algorithm: HashMap<String, u64>,
    by_action: HashMap<String, u64>,
    ignored_kinds: HashMap<String, u64>,
    diagnostics: u64,
    hook_misses: Vec<HookMissEntry>,
    forwarded_hook_misses: Vec<HookMissKey>,
    forwarded_hook_misses_path: Option<PathBuf>,
    hook_misses_dropped: u64,
    hook_misses_suppressed: bool,
    hook_misses_suppressed_events: u64,
    control_refused: Option<(Instant, ControlRefused)>,
    agents: VecDeque<AgentInfo>,
    latencies: VecDeque<i64>,
    rule_timings: HashMap<(String, String), RuleTimingAccum>,
    pending_rule_rollups: HashMap<(String, String, String), RuleTimingAccum>,
    started_at: String,
    last_event_at: Option<String>,
}

impl Inner {
    fn control_refused(&self) -> Option<ControlRefused> {
        let (read, refused) = self.control_refused.as_ref()?;
        (read.elapsed() < CONTROL_REFUSED_FOR).then(|| refused.clone())
    }
}

/// One pending per-rule timing sample paired with its source UTC minute bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRuleRollup {
    pub bucket_start: String,
    pub sample: RuleTimingSample,
}

#[derive(Debug, Clone, Serialize)]
pub struct LatencyStats {
    pub samples: usize,
    pub p50_us: i64,
    pub p95_us: i64,
    pub p99_us: i64,
    pub max_us: i64,
    pub avg_us: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Counter {
    pub key: String,
    pub count: u64,
}

/// A hook that did not apply, as the status view keeps it: what the agent reported, when the
/// daemon first read it and how many lines named the same unit, class and code (file name, path and
/// version).
#[derive(Debug, Clone, Serialize)]
pub struct HookMissEntry {
    #[serde(flatten)]
    pub miss: HookMiss,
    /// When the daemon first read a line for this pair.
    pub first_seen: String,
    /// How many lines named this miss (the agents write one per JVM; several JVMs add up).
    pub count: u64,
}

/// Compact diagnostic & JVM summary extracted for heartbeat `runtime_state`
/// without cloning the full console snapshot. Explicitly excludes `agent_args`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeStateSummary {
    pub hook_misses_count: u64,
    pub hook_misses_suppressed: u64,
    pub control_refused: Option<ControlRefused>,
    pub agent_line: String,
    pub java_version: String,
}

/// Cumulative per-rule timing entry exposed in `/api/stats` (`rule_timings`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RuleTimingStat {
    pub hook: String,
    pub algorithm: String,
    pub executions: u64,
    pub blocked: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    pub avg_us: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub total: u64,
    pub detections: u64,
    /// Audit observations forwarded as hook events, outside the local attack log.
    pub observations: u64,
    pub blocks: u64,
    pub telemetry: u64,
    pub retained: usize,
    pub started_at: String,
    pub last_event_at: Option<String>,
    pub latency: LatencyStats,
    /// Aggregated per-rule timing telemetry (capped at 512 `(hook, algorithm)` keys).
    pub rule_timings: Vec<RuleTimingStat>,
    pub by_hook: Vec<Counter>,
    pub by_algorithm: Vec<Counter>,
    pub by_action: Vec<Counter>,
    /// Lines of a `kind` the daemon does not know, by kind (or by `event:<event>` when the line
    /// has no kind). Never counted as detections and never uploaded.
    pub ignored_kinds: Vec<Counter>,
    /// Diagnostic lines of any kind (hook misses and the suppressed line), in total. Never counted
    /// as detections and never uploaded.
    pub diagnostics: u64,
    /// The hooks that did not apply, one entry per distinct (unit, class, code source), at most
    /// 64 of them, in the order first read.
    pub hook_misses: Vec<HookMissEntry>,
    /// Distinct pairs not kept in `hook_misses` because it was full.
    pub hook_misses_dropped: u64,
    /// True once an agent said it stopped writing hook-miss lines for the rest of its JVM's life,
    /// so the list may be incomplete.
    pub hook_misses_suppressed: bool,
    /// Set while an agent says that it does not follow its control file: nothing the daemon writes
    /// there reaches it.
    pub control_refused: Option<ControlRefused>,
    /// The agent as its last start line described it; absent until one was read.
    pub agent: Option<AgentInfo>,
    /// Recent JVM lifecycle (`agent-start`) entries, capped at 32.
    pub agents: Vec<AgentInfo>,
}

impl EventStore {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(capacity: usize) -> Self {
        Self::build(capacity, Vec::new(), None)
    }

    /// Create an [`EventStore`] backed by a persistent `0600` forwarded-`HookMiss`
    /// dedup cache at `hook_miss_cache_path` (e.g. `<buffer_dir>/hook-misses.json`),
    /// restoring up to [`MAX_HOOK_MISSES`] (64) previously forwarded keys on startup
    /// so daemon restarts do not flood duplicate `HookMiss` error events.
    pub fn with_hook_miss_cache(capacity: usize, hook_miss_cache_path: PathBuf) -> Self {
        let restored = load_forwarded_hook_misses(&hook_miss_cache_path);
        Self::build(capacity, restored, Some(hook_miss_cache_path))
    }

    fn build(
        capacity: usize,
        forwarded_hook_misses: Vec<HookMissKey>,
        forwarded_hook_misses_path: Option<PathBuf>,
    ) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(Inner {
                events: VecDeque::new(),
                total: 0,
                detections: 0,
                observations: 0,
                blocks: 0,
                telemetry: 0,
                by_hook: HashMap::new(),
                by_algorithm: HashMap::new(),
                by_action: HashMap::new(),
                ignored_kinds: HashMap::new(),
                diagnostics: 0,
                hook_misses: Vec::new(),
                forwarded_hook_misses,
                forwarded_hook_misses_path,
                hook_misses_dropped: 0,
                hook_misses_suppressed: false,
                hook_misses_suppressed_events: 0,
                control_refused: None,
                agents: VecDeque::new(),
                latencies: VecDeque::new(),
                rule_timings: HashMap::new(),
                pending_rule_rollups: HashMap::new(),
                started_at: now_rfc3339(),
                last_event_at: None,
            }),
        }
    }

    pub fn record(&self, event: &AgentEvent) {
        let mut inner = self.inner.lock().expect("store mutex");
        inner.total += 1;
        if event.is_detection() {
            inner.detections += 1;
        }
        if event.is_block() {
            inner.blocks += 1;
        }
        bump_bounded_counter(&mut inner.by_hook, &event.hook, MAX_COUNTER_KEYS);
        bump_bounded_counter(&mut inner.by_algorithm, &event.algorithm, MAX_COUNTER_KEYS);
        bump_bounded_counter(&mut inner.by_action, &event.action, MAX_COUNTER_KEYS);
        if let Some(latency) = event.latency_us
            && latency >= 0
        {
            inner.latencies.push_back(latency);
            while inner.latencies.len() > LATENCY_SAMPLES {
                inner.latencies.pop_front();
            }
        }
        inner.last_event_at = Some(event.received_at.clone());

        inner.events.push_back(event.clone());
        let capacity = self.capacity;
        while inner.events.len() > capacity {
            inner.events.pop_front();
        }
    }

    pub fn record_observation(&self) {
        let mut inner = self.inner.lock().expect("store mutex");
        inner.observations = inner.observations.saturating_add(1);
    }

    /// Record a telemetry-only latency sample: it feeds the business-latency
    /// panel but is not a detection, so it stays out of the attack log and the
    /// detection counters.
    pub fn record_latency(&self, event: &AgentEvent) {
        let Some(latency) = event.latency_us.filter(|v| *v >= 0) else {
            return;
        };
        let mut inner = self.inner.lock().expect("store mutex");
        inner.telemetry += 1;
        inner.latencies.push_back(latency);
        while inner.latencies.len() > LATENCY_SAMPLES {
            inner.latencies.pop_front();
        }
    }

    /// Aggregate a 5.1 per-rule timing telemetry window into cumulative stats
    /// (for `/api/stats` and the local console) and into the pending rollup
    /// bucket (for periodic cloud flush to `/api/v1/telemetry/rule-overhead`).
    /// Both maps share the exact same [`MAX_RULE_TIMING_KEYS`] (512) key budget
    /// so draining `pending_rule_rollups` can never widen the tracked key set.
    pub fn record_rule_timing(&self, batch: &RuleTimingBatch) {
        let bucket_start = batch
            .bucket_start
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(util::now_minute_rfc3339);
        let mut inner = self.inner.lock().expect("store mutex");
        inner.telemetry += 1;
        for sample in &batch.rules {
            if merge_rule_timing(&mut inner.rule_timings, sample) {
                merge_pending_rule_timing(&mut inner.pending_rule_rollups, &bucket_start, sample);
            }
        }
    }

    /// Drain the pending per-rule timing rollup bucket for periodic upload to
    /// `POST /api/v1/telemetry/rule-overhead`. Returns entries sorted
    /// deterministically by `(bucket_start, hook, algorithm)`.
    pub fn take_pending_rule_rollups(&self) -> Vec<PendingRuleRollup> {
        let mut inner = self.inner.lock().expect("store mutex");
        let drained = std::mem::take(&mut inner.pending_rule_rollups);
        let mut out: Vec<PendingRuleRollup> = drained
            .into_iter()
            .map(|((bucket_start, hook, algorithm), acc)| PendingRuleRollup {
                bucket_start,
                sample: RuleTimingSample {
                    hook,
                    algorithm,
                    executions: acc.executions,
                    blocked: acc.blocked,
                    total_ns: acc.total_ns,
                    max_ns: acc.max_ns,
                },
            })
            .collect();
        out.sort_by(|a, b| {
            a.bucket_start
                .cmp(&b.bucket_start)
                .then_with(|| a.sample.hook.cmp(&b.sample.hook))
                .then_with(|| a.sample.algorithm.cmp(&b.sample.algorithm))
        });
        out
    }

    /// Record an agent lifecycle (start) line: appends to the bounded 32-entry
    /// `agents` list (and keeps `stats.agent` pointing to the latest entry).
    /// It is not a detection, so it counts nowhere else.
    pub fn record_lifecycle(&self, event: &AgentEvent) {
        let mut inner = self.inner.lock().expect("store mutex");
        inner.agents.push_back(event.agent_info());
        while inner.agents.len() > MAX_AGENTS {
            inner.agents.pop_front();
        }
    }

    /// Count a line of a kind the daemon does not know. It is not retained, not counted as a
    /// detection and not uploaded.
    pub fn record_ignored(&self, event: &AgentEvent) {
        let label = truncated_label(event.ignored_label());
        tracing::debug!(%label, "ignoring an agent line of an unknown kind");
        let mut inner = self.inner.lock().expect("store mutex");
        let known = inner.ignored_kinds.contains_key(&label);
        let key = if known || inner.ignored_kinds.len() < MAX_IGNORED_LABELS {
            label
        } else {
            OTHER_IGNORED.to_string()
        };
        *inner.ignored_kinds.entry(key).or_default() += 1;
    }

    /// Return true when `miss` has not yet been forwarded (across restarts via
    /// `hook-misses.json`, in this run's `hook_misses`, or in `pending_in_batch`)
    /// and fits within [`MAX_HOOK_MISSES`] (64).
    ///
    /// This read-only check lets the tailer decide which new deduplicated
    /// `HookMiss` lines to append to the durable WAL *before* mutating
    /// [`EventStore`], so a failed WAL append that retries the batch does not
    /// lose the forwarding decision.
    pub fn is_new_hook_miss(&self, miss: &HookMiss, pending_in_batch: &[HookMiss]) -> bool {
        let key = HookMissKey::from_miss(miss);
        let inner = self.inner.lock().expect("store mutex");
        if inner.forwarded_hook_misses.len() + pending_in_batch.len() >= MAX_HOOK_MISSES
            || inner.hook_misses.len() + pending_in_batch.len() >= MAX_HOOK_MISSES
        {
            return false;
        }
        if inner.forwarded_hook_misses.contains(&key) {
            return false;
        }
        if inner
            .hook_misses
            .iter()
            .any(|kept| same_hook_miss(&kept.miss, miss))
        {
            return false;
        }
        !pending_in_batch
            .iter()
            .any(|queued| same_hook_miss(queued, miss))
    }

    /// Record `misses` as durably enqueued for cloud forwarding and atomically
    /// persist the bounded 64-entry dedup key set (`0600`) to `hook-misses.json`
    /// when a cache path is configured.
    pub fn mark_hook_misses_forwarded(&self, misses: &[HookMiss]) {
        if misses.is_empty() {
            return;
        }
        let persist_snapshot = {
            let mut inner = self.inner.lock().expect("store mutex");
            let mut changed = false;
            for miss in misses {
                if inner.forwarded_hook_misses.len() >= MAX_HOOK_MISSES {
                    break;
                }
                let key = HookMissKey::from_miss(miss);
                if !inner.forwarded_hook_misses.contains(&key) {
                    inner.forwarded_hook_misses.push(key);
                    changed = true;
                }
            }
            if changed {
                inner
                    .forwarded_hook_misses_path
                    .clone()
                    .map(|path| (path, inner.forwarded_hook_misses.clone()))
            } else {
                None
            }
        };
        if let Some((path, keys)) = persist_snapshot
            && let Err(err) = save_forwarded_hook_misses(&path, &keys)
        {
            tracing::warn!(
                %err,
                path = %path.display(),
                "failed to persist forwarded hook-miss dedup cache"
            );
        }
    }

    /// Compact summary of hook-miss counts and latest JVM runtime metadata for
    /// heartbeat `runtime_state`. Never includes `agent_args`.
    pub fn runtime_state_summary(&self) -> RuntimeStateSummary {
        let inner = self.inner.lock().expect("store mutex");
        let latest = inner.agents.back();
        RuntimeStateSummary {
            hook_misses_count: inner.hook_misses.len() as u64,
            hook_misses_suppressed: inner
                .hook_misses_dropped
                .saturating_add(inner.hook_misses_suppressed_events),
            control_refused: inner.control_refused(),
            agent_line: latest.map(|a| a.line.clone()).unwrap_or_default(),
            java_version: latest.map(|a| a.java_version.clone()).unwrap_or_default(),
        }
    }

    /// Count an agent diagnostic line. It is not retained in the attack log and
    /// never counted as a detection. A hook miss is kept per unit, class and code
    /// identity (file name, path and version, so two JARs of one file name, or
    /// two versions, are two entries) and the outcome says when that miss is new
    /// and kept, so the caller logs it once; the first line that says further
    /// misses are suppressed sets `hook_misses_suppressed` and says so, so the
    /// caller warns once. Any other diagnostic is only counted in the total.
    pub fn record_diagnostic(&self, event: &AgentEvent) -> DiagnosticOutcome {
        let miss = event.hook_miss();
        let mut inner = self.inner.lock().expect("store mutex");
        inner.diagnostics += 1;
        if event.is_hook_miss_suppressed() {
            let first = !inner.hook_misses_suppressed;
            inner.hook_misses_suppressed = true;
            inner.hook_misses_suppressed_events =
                inner.hook_misses_suppressed_events.saturating_add(1);
            return if first {
                DiagnosticOutcome::FirstSuppression
            } else {
                DiagnosticOutcome::Counted
            };
        }
        if let Some(refused) = event.control_refused() {
            let news = inner.control_refused().as_ref() != Some(&refused);
            inner.control_refused = Some((Instant::now(), refused));
            return if news {
                DiagnosticOutcome::ControlRefused
            } else {
                DiagnosticOutcome::Counted
            };
        }
        let Some(miss) = miss else {
            return DiagnosticOutcome::Counted;
        };
        if let Some(kept) = inner
            .hook_misses
            .iter_mut()
            .find(|kept| same_hook_miss(&kept.miss, &miss))
        {
            kept.count += 1;
            return DiagnosticOutcome::Counted;
        }
        if inner.hook_misses.len() >= MAX_HOOK_MISSES {
            inner.hook_misses_dropped += 1;
            tracing::debug!(unit = ?miss.unit, class = ?miss.class, "hook-miss list full; counting only");
            return DiagnosticOutcome::Counted;
        }
        inner.hook_misses.push(HookMissEntry {
            miss,
            first_seen: event.received_at.clone(),
            count: 1,
        });
        DiagnosticOutcome::NewHookMiss
    }

    /// Most-recent-first slice of retained events, optionally filtered.
    pub fn recent(
        &self,
        limit: usize,
        hook: Option<&str>,
        action: Option<&str>,
    ) -> Vec<AgentEvent> {
        let inner = self.inner.lock().expect("store mutex");
        inner
            .events
            .iter()
            .rev()
            .filter(|e| hook.is_none_or(|h| e.hook.contains(h)))
            .filter(|e| action.is_none_or(|a| e.action.eq_ignore_ascii_case(a)))
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn stats(&self) -> StatsSnapshot {
        let inner = self.inner.lock().expect("store mutex");
        StatsSnapshot {
            total: inner.total,
            detections: inner.detections,
            observations: inner.observations,
            blocks: inner.blocks,
            telemetry: inner.telemetry,
            retained: inner.events.len(),
            started_at: inner.started_at.clone(),
            last_event_at: inner.last_event_at.clone(),
            latency: latency_stats(&inner.latencies),
            rule_timings: rule_timing_stats(&inner.rule_timings),
            by_hook: top_counters(&inner.by_hook, 20),
            by_algorithm: top_counters(&inner.by_algorithm, 20),
            by_action: top_counters(&inner.by_action, 20),
            ignored_kinds: top_counters(&inner.ignored_kinds, 20),
            diagnostics: inner.diagnostics,
            hook_misses: inner.hook_misses.clone(),
            hook_misses_dropped: inner.hook_misses_dropped,
            hook_misses_suppressed: inner.hook_misses_suppressed,
            control_refused: inner.control_refused(),
            agent: inner.agents.back().cloned(),
            agents: inner.agents.iter().cloned().collect(),
        }
    }
}

fn merge_rule_timing(
    map: &mut HashMap<(String, String), RuleTimingAccum>,
    sample: &RuleTimingSample,
) -> bool {
    if sample.hook.is_empty() || sample.algorithm.is_empty() {
        return false;
    }
    let key = (sample.hook.clone(), sample.algorithm.clone());
    if let Some(acc) = map.get_mut(&key) {
        acc.executions = acc.executions.saturating_add(sample.executions);
        acc.blocked = acc.blocked.saturating_add(sample.blocked);
        acc.total_ns = acc.total_ns.saturating_add(sample.total_ns);
        acc.max_ns = acc.max_ns.max(sample.max_ns);
        return true;
    }
    if map.len() < MAX_RULE_TIMING_KEYS {
        map.insert(
            key,
            RuleTimingAccum {
                executions: sample.executions,
                blocked: sample.blocked,
                total_ns: sample.total_ns,
                max_ns: sample.max_ns,
            },
        );
        true
    } else {
        false
    }
}

fn merge_pending_rule_timing(
    map: &mut HashMap<(String, String, String), RuleTimingAccum>,
    bucket_start: &str,
    sample: &RuleTimingSample,
) -> bool {
    if sample.hook.is_empty() || sample.algorithm.is_empty() {
        return false;
    }
    let key = (
        bucket_start.to_string(),
        sample.hook.clone(),
        sample.algorithm.clone(),
    );
    if let Some(acc) = map.get_mut(&key) {
        acc.executions = acc.executions.saturating_add(sample.executions);
        acc.blocked = acc.blocked.saturating_add(sample.blocked);
        acc.total_ns = acc.total_ns.saturating_add(sample.total_ns);
        acc.max_ns = acc.max_ns.max(sample.max_ns);
        return true;
    }
    if map.len() < MAX_RULE_TIMING_KEYS * 4 {
        map.insert(
            key,
            RuleTimingAccum {
                executions: sample.executions,
                blocked: sample.blocked,
                total_ns: sample.total_ns,
                max_ns: sample.max_ns,
            },
        );
        true
    } else {
        false
    }
}

fn load_forwarded_hook_misses(path: &Path) -> Vec<HookMissKey> {
    let text = match util::read_to_string_nofollow(path) {
        Ok(t) => t,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(err) => {
            tracing::warn!(%err, path = %path.display(), "could not read hook-misses dedup cache");
            return Vec::new();
        }
    };
    let parsed: Vec<HookMissKey> = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(%err, path = %path.display(), "ignoring corrupt hook-misses dedup cache");
            return Vec::new();
        }
    };
    let mut deduped = Vec::with_capacity(parsed.len().min(MAX_HOOK_MISSES));
    for key in parsed {
        if deduped.len() >= MAX_HOOK_MISSES {
            break;
        }
        if !deduped.contains(&key) {
            deduped.push(key);
        }
    }
    deduped
}

fn save_forwarded_hook_misses(path: &Path, keys: &[HookMissKey]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        util::ensure_private_dir(parent, 0o700)?;
    }
    let bytes = serde_json::to_vec_pretty(keys)?;
    util::atomic_write_file(path, &bytes, 0o600)?;
    Ok(())
}

fn rule_timing_stats(map: &HashMap<(String, String), RuleTimingAccum>) -> Vec<RuleTimingStat> {
    let mut stats: Vec<RuleTimingStat> = map
        .iter()
        .map(|((hook, algorithm), acc)| {
            let avg_us = if acc.executions > 0 {
                (acc.total_ns as f64) / (acc.executions as f64) / 1_000.0
            } else {
                0.0
            };
            RuleTimingStat {
                hook: hook.clone(),
                algorithm: algorithm.clone(),
                executions: acc.executions,
                blocked: acc.blocked,
                total_ns: acc.total_ns,
                max_ns: acc.max_ns,
                avg_us,
            }
        })
        .collect();
    stats.sort_by(|a, b| {
        b.total_ns
            .cmp(&a.total_ns)
            .then_with(|| b.executions.cmp(&a.executions))
            .then_with(|| a.hook.cmp(&b.hook))
            .then_with(|| a.algorithm.cmp(&b.algorithm))
    });
    stats
}

fn same_hook_miss(a: &HookMiss, b: &HookMiss) -> bool {
    a.unit == b.unit
        && a.class == b.class
        && a.code_source == b.code_source
        && a.code_source_path == b.code_source_path
        && a.implementation_version == b.implementation_version
}

fn bump_bounded_counter(map: &mut HashMap<String, u64>, key: &str, cap: usize) {
    if key.is_empty() {
        return;
    }
    if let Some(count) = map.get_mut(key) {
        *count += 1;
        return;
    }
    if map.len() < cap {
        map.insert(key.to_string(), 1);
    } else {
        *map.entry(OTHER_IGNORED.to_string()).or_default() += 1;
    }
}

/// The label cut to [`MAX_IGNORED_LABEL_CHARS`] characters.
fn truncated_label(label: String) -> String {
    match label.char_indices().nth(MAX_IGNORED_LABEL_CHARS) {
        Some((end, _)) => label[..end].to_string(),
        None => label,
    }
}

fn latency_stats(samples: &VecDeque<i64>) -> LatencyStats {
    if samples.is_empty() {
        return LatencyStats {
            samples: 0,
            p50_us: 0,
            p95_us: 0,
            p99_us: 0,
            max_us: 0,
            avg_us: 0,
        };
    }
    let mut sorted: Vec<i64> = samples.iter().copied().collect();
    sorted.sort_unstable();
    let sum: i64 = sorted.iter().sum();
    let n = sorted.len();
    LatencyStats {
        samples: n,
        p50_us: percentile(&sorted, 50.0),
        p95_us: percentile(&sorted, 95.0),
        p99_us: percentile(&sorted, 99.0),
        max_us: *sorted.last().unwrap(),
        avg_us: sum / n as i64,
    }
}

/// Nearest-rank percentile over a pre-sorted slice.
fn percentile(sorted: &[i64], pct: f64) -> i64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (pct / 100.0 * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn top_counters(map: &HashMap<String, u64>, limit: usize) -> Vec<Counter> {
    let mut counters: Vec<Counter> = map
        .iter()
        .map(|(k, v)| Counter {
            key: k.clone(),
            count: *v,
        })
        .collect();
    counters.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    counters.truncate(limit);
    counters
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event(seq: u64, hook: &str, action: &str, latency: Option<i64>) -> AgentEvent {
        AgentEvent {
            seq,
            received_at: "2026-06-06T00:00:00Z".into(),
            kind: "detection".into(),
            timestamp: String::new(),
            hook: hook.into(),
            algorithm: "alg".into(),
            action: action.into(),
            confidence: 80,
            message: String::new(),
            latency_us: latency,
            raw: json!({"hook": hook, "action": action}),
        }
    }

    fn ignored(seq: u64, kind: &str) -> AgentEvent {
        AgentEvent {
            kind: kind.into(),
            ..event(seq, "h", "log", None)
        }
    }

    /// A spool producer that writes a new kind on every line cannot grow the map: past the
    /// limit the kinds are counted under `(other)`, and nothing is lost from the total.
    #[test]
    fn the_ignored_kinds_are_bounded_however_many_distinct_kinds_arrive() {
        let store = EventStore::new(10);
        for seq in 0..10_000u64 {
            store.record_ignored(&ignored(seq, &format!("kind-{seq}")));
        }
        {
            let inner = store.inner.lock().unwrap();
            assert!(
                inner.ignored_kinds.len() <= MAX_IGNORED_LABELS + 1,
                "{} labels",
                inner.ignored_kinds.len()
            );
            assert_eq!(inner.ignored_kinds.values().sum::<u64>(), 10_000);
            assert_eq!(
                inner.ignored_kinds[OTHER_IGNORED],
                10_000 - MAX_IGNORED_LABELS as u64
            );
        }
        // A kind that already has a label keeps counting under it.
        store.record_ignored(&ignored(0, "kind-0"));
        let stats = store.stats();
        let kind0 = stats.ignored_kinds.iter().find(|c| c.key == "kind-0");
        assert_eq!(kind0.map(|c| c.count), Some(2));
    }

    fn hook_miss_event(seq: u64, unit: &str, class: &str, code_source: Option<&str>) -> AgentEvent {
        let raw = json!({
            "kind": "diagnostic", "diagnostic": "hook_miss", "unit": unit, "class": class,
            "reason": "no_agent_call", "code_source": code_source,
        });
        AgentEvent::parse_line(seq, format!("t{seq}"), &raw.to_string()).unwrap()
    }

    /// A miss that names the code it came from by file name, path and version.
    fn located_miss_event(seq: u64, path: &str, version: Option<&str>) -> AgentEvent {
        let raw = json!({
            "kind": "diagnostic", "diagnostic": "hook_miss", "unit": "U", "class": "a.C",
            "reason": "no_agent_call", "code_source": "x.jar", "code_source_path": path,
            "implementation_version": version,
        });
        AgentEvent::parse_line(seq, format!("t{seq}"), &raw.to_string()).unwrap()
    }

    fn is_new(outcome: DiagnosticOutcome) -> bool {
        outcome == DiagnosticOutcome::NewHookMiss
    }

    /// Many JVMs, each reporting its own classes, cannot grow the list: past the limit a new pair
    /// is only counted, and a pair already kept keeps counting.
    #[test]
    fn the_hook_misses_are_bounded_however_many_distinct_pairs_arrive() {
        let store = EventStore::new(10);
        for seq in 0..10_000u64 {
            let new = store.record_diagnostic(&hook_miss_event(
                seq,
                "U",
                &format!("a.C{seq}"),
                Some("x.jar"),
            ));
            assert_eq!(is_new(new), seq < MAX_HOOK_MISSES as u64, "pair {seq}");
        }
        assert!(!is_new(store.record_diagnostic(&hook_miss_event(
            0,
            "U",
            "a.C0",
            Some("x.jar")
        ))));
        let stats = store.stats();
        assert_eq!(stats.hook_misses.len(), MAX_HOOK_MISSES);
        assert_eq!(
            stats.hook_misses_dropped,
            10_000 - MAX_HOOK_MISSES as u64,
            "a count of lines, not of distinct misses"
        );
        assert_eq!(stats.diagnostics, 10_001);
        assert_eq!(stats.hook_misses[0].count, 2, "a kept pair keeps counting");
        assert_eq!(stats.hook_misses[0].first_seen, "t0");
        assert!(!stats.hook_misses_suppressed);
        // None of it is a detection or an ignored kind.
        assert_eq!((stats.total, stats.detections, stats.retained), (0, 0, 0));
        assert!(stats.ignored_kinds.is_empty());
    }

    #[test]
    fn a_hook_miss_is_one_entry_per_unit_class_and_code_source() {
        let store = EventStore::new(10);
        assert!(is_new(store.record_diagnostic(&hook_miss_event(
            1,
            "U",
            "a.C",
            Some("x-1.jar")
        ))));
        assert!(!is_new(store.record_diagnostic(&hook_miss_event(
            2,
            "U",
            "a.C",
            Some("x-1.jar")
        ))));
        assert!(is_new(store.record_diagnostic(&hook_miss_event(
            3,
            "U",
            "a.C",
            Some("x-2.jar")
        ))));
        assert!(is_new(
            store.record_diagnostic(&hook_miss_event(4, "U", "a.C", None))
        ));
        assert!(is_new(store.record_diagnostic(&hook_miss_event(
            5,
            "V",
            "a.C",
            Some("x-1.jar")
        ))));
        let stats = store.stats();
        let counts: Vec<u64> = stats.hook_misses.iter().map(|m| m.count).collect();
        assert_eq!(counts, [2, 1, 1, 1]);
        assert_eq!(stats.diagnostics, 5);
        // The members of the entry are serialised flat, next to `first_seen` and `count`.
        let first = serde_json::to_value(&stats.hook_misses[0]).unwrap();
        assert_eq!(first["unit"], "U");
        assert_eq!(first["format"], "primary");
        assert_eq!(first["first_seen"], "t1");
        assert_eq!(first["count"], 2);
    }

    /// Two JARs of one file name, in different places or of different versions, are two misses: the
    /// file name alone does not say which library the line is about.
    #[test]
    fn jars_of_one_file_name_are_told_apart_by_path_and_version() {
        let store = EventStore::new(10);
        assert!(is_new(store.record_diagnostic(&located_miss_event(
            1,
            "/a/x.jar",
            Some("1.0")
        ))));
        assert!(!is_new(store.record_diagnostic(&located_miss_event(
            2,
            "/a/x.jar",
            Some("1.0")
        ))));
        assert!(
            is_new(store.record_diagnostic(&located_miss_event(3, "/b/x.jar", Some("1.0")))),
            "another path"
        );
        assert!(
            is_new(store.record_diagnostic(&located_miss_event(4, "/a/x.jar", Some("2.0")))),
            "another version"
        );
        assert!(
            is_new(store.record_diagnostic(&located_miss_event(5, "/a/x.jar", None))),
            "no version"
        );
        let counts: Vec<u64> = store.stats().hook_misses.iter().map(|m| m.count).collect();
        assert_eq!(counts, [2, 1, 1, 1]);
    }

    #[test]
    fn the_suppressed_line_sets_the_flag_and_is_otherwise_only_counted() {
        let store = EventStore::new(10);
        let line = r#"{"event":"ohmyrasp-hook-miss-suppressed","limit":32}"#;
        let event = AgentEvent::parse_line(1, "t".into(), line).unwrap();
        assert_eq!(
            store.record_diagnostic(&event),
            DiagnosticOutcome::FirstSuppression
        );
        let stats = store.stats();
        assert!(stats.hook_misses_suppressed);
        assert_eq!((stats.diagnostics, stats.hook_misses.len()), (1, 0));
        // A JVM after the first says it again: counted, and the transition has happened.
        assert_eq!(store.record_diagnostic(&event), DiagnosticOutcome::Counted);
        assert_eq!(store.stats().diagnostics, 2);
    }

    #[test]
    fn a_refused_control_file_is_news_once_and_is_forgotten_without_further_lines() {
        let store = EventStore::new(10);
        let line = |reason: &str| {
            let line = format!(
                r#"{{"kind":"diagnostic","diagnostic":"control_refused","path":"/c.json","reason":"{reason}","mode":"monitor"}}"#
            );
            store.record_diagnostic(&AgentEvent::parse_line(1, "t".into(), &line).unwrap())
        };
        assert_eq!(store.stats().control_refused, None);
        assert_eq!(line("a"), DiagnosticOutcome::ControlRefused);
        assert_eq!(line("a"), DiagnosticOutcome::Counted);
        assert_eq!(line("b"), DiagnosticOutcome::ControlRefused);
        let refused = store.runtime_state_summary().control_refused.unwrap();
        assert_eq!(
            (refused.reason.as_str(), refused.mode.as_str()),
            ("b", "monitor")
        );

        let mut inner = store.inner.lock().unwrap();
        inner.control_refused.as_mut().unwrap().0 = Instant::now() - CONTROL_REFUSED_FOR;
        drop(inner);
        assert_eq!(store.stats().control_refused, None);
        assert_eq!(line("b"), DiagnosticOutcome::ControlRefused);
    }

    #[test]
    fn an_ignored_label_is_cut_to_64_characters_before_it_is_used() {
        let store = EventStore::new(10);
        store.record_ignored(&ignored(1, &"k".repeat(10_000)));
        // Multi-byte characters are cut on a character boundary.
        store.record_ignored(&ignored(2, &"\u{e9}".repeat(100)));
        let stats = store.stats();
        let keys: Vec<&str> = stats.ignored_kinds.iter().map(|c| c.key.as_str()).collect();
        assert!(keys.contains(&"k".repeat(64).as_str()), "{keys:?}");
        assert!(keys.contains(&"\u{e9}".repeat(64).as_str()), "{keys:?}");
    }

    #[test]
    fn ring_caps_and_counts() {
        let store = EventStore::new(2);
        store.record(&event(1, "a", "log", Some(10)));
        store.record(&event(2, "b", "block", Some(30)));
        store.record(&event(3, "c", "log", Some(50)));
        let stats = store.stats();
        assert_eq!(stats.total, 3);
        assert_eq!(stats.blocks, 1);
        assert_eq!(stats.retained, 2); // capped
        assert_eq!(stats.latency.samples, 3);
        assert_eq!(stats.latency.max_us, 50);
        // most recent first
        let recent = store.recent(10, None, None);
        assert_eq!(recent[0].hook, "c");
    }

    #[test]
    fn telemetry_feeds_latency_only_not_attack_log() {
        let store = EventStore::new(10);
        store.record(&event(1, "sql", "block", Some(20)));
        let mut tel = event(2, "http_request", "observe", Some(80));
        tel.kind = "telemetry".into();
        store.record_latency(&tel);
        let stats = store.stats();
        assert_eq!(stats.detections, 1);
        assert_eq!(stats.telemetry, 1);
        assert_eq!(stats.retained, 1, "telemetry not added to the attack log");
        assert_eq!(stats.latency.samples, 2, "both latencies counted");
        assert_eq!(stats.latency.max_us, 80);
    }

    #[test]
    fn filters_by_hook_and_action() {
        let store = EventStore::new(10);
        store.record(&event(1, "ProcessBuilder.start", "block", None));
        store.record(&event(2, "sql", "log", None));
        assert_eq!(store.recent(10, Some("sql"), None).len(), 1);
        assert_eq!(store.recent(10, None, Some("block")).len(), 1);
    }

    #[test]
    fn counter_maps_are_bounded_to_512_keys_plus_other() {
        let store = EventStore::new(10);
        for i in 0..1_000u64 {
            let mut ev = event(i, &format!("hook-{i}"), &format!("act-{i}"), None);
            ev.algorithm = format!("alg-{i}");
            store.record(&ev);
        }
        let inner = store.inner.lock().unwrap();
        for (name, map) in [
            ("by_hook", &inner.by_hook),
            ("by_algorithm", &inner.by_algorithm),
            ("by_action", &inner.by_action),
        ] {
            assert!(
                map.len() <= MAX_COUNTER_KEYS + 1,
                "{name} grew to {}",
                map.len()
            );
            assert_eq!(map.values().sum::<u64>(), 1_000, "{name} sum");
            assert_eq!(
                map[OTHER_IGNORED],
                1_000 - MAX_COUNTER_KEYS as u64,
                "{name} overflow"
            );
        }
    }

    #[test]
    fn tracks_up_to_32_jvm_lifecycle_entries_while_preserving_latest_agent() {
        let store = EventStore::new(10);
        for i in 1..=40u64 {
            let line = format!(
                r#"{{"event":"ohmyrasp-java17-agent-start","java_version":"17.0.{i}","java_vendor":"Vendor"}}"#
            );
            let ev = AgentEvent::parse_line(i, format!("t{i}"), &line).unwrap();
            store.record_lifecycle(&ev);
        }
        let stats = store.stats();
        assert_eq!(stats.agents.len(), MAX_AGENTS);
        assert_eq!(stats.agents.first().unwrap().java_version, "17.0.9");
        assert_eq!(stats.agents.last().unwrap().java_version, "17.0.40");
        assert_eq!(stats.agent.as_ref().unwrap().java_version, "17.0.40");
    }

    #[test]
    fn rule_timings_aggregate_additively_compute_avg_us_and_bound_to_512_keys() {
        let store = EventStore::new(10);

        // Two windows for the same rule add executions/blocked/total_ns and take max(max_ns).
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:00:00Z".into()),
            rules: vec![
                RuleTimingSample {
                    hook: "sql".into(),
                    algorithm: "sql_regex".into(),
                    executions: 1000,
                    blocked: 3,
                    total_ns: 40_000_000,
                    max_ns: 500_000,
                },
                RuleTimingSample {
                    hook: "command".into(),
                    algorithm: "cmd_exec".into(),
                    executions: 100,
                    blocked: 1,
                    total_ns: 2_000_000,
                    max_ns: 80_000,
                },
            ],
        });
        store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:00:00Z".into()),
            rules: vec![RuleTimingSample {
                hook: "sql".into(),
                algorithm: "sql_regex".into(),
                executions: 500,
                blocked: 2,
                total_ns: 35_000_000,
                max_ns: 900_000,
            }],
        });

        let stats = store.stats();
        assert_eq!(stats.telemetry, 2);
        assert_eq!(stats.detections, 0);
        assert_eq!(stats.retained, 0);
        assert_eq!(stats.latency.samples, 0);
        assert_eq!(stats.rule_timings.len(), 2);
        // Sorted by total_ns desc: sql_regex (75_000_000) first.
        let sql = &stats.rule_timings[0];
        assert_eq!(sql.hook, "sql");
        assert_eq!(sql.algorithm, "sql_regex");
        assert_eq!(sql.executions, 1500);
        assert_eq!(sql.blocked, 5);
        assert_eq!(sql.total_ns, 75_000_000);
        assert_eq!(sql.max_ns, 900_000);
        assert!((sql.avg_us - 50.0).abs() < 1e-6, "got {}", sql.avg_us);

        // Draining pending rollups clears delta bucket while keeping cumulative /api/stats intact.
        let rollups = store.take_pending_rule_rollups();
        assert_eq!(rollups.len(), 2);
        assert!(store.take_pending_rule_rollups().is_empty());
        assert_eq!(store.stats().rule_timings[0].executions, 1500);

        // Bound check: 700 distinct (hook, algorithm) keys cap strictly at 512.
        let overflow_store = EventStore::new(10);
        let many: Vec<RuleTimingSample> = (0..700u64)
            .map(|i| RuleTimingSample {
                hook: format!("hook_{}", i % 10),
                algorithm: format!("algo_{i}"),
                executions: 10,
                blocked: 0,
                total_ns: 10_000,
                max_ns: 2_000,
            })
            .collect();
        overflow_store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:00:00Z".into()),
            rules: many,
        });
        assert_eq!(
            overflow_store.stats().rule_timings.len(),
            MAX_RULE_TIMING_KEYS
        );
        assert_eq!(
            overflow_store.take_pending_rule_rollups().len(),
            MAX_RULE_TIMING_KEYS
        );

        // After draining pending rollups, a 513th distinct key is STILL rejected
        // against the shared 512-key budget (pending_rule_rollups cannot leak past it).
        overflow_store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:00:00Z".into()),
            rules: vec![RuleTimingSample {
                hook: "hook_overflow".into(),
                algorithm: "algo_never_admitted".into(),
                executions: 99,
                blocked: 1,
                total_ns: 99_000,
                max_ns: 9_000,
            }],
        });
        assert_eq!(
            overflow_store.stats().rule_timings.len(),
            MAX_RULE_TIMING_KEYS
        );
        assert!(
            overflow_store.take_pending_rule_rollups().is_empty(),
            "overflow key must not be admitted to pending_rule_rollups once 512-key cap is full"
        );

        // An already-tracked key keeps accumulating even when at the 512-key cap.
        overflow_store.record_rule_timing(&RuleTimingBatch {
            window_ms: 30_000,
            bucket_start: Some("2026-06-06T12:00:00Z".into()),
            rules: vec![RuleTimingSample {
                hook: "hook_0".into(),
                algorithm: "algo_0".into(),
                executions: 5,
                blocked: 1,
                total_ns: 5_000,
                max_ns: 3_000,
            }],
        });
        let updated = overflow_store
            .stats()
            .rule_timings
            .into_iter()
            .find(|r| r.algorithm == "algo_0")
            .expect("existing key tracked");
        assert_eq!(updated.executions, 15);
        assert_eq!(updated.blocked, 1);
        assert_eq!(updated.max_ns, 3_000);
    }

    #[test]
    fn hook_miss_forward_cache_persists_0600_and_deduplicates_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("hook-misses.json");

        let mk_miss = |cls: &str| {
            let line = format!(
                r#"{{"kind":"diagnostic","diagnostic":"hook_miss","unit":"SqlHookModule","class":"{cls}","reason":"no_agent_call","code_source":"mybatis.jar"}}"#
            );
            AgentEvent::parse_line(1, "2026-06-06T00:00:00Z".into(), &line)
                .unwrap()
                .hook_miss()
                .unwrap()
        };
        let miss_a = mk_miss("a.One");
        let miss_b = mk_miss("a.Two");
        let miss_c = mk_miss("a.Three");

        {
            let store = EventStore::with_hook_miss_cache(10, cache_path.clone());
            assert!(store.is_new_hook_miss(&miss_a, &[]));
            assert!(store.is_new_hook_miss(&miss_b, std::slice::from_ref(&miss_a)));
            store.mark_hook_misses_forwarded(&[miss_a.clone(), miss_b.clone()]);
        }

        assert!(cache_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&cache_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // Simulated restart: restored cache suppresses A & B while allowing new C.
        {
            let restarted = EventStore::with_hook_miss_cache(10, cache_path.clone());
            assert!(!restarted.is_new_hook_miss(&miss_a, &[]));
            assert!(!restarted.is_new_hook_miss(&miss_b, &[]));
            assert!(restarted.is_new_hook_miss(&miss_c, &[]));
            restarted.mark_hook_misses_forwarded(std::slice::from_ref(&miss_c));
        }

        // Second restart: honors total 64-key cap across restarts.
        {
            let restarted2 = EventStore::with_hook_miss_cache(10, cache_path.clone());
            assert!(!restarted2.is_new_hook_miss(&miss_c, &[]));
            let mut accepted = Vec::new();
            for i in 0..80 {
                let m = mk_miss(&format!("a.Bulk{i}"));
                if restarted2.is_new_hook_miss(&m, &accepted) {
                    accepted.push(m);
                }
            }
            assert_eq!(
                accepted.len(),
                MAX_HOOK_MISSES - 3,
                "only remaining capacity out of 64 should be admitted across restarts"
            );
            restarted2.mark_hook_misses_forwarded(&accepted);
        }

        let persisted: Vec<HookMissKey> =
            serde_json::from_str(&std::fs::read_to_string(&cache_path).unwrap()).unwrap();
        assert_eq!(persisted.len(), MAX_HOOK_MISSES);
    }
}
