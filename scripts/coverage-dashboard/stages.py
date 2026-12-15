"""Ordered test stages. A successful check never establishes a result for a later stage."""
from collections import Counter
import hashlib
import json

STAGES = ("examples", "recordings", "components", "full")
EXAMPLES = frozenset({"control", "test-class", "rule-control"})
RECORDINGS = frozenset({"archived-event", "archive-read", "test-resource", "compiler-source", "smoke"})
MATCHED = frozenset({"clean", "recorded-only", "matched-tests-different-labels"})
SHARED_FAILURES = frozenset({"shared-failures", "different-failure-messages"})
COMPARABLE = MATCHED | SHARED_FAILURES | {"detections", "different-outcomes", "differs", "different-repetitions",
                        "uncompared-tests", "command-failed"}


def classifier_sources(stage):
    if stage is None:
        return EXAMPLES | RECORDINGS
    if stage == "examples":
        return EXAMPLES
    if stage == "recordings":
        return RECORDINGS
    return frozenset()


def split(row):
    """Count actual comparisons once. Legacy mixed failures cannot be assigned to a passing stage."""
    layers = row["layers"]
    detector, policy, hooks = (layers[k] for k in ("detector", "policy", "hook"))
    sources = detector["sources"]
    if set(sources) - EXAMPLES - RECORDINGS:
        raise ValueError("Unknown input source in the test plan")
    results = {}
    for name, allowed in (("examples", EXAMPLES), ("recordings", RECORDINGS)):
        inputs = sum(n for k, n in sources.items() if k in allowed)
        n, failed, unknown = inputs, 0, False
        if inputs and detector["differences"]:
            by_source = detector.get("failedSources")
            if by_source is not None:
                failed = sum(n for k, n in by_source.items() if k in allowed)
            elif inputs == detector["comparisons"]:
                failed = detector["differences"]
            else:
                unknown = True
        if name == "recordings":
            n += policy["comparisons"]
            failed += policy["differences"]
            unknown |= policy["status"] == "unknown-rule"
        status = "changed" if failed else "unknown" if unknown else "equal" if n else "no-input"
        results[name] = dict(status=status, comparisons=n, differences=failed)
    results["components"] = {key: hooks[key] for key in ("status", "comparisons", "differences")}
    return results


def workload_identity(definition, manifest):
    """Fingerprint this application and its execution conditions, not a whole multi-app file."""
    context = {key: manifest.get(key) for key in
               ("host_budget", "jfr_requested", "fresh_prepare_requested", "runtime_images")}
    return hashlib.sha256(json.dumps([definition, context], sort_keys=True).encode()).hexdigest()


def latest_per_workload(attempts):
    """Choose a finished attempt per test selection before assessing its outcome."""
    latest = {}
    for run, workload, item in attempts:
        if workload not in latest or run > latest[workload][0]:
            latest[workload] = run, item
    return [item for _, item in sorted(latest.values(), key=lambda pair: pair[0], reverse=True)]


def sample_changed(behavior, blocked):
    return behavior in COMPARABLE and (bool(blocked) or behavior not in MATCHED | SHARED_FAILURES)


def sample_status(samples):
    """Compare current partial runs separately. A retry replaces only the same test selection."""
    latest = latest_per_workload((run, item.get("selection_sha256", item["workload_sha256"]), item)
                                 for run, item in samples.items())
    if any(sample_changed(item["behavior"], item["blocked"]) for item in latest):
        return "changed"
    if any(item["behavior"] not in MATCHED or not item["tests"] for item in latest):
        return "unknown"
    if latest:
        return "equal"
    return "no-input"


def status(row, stage):
    if stage == "full":
        verdict = row["behavior"]
        if verdict == "unverified":
            return "no-input"
        if verdict in SHARED_FAILURES or verdict in ("baseline-too-small", "baseline-timed-out"):
            return "unknown"
        return "equal" if verdict in MATCHED else "changed"
    state = split(row)[stage]["status"]
    if stage == "components":
        partial = sample_status(row.get("measured_samples", {}))
        if state != "changed" and (partial in ("changed", "unknown") or state == "no-input"):
            return partial
    return state


def counts(rows, stage):
    return dict(Counter(status(row, stage) for row in rows.values()))


def exit_code(result):
    if result.get("changed"):
        return 1
    return 0 if result.get("equal") and set(result) == {"equal"} else 2


def capture(case, row):
    """Tell a prior complete collection apart from a narrower test or a setup-only run."""
    if case.startswith("app/"):
        if (row.get("paired") and row.get("receipt_sha256")
                and set(row.get("phase_sha256") or {}) == {"baseline", "block"}
                and row.get("status") in COMPARABLE):
            return "collected"
        old = row.get("historical_application") or {}
        if old.get("same_test_command") and old.get("summary_sha256") and old.get("events_sha256"):
            return "collected"
        return "different" if old else "missing"
    old = row.get("historical_runner") or {}
    if old.get("setup_output_verified"):
        return "setup"
    if old.get("fingerprint") and old.get("jar_sha256") and row.get("status") in ("passed", "failed"):
        return "collected" if row["status"] == "passed" else "incomplete"
    return "missing"
