"""Hand observed archive paths to the agent's file-read hook. Never open the input paths."""

import sys
from pathlib import Path, PurePosixPath

import junit_inputs
from cohort_audit import digest, encode
from coverage_data import valid_sha

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "java-agent/scripts/evidence"))
import evidence_probe  # noqa: E402

RULE = "readFile_unwanted"
# Recordings from before 25 December 2026 have this name, with the Java version in front where an older agent ran.
OLDER_RULE = "file_sensitive_read"
JDKS = frozenset({8, 11, 17, 21, 25})
CONTROL = "/etc/issue"


def matches(rule):
    return not rule or rule == RULE or rule.endswith(OLDER_RULE)


def receipt_rules(java):
    return {RULE, f"java{java}_{OLDER_RULE}"}


def selected_paths(data, case, profile, row):
    """The profile and literal bindings must both belong to the sealed baseline of this workload."""
    resource = profile.get("source") == "test-resource"
    if resource:
        proof = row["historical_application"]["argument_proof"]
        if (
            case != junit_inputs.FILES
            or profile["tests_sha256"] != proof["baseline"]
            or proof["java"] != profile["java"]
            or proof["count"] != profile["paths"]
            or not all(valid_sha(proof[k]) for k in ("baseline", "block", "archive"))
        ):
            raise ValueError("Unbound test resource")
        origin = proof["baseline"]
    else:
        if (
            not case.startswith(("app/", "sample/"))
            or not row.get("paired")
            or profile["baseline_sha256"] != row["phase_sha256"]["baseline"]
            or not valid_sha(profile["baseline_sha256"])
            or not valid_sha(profile["classpath_sha256"])
        ):
            raise ValueError("Unbound archive-read profile")
        origin = profile["classpath_sha256"]
    inputs = {}
    for key, rule, source, raw, count in data["cases"][case]["checks"]:
        if source != ("test-resource" if resource else "archive-read"):
            continue
        version, op, path, expected = data["inputs"][key]
        safe = (
            junit_inputs.RESOURCE.fullmatch(path)
            if resource
            else (
                path.startswith("/")
                and path.lower().endswith((".jar", ".zip"))
                and ".." not in PurePosixPath(path).parts
            )
        )
        if (
            raw != origin
            or count != 1
            or key in inputs
            or rule not in (RULE, OLDER_RULE)
            or op != "read"
            or expected != "-"
            or digest(encode([version, op, path])) != key
            or not safe
            or any(char in path for char in ("\0", "\n", "\r"))
        ):
            raise ValueError("Invalid archived read input")
        inputs[key] = path
    if resource and digest(encode(sorted(inputs.values()))) != proof["values_sha256"]:
        raise ValueError("Different test resource selection")
    if not inputs or len(inputs) != profile["paths"]:
        raise ValueError("Incomplete archive-read bindings")
    return inputs


def run(java, jar, paths, classes=None):
    """What the agent did with each path that it did not let pass quietly.

    A protected file before and after them must be blocked. All of these are strings, never a file read.
    """
    keys = sorted(paths)
    operands = [("beforeFileRead", path) for path in (CONTROL, *(paths[key] for key in keys), CONTROL)]
    before, *answers, after = evidence_probe.replay(java, jar, operands, classes, timeout=20)
    for blocked, findings in (before, after):
        if not blocked or [(f["algorithm"], f["action"]) for f in findings] != [(RULE, "block")]:
            raise ValueError("The read hook did not block a protected file")
    return {
        key: {"action": "block" if blocked else "allow", "events": len(findings)}
        for key, (blocked, findings) in zip(keys, answers, strict=True)
        if blocked or findings
    }


def replay(java, jar, fixture, cases, rule, classes=None):
    profiles = fixture.get("archive_reads", {})
    if not matches(rule):
        return {}
    bindings = {
        name: selected_paths(fixture["detectors"], name, profiles[name], row)
        for name, row in cases.items()
        if name in profiles
    }
    if not bindings:
        return {}
    failures = run(java, jar, {key: path for paths in bindings.values() for key, path in paths.items()}, classes)
    return {
        name: {
            "source_java": profiles[name]["java"],
            "rule": RULE,
            "source": profiles[name].get("source", "archive-read"),
            "comparisons": len(paths),
            "differences": {key: failures[key] for key in sorted(paths) if key in failures},
        }
        for name, paths in bindings.items()
    }
