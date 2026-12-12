"""Replay observed archive paths as standalone read-hook operands. Never open the input paths."""

import base64
import json
import os
import shutil
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path, PurePosixPath

import junit_inputs
from cohort_audit import digest, encode
from coverage_data import valid_sha

DRIVER = Path(__file__).with_name("ArchiveReadHooks.java")
LINES = {8: "8", 11: "11", 17: "17", 21: "primary", 25: "primary"}


def rule_id(line):
    return "readFile_unwanted" if line == "primary" else "java" + line + "_file_sensitive_read"


def matches(profile, rule):
    line = LINES[profile["java"]]
    return not rule or rule == rule_id(line) or (line != "primary" and rule == "file_sensitive_read")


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
            or rule != "file_sensitive_read"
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


def parse(line, keys, output, log, *, attached=False):
    """Pair synchronous agent events to the exact invocation by byte offset."""
    failures = {}
    offset = 0
    for expected, row in zip(["before", *keys, "after"], output.splitlines(), strict=True):
        key, action, end = row.split("\t")
        end = int(end)
        if key != expected or action not in ("allow", "block") or not offset <= end <= len(log):
            raise ValueError("Unexpected read-hook output")
        events = [json.loads(raw) for raw in log[offset:end].splitlines()]
        offset = end
        if key in ("before", "after"):
            if key == "before" and (attached or line == "primary"):
                expected_start = "ohmyrasp-java" + ("21" if line == "primary" else line) + "-agent-start"
                if (
                    not events
                    or events[0].get("event") != expected_start
                    or events[0].get("startup_mode") != "block"
                ):
                    raise ValueError("Missing packaged agent startup")
                events = events[1:]
            if action != "block" or [(e.get("algorithm"), e.get("action")) for e in events] != [
                (rule_id(line), "block")
            ]:
                raise ValueError("Read-hook blocking control failed on " + line)
        elif action != "allow" or events:
            failures[key] = {"action": action, "events": len(events)}
    if offset != len(log):
        raise ValueError("Unattributed read-hook events")
    return failures


def compile_reader(java, classes):
    subprocess.run(
        [Path(java).with_name("javac"), "--release", "8", "-proc:none", "-d", classes, DRIVER],
        capture_output=True,
        check=True,
        timeout=12,
    )


def evaluate(java, jar, classes, line, inputs, *, attached):
    with tempfile.TemporaryDirectory(prefix="rasp-read-events-") as tmp:
        log = Path(tmp) / "events.jsonl"
        cmd = [
            java,
            "-Xmx256m",
            "-Dohmyrasp.standalone=true",
            "-Dohmyrasp.log.sync=true",
            "-Dohmyrasp.mode=block",
            "-Dohmyrasp.log=" + str(log),
        ]
        if attached:
            cmd.append("-javaagent:" + str(jar))
        cmd.extend(
            [
                "-cp",
                os.pathsep.join((str(classes), str(jar))),
                DRIVER.stem,
                line,
                jar,
                log,
                "attached" if attached else "direct",
            ]
        )
        keys = sorted(inputs)
        records = "".join(key + "\t" + base64.b64encode(inputs[key].encode()).decode() + "\n" for key in keys)
        result = subprocess.run(cmd, input=records, text=True, capture_output=True, cwd=tmp, timeout=12, check=False)
        if result.returncode:
            raise ValueError("Archive-read hook failed on " + line)
        return parse(line, keys, result.stdout, log.read_bytes(), attached=attached)


def run(java, jar, groups):
    executable = shutil.which(java)
    if not executable:
        raise ValueError("A full JDK is required for archive-read checks")
    java = Path(executable).resolve()
    with tempfile.TemporaryDirectory(prefix="rasp-read-hooks-") as directory:
        compile_reader(java, directory)
        return {
            line: evaluate(java, jar, directory, line, inputs, attached=line == "primary")
            for line, inputs in sorted(groups.items())
        }


def replay(java, jar, fixture, cases, rule):
    profiles = fixture.get("archive_reads", {})
    groups, bindings = defaultdict(dict), {}
    for name, row in cases.items():
        if name not in profiles or not matches(profiles[name], rule):
            continue
        profile = profiles[name]
        line = LINES[profile["java"]]
        inputs = selected_paths(fixture["detectors"], name, profile, row)
        groups[line].update(inputs)
        bindings[name] = line, sorted(inputs)
    if not groups:
        return {}
    failures = run(java, jar, groups)
    return {
        name: {
            "engine": line,
            "source_java": profiles[name]["java"],
            "rule": rule_id(line),
            "source": profiles[name].get("source", "archive-read"),
            "comparisons": len(keys),
            "differences": {k: failures[line][k] for k in keys if k in failures[line]},
        }
        for name, (line, keys) in bindings.items()
    }
