#!/usr/bin/env python3
"""Inspect waits bearing an exact Java method on their stack in sealed application recordings."""
import argparse
import base64
from bisect import bisect_left, bisect_right
import csv
import json
import math
from pathlib import Path
import subprocess
import tempfile
import tomllib
import xml.etree.ElementTree as ET
import zipfile

from evidence import safe_file
from evidence_index import verified


def overlap(pauses, start, end):
    """Clip pauses to the wait and count overlapping time once, including nested pauses."""
    intervals = sorted((max(start, lo), min(end, hi)) for lo, hi in pauses if max(start, lo) < min(end, hi))
    total = 0
    prior = start
    for lo, hi in intervals:
        total += max(0, hi - max(lo, prior))
        prior = max(prior, hi)
    return len(intervals), total


CGROUP_FIELDS = ("begin_ns", "end_ns", "usage_usec", "nr_periods", "nr_throttled", "throttled_usec",
                 "memory_current_bytes", "oom_kill")


def read_cgroup_samples(stream):
    rows = csv.reader(stream, delimiter="\t")
    if next(rows, []) != list(CGROUP_FIELDS):
        raise ValueError("Unexpected cgroup sample header")
    samples = []
    for row in rows:
        if len(row) != len(CGROUP_FIELDS) or not all(v.isascii() and v.isdecimal() or v == "-" for v in row):
            raise ValueError("Invalid cgroup sample")
        values = tuple(None if v == "-" else int(v) for v in row)
        begin, end = values[:2]
        if begin is None or end is None or end < begin or (samples and begin < samples[-1][1]):
            raise ValueError("Unordered cgroup sample times")
        samples.append(values)
    return samples


def cgroup_window(samples, start, end):
    # The entire measurement interval must lie within the wait. Never prorate a counter at its boundaries.
    left = bisect_left(samples, start, key=lambda s: s[0])
    right = bisect_right(samples, end, key=lambda s: s[1])
    rows = samples[left:right]
    result = {"samples": len(rows)}
    if rows:
        memory = [r[6] for r in rows if r[6] is not None]
        result["max_sampled_memory_bytes"] = max(memory, default=None)
    if len(rows) >= 2:
        result.update(first_sample_ns=rows[0][0], last_sample_ns=rows[-1][1])
        for i in (2, 3, 4, 5, 7):
            values = [r[i] for r in rows]
            valid = all(v is not None for v in values) and all(a <= b for a, b in zip(values, values[1:]))
            result[CGROUP_FIELDS[i] + "_delta"] = values[-1] - values[0] if valid else None
    return result


def summarize(events):
    identities = set()
    pauses, cpu, waits = [], [], []
    for kind, values in events:
        if kind == "jvm":
            identities.add(tuple(None if v == "-" else int(v) for v in values))
        elif kind == "gc":
            pauses.append(tuple(map(int, values)))
        elif kind == "cpu":
            stamp, jvm, machine = int(values[0]), float(values[1]), float(values[2])
            if math.isfinite(jvm) and math.isfinite(machine):
                cpu.append((stamp, jvm, machine))
        elif kind == "wait":
            event_type, start, end, thread, sites, *socket = values
            frames = []
            for site in sites.split(","):
                name, line = site.split(":")
                frames.append({"method": base64.b64decode(name, validate=True).decode(), "line": int(line)})
            wait = {"event": event_type, "start_ns": int(start), "end_ns": int(end),
                    "java_thread_id": int(thread), "source_frames": frames}
            if socket:
                size, timeout, eof = socket
                if event_type not in ("jdk.SocketRead", "jdk.SocketWrite") or eof not in ("-", "true", "false"):
                    raise ValueError("Unexpected socket observation")
                wait.update(socket_bytes=None if size == "-" else int(size),
                            socket_timeout_ms=None if timeout == "-" else int(timeout),
                            end_of_stream=None if eof == "-" else eof == "true")
            waits.append(wait)
        else:
            raise ValueError(f"Unknown recording reader result {kind!r}")
    if len(identities) > 1:
        raise ValueError("Recording contains conflicting JVM identities")
    for wait in waits:
        lo, hi = wait["start_ns"], wait["end_ns"]
        if hi < lo:
            raise ValueError("Negative wait duration")
        count, elapsed = overlap(pauses, lo, hi)
        loads = [(jvm, machine) for timestamp, jvm, machine in cpu if lo <= timestamp < hi]
        wait.update(duration_ms=(hi - lo) / 1e6, overlapping_pause_events=count,
                    recorded_gc_overlap_ms=elapsed / 1e6, cpu_samples=len(loads),
                    max_jvm_cpu=max((v[0] for v in loads), default=None),
                    max_machine_cpu=max((v[1] for v in loads), default=None))
    pid, boot = next(iter(identities), (None, None))
    return {"jvm_pid": pid, "jvm_start_ms": boot, "recorded_gc_pause_events": len(pauses), "waits": waits}


def junit_cases(path, owner, name):
    rows = []
    with zipfile.ZipFile(path) as bundle:
        for file in bundle.namelist():
            with bundle.open(file) as data:
                for _, case in ET.iterparse(data, events=("end",)):
                    if case.tag in ("system-out", "system-err", "properties", "testsuite", "testsuites"):
                        case.clear()
                    if case.tag != "testcase":
                        continue
                    if case.get("classname") == owner and case.get("name") == name:
                        outcome = next((e for e in case if e.tag in ("error", "failure", "skipped")), None)
                        retries = [{"element": e.tag, "exception_type": e.get("type")} for e in case
                                   if e.tag in ("rerunFailure", "rerunError", "flakyFailure", "flakyError")]
                        rows.append({"report": file, "time_seconds": case.get("time"), "retry_elements": retries,
                                     "outcome": outcome.tag if outcome is not None else "passed",
                                     "exception_type": outcome.get("type") if outcome is not None else None})
                    case.clear()
    return rows


def analyze(folder, app, arm, owner, method, display, java):
    folder = folder.resolve(strict=True)
    meta = json.loads(safe_file(folder, "run.json").read_bytes())
    pair = f"{app}/{arm}"
    if app not in meta["selected_apps"] or arm not in meta["selected_arms"] or pair not in meta["phases"]:
        raise ValueError(f"No sealed phase for {pair}")
    jar = meta.get("agent_sha256")
    if jar:
        verified(folder, "agent.jar", jar)
    if arm != "baseline" and not jar:
        raise ValueError("Protected phase lacks a candidate digest")
    if meta.get("schema") != 1:
        raise ValueError("Unsupported archive schema")
    manifest = verified(folder, "apps.toml", meta["apps_sha256"])
    definitions = [a for a in tomllib.loads(manifest.read_text())["app"] if a["name"] == app]
    if len(definitions) != 1:
        raise ValueError("Ambiguous or missing application definition")
    profile_key = "collector/jvm-evidence.jfc"
    settings = {}
    if profile_key in meta.get("collector_files", {}):
        profile = verified(folder, profile_key, meta["collector_files"][profile_key])
        settings = {e.get("name"): {v.get("name"): v.text for v in e.findall("setting")}
                    for e in ET.parse(profile).getroot().findall("event")}
    sha = meta["phases"][pair]["files_sha256"]
    files = json.loads(verified(folder, pair + "/files.json", sha).read_bytes())
    measured_agent_verified = False
    if "summary.json" in files:
        summary = json.loads(verified(folder, pair + "/summary.json", files["summary.json"]).read_bytes())
        if summary.get("app") != app or summary.get("arm") != arm:
            raise ValueError("Mislabeled phase summary")
        if arm != "baseline":
            if (summary.get("identity") or {}).get("sha256") != jar:
                raise ValueError("Phase agent identity differs from the archived candidate")
            measured_agent_verified = True
    names = sorted(k for k in files if k.startswith("jvm/jfr/") and k.endswith(".jfr"))
    paths = [verified(folder, pair + "/" + k, files[k]) for k in names]
    xml = None
    if "junit.zip" in files:
        xml = junit_cases(verified(folder, pair + "/junit.zip", files["junit.zip"]), owner, display)
    grouped = [[] for _ in names]
    if paths:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "events.tsv"
            with output.open("wb") as stream:
                subprocess.run([java, str(Path(__file__).with_name("JfrWaitReader.java")), owner, method,
                                *map(str, paths)], stdout=stream, check=True, timeout=max(120, 30 * len(paths)))
            with output.open() as stream:
                for line in stream:
                    kind, index, *values = line.rstrip("\n").split("\t")
                    number = int(index)
                    if not 0 <= number < len(grouped):
                        raise ValueError("Unknown recording in reader output")
                    grouped[number].append((kind, values))
    rows = {k: {"sha256": files[k], **summarize(events)} for k, events in zip(names, grouped)}
    group_key = "jvm/cgroup-samples.tsv"
    if group_key in files:
        source = verified(folder / pair, group_key, files[group_key])
        with source.open(encoding="ascii", newline="") as stream:
            samples = read_cgroup_samples(stream)
        for recording in rows.values():
            for wait in recording["waits"]:
                wait["cgroup"] = cgroup_window(samples, wait["start_ns"], wait["end_ns"])
    return {"run": folder.name, "app": app, "arm": arm, "candidate_sha256": jar,
            "measured_agent_verified": measured_agent_verified, "workload_sha256": meta["apps_sha256"],
            "source_ref": definitions[0].get("ref"), "phase_sha256": sha, "class": owner, "method": method,
            "junit_name": display, "junit_matches": xml, "recordings": rows, "cgroup_samples_sha256": files.get(group_key),
            "requested_settings": {name: settings.get(name) for name in
                                   ("jdk.ThreadPark", "jdk.JavaMonitorEnter", "jdk.JavaMonitorWait",
                                    "jdk.SocketRead", "jdk.SocketWrite", "jdk.GCPhasePause", "jdk.CPULoad")}}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("run", type=Path)
    cli.add_argument("--app", required=True)
    cli.add_argument("--arm", choices=("baseline", "block", "monitor"), required=True)
    cli.add_argument("--class-name", required=True)
    cli.add_argument("--method", required=True)
    cli.add_argument("--junit-name", help="exact XML display name, defaults to the Java method")
    cli.add_argument("--java", default="java", help="trusted local JDK 17+ java executable")
    opts = cli.parse_args()
    try:
        result = analyze(opts.run, opts.app, opts.arm, opts.class_name, opts.method,
                         opts.junit_name or opts.method, opts.java)
        print(json.dumps(result, indent=2))
    except (ValueError, KeyError, OSError, subprocess.SubprocessError, zipfile.BadZipFile, ET.ParseError) as error:
        cli.exit(2, f"method-waits: {error}\n")
