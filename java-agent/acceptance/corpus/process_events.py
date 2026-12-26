#!/usr/bin/env python3
"""Compare saved process detections with JFR process starts from the same application measurement."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

from evidence import safe_file
from evidence_index import millis, verified


def command_digest(command):
    return hashlib.sha256(command.encode("utf-8")).hexdigest()


def read_detections(path):
    records = []
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except ValueError as err:
                raise ValueError(f"Malformed event on line {line_number} of {path}") from err
            if not isinstance(event, dict):
                raise ValueError(f"Invalid event on line {line_number} of {path}")
            if event.get("kind") != "detection" and event.get("event") != "ohmyrasp-detection":
                continue
            details = event.get("details")
            command = details.get("command") if isinstance(details, dict) else None
            if isinstance(command, str) and command:
                records.append({"line": line_number, "algorithm": event.get("algorithm"), "action": event.get("action"),
                                "timestamp_ms": millis(event.get("timestamp")), "command_sha256": command_digest(command)})
    return records


def process_type_declared(jfr, path):
    # A verified reader can print an empty event stream when the recording's metadata has no
    # ProcessStart type. Require a known type as a control before interpreting missing output.
    try:
        meta = subprocess.run([jfr, "metadata", "--events", "jdk.JVMInformation,jdk.ProcessStart", str(path)],
                              capture_output=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if meta.returncode != 0:
        return None
    lines = {line.strip() for line in meta.stdout.splitlines()}
    if b'@Name("jdk.ProcessStart")' in lines:
        return True
    if b'@Name("jdk.JVMInformation")' in lines:
        return False
    return None


def read_recording(jfr, path, source):
    proc = subprocess.run([jfr, "print", "--json", "--stack-depth", "64", "--events",
                           "jdk.ProcessStart,jdk.JVMInformation", str(path)], capture_output=True, check=True,
                          timeout=120)
    events = json.loads(proc.stdout)["recording"]["events"]
    jvms = {(e["values"].get("pid"), e["values"].get("jvmStartTime"), e["values"].get("jvmVersion"))
            for e in events if e["type"] == "jdk.JVMInformation"}
    if len(jvms) > 1:
        raise ValueError(f"Multiple originating JVMs in {source}")
    jvm_pid, boot, version = next(iter(jvms), (None, None, None))
    starts = []
    for e in events:
        if e["type"] != "jdk.ProcessStart":
            continue
        v = e["values"]
        when = millis(v.get("startTime"))
        if when is None or not isinstance(v.get("command"), str):
            raise ValueError(f"Incomplete process-start event in {source}")
        frames = []
        for frame in (v.get("stackTrace") or {}).get("frames", []):
            method = frame.get("method") or {}
            owner = (method.get("type") or {}).get("name")
            if isinstance(owner, str) and isinstance(method.get("name"), str):
                frames.append(owner.replace("/", ".") + "." + method["name"])
        starts.append({"source": source, "jvm_pid": jvm_pid, "child_pid": v.get("pid"),
                       "timestamp_ms": when, "command_sha256": command_digest(v["command"]), "stack": frames})
    return starts, {"source": source, "jvm_pid": jvm_pid, "jvm_start": boot, "jvm_version": version,
                    "process_starts": len(starts),
                    "declares_process_start": True if starts else process_type_declared(jfr, path)}


def correlate(detections, starts, window_ms):
    """Both ends must have precisely one possible partner. Never infer execution from a block."""
    if window_ms < 0:
        raise ValueError("window must be nonnegative")
    by_command = {}
    for i, start in enumerate(starts):
        by_command.setdefault(start["command_sha256"], []).append(i)
    unknown_times = {d["command_sha256"] for d in detections if d["action"] != "block" and d["timestamp_ms"] is None}
    links = []
    uses = {}
    for det in detections:
        possibilities = []
        if det["action"] != "block" and det["timestamp_ms"] is not None:
            for i in by_command.get(det["command_sha256"], []):
                delta = starts[i]["timestamp_ms"] - det["timestamp_ms"]
                if 0 <= delta <= window_ms:
                    possibilities.append(i)
                    uses[i] = uses.get(i, 0) + 1
        links.append(possibilities)
    rows = []
    for det, possibilities in zip(detections, links):
        row = dict(det)
        if det["action"] == "block":
            row["status"] = "not-compared"
        elif det["timestamp_ms"] is None:
            row["status"] = "timestamp-unavailable"
        elif not possibilities:
            row["status"] = "no-matching-observation"
        elif len(possibilities) != 1 or uses[possibilities[0]] != 1 or det["command_sha256"] in unknown_times:
            row.update(status="ambiguous", possible_starts=len(possibilities))
        else:
            start = starts[possibilities[0]]
            row.update(status="unique-temporal-match", delay_ms=start["timestamp_ms"] - det["timestamp_ms"], start=start)
        rows.append(row)
    return rows


def inspect(run, app, arm, jfr, window_ms):
    manifest = json.loads(safe_file(run, "run.json").read_bytes())
    if app not in manifest["selected_apps"] or arm not in manifest["selected_arms"]:
        raise ValueError("Application or arm not selected in this run")
    phase = f"{app}/{arm}"
    phase_digest = manifest["phases"][phase]["files_sha256"]
    index = json.loads(verified(run, phase + "/files.json", phase_digest).read_bytes())
    root = run / phase
    expected = manifest.get("agent_sha256")
    agent_verified = False
    if expected and arm != "baseline":
        verified(run, "agent.jar", expected)
        if "summary.json" in index:
            summary = json.loads(verified(root, "summary.json", index["summary.json"]).read_bytes())
            if (summary.get("identity") or {}).get("sha256") != expected or summary.get("agent_changed"):
                raise ValueError("Measured agent identity differs from the saved JAR")
            agent_verified = True
    detections = []
    if "events.jsonl" in index:
        detections = read_detections(verified(root, "events.jsonl", index["events.jsonl"]))
    recordings = sorted(f for f in index if f.startswith("jvm/jfr/") and f.endswith(".jfr"))
    requested = None
    profile = "collector/jvm-evidence.jfc"
    digest = manifest.get("collector_files", {}).get(profile)
    if digest:
        doc = ET.parse(verified(run, profile, digest))
        requested = bool(manifest.get("jfr_requested")) and any(
            setting.text == "true" for setting in doc.findall("./event[@name='jdk.ProcessStart']/setting[@name='enabled']"))
    starts = []
    recording_info = []
    for f in recordings:
        found, info = read_recording(jfr, verified(root, f, index[f]), f)
        starts.extend(found)
        recording_info.append({**info, "sha256": index[f]})
    return {"run": run.name, "candidate_sha256": expected, "measured_agent_verified": agent_verified,
            "app": app, "arm": arm,
            "phase_manifest_sha256": phase_digest, "events_sha256": index.get("events.jsonl"),
            "events_file_present": "events.jsonl" in index, "recordings_read": len(recordings),
            "profile_requested_process_starts": requested, "recordings": recording_info,
            "process_starts_read": len(starts), "window_ms": window_ms,
            "comparison": "Matching rendered command and timestamp window within the phase; the agent event has no JVM PID.",
            "rows": correlate(detections, starts, window_ms)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--app", required=True)
    parser.add_argument("--arm", choices=("baseline", "monitor", "block"), default="block")
    parser.add_argument("--jfr", default="jfr", help="trusted local JDK jfr executable")
    parser.add_argument("--window-ms", type=int, default=100)
    args = parser.parse_args()
    try:
        result = inspect(args.run, args.app, args.arm, args.jfr, args.window_ms)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    except (ValueError, KeyError, OSError, ET.ParseError, subprocess.SubprocessError) as err:
        parser.exit(2, f"process events: {err}\n")
