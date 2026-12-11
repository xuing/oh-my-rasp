#!/usr/bin/env python3
"""Add normalized findings from archived application runs to an immutable acceptance pack."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

from offline_acceptance import policy_key, policy_table, read_bound, sha
from coverage_data import valid_sha, workloads
from cohort_audit import encode
import project_storage


def read_archive(members, apps):
    summaries = {}
    streams = {}
    for member in members:
        parts = member.name.split("/")
        if len(parts) != 5 or parts[:2] != ["logs", "corpus"] or parts[2] not in apps or parts[3] != "block":
            continue
        app, kind = parts[2], parts[4]
        if kind not in ("summary.json", "events.jsonl"):
            continue
        if not member.isfile():
            raise ValueError(f"Invalid archived {kind} for {app}")
        with members.extractfile(member) as source:
            if kind == "summary.json":
                if app in summaries:
                    raise ValueError(f"Duplicate summary for {app}")
                raw = source.read()
                summaries[app] = (sha(raw), json.loads(raw))
            else:
                if app in streams:
                    raise ValueError(f"Duplicate event stream for {app}")
                checksum = hashlib.sha256()
                findings = {}
                groups = Counter()
                starts = Counter()
                for line in source:
                    checksum.update(line)
                    if not line.strip():
                        continue
                    event = json.loads(line)
                    if event.get("event", "").endswith("-agent-start"):
                        starts[event.get("startup_mode")] += 1
                    if event.get("event") != "ohmyrasp-detection" and event.get("kind") != "detection":
                        continue
                    key = policy_key(event["algorithm"], event.get("details", {}).get("decision_basis"))
                    action = event["action"]
                    if action not in ("log", "block", "monitor"):
                        raise ValueError(f"Unknown recorded action for {app}")
                    findings.setdefault(key, Counter())[action] += 1
                    groups[key, action, event.get("hook", "")] += 1
                streams[app] = (checksum.hexdigest(), findings, starts, groups)
    if summaries.keys() != apps.keys() or streams.keys() != apps.keys():
        raise ValueError("Incomplete original application roster")
    history = {}
    for app, recipe in apps.items():
        summary_sha, summary = summaries[app]
        event_sha, findings, starts, groups = streams[app]
        if (summary["app"] != app or summary["arm"] != "block" or summary["ref"] != recipe["ref"]
                or summary["java"] != recipe["java"]):
            raise ValueError(f"Historical workload does not match source and runtime for {app}")
        jar_sha = summary["identity"]["sha256"]
        if not valid_sha(jar_sha):
            raise ValueError(f"Invalid historical JAR identity for {app}")
        for group in summary["detections"]:
            counts = [groups.pop((policy_key(rule, group["decision_basis"]), group["action"], group["hook"]), 0)
                      for rule in group["algorithms"]]
            if not counts or min(counts) == 0 or sum(counts) != group["count"]:
                raise ValueError(f"Historical finding group disagrees with the raw stream for {app}")
        if groups or starts != summary["agent"]["startup_modes"] or (findings and set(starts) != {"block"}):
            raise ValueError(f"Historical summary and event stream disagree for {app}")
        history["app/" + app] = dict(jar_sha256=jar_sha, summary_sha256=summary_sha, events_sha256=event_sha,
                                     upstream_commit=summary["ref"], same_image_tag=summary["image"] == recipe["image"],
                                     same_test_command=summary["command"] == recipe["test"],
                                     findings=findings)
    return history


def attach(pack, history, archive_sha, java, jar):
    if sha(jar.read_bytes()) != pack["reference_sha256"]:
        raise ValueError("Reference JAR differs from the frozen pack")
    for name, archived in history.items():
        case = pack["cases"][name]
        current = case.setdefault("reference_observations", list(case["observations"]))
        case["historical_application"] = archived
        case["observations"] = sorted(set(current).union(archived["findings"]))
    keys = {k for group in (pack["cases"], pack.get("samples", {})) for v in group.values() for k in v["observations"]}
    expected = policy_table(java, jar, keys)
    if any(pack["expected"][k] != expected[k] for k in keys & pack["expected"].keys()):
        raise ValueError("Frozen reference decisions changed while adding application history")
    if sha(jar.read_bytes()) != pack["reference_sha256"]:
        raise ValueError("Reference JAR changed during replay")
    pack.update(expected=expected, application_history_archive_sha256=archive_sha)
    return pack


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pack", type=Path)
    parser.add_argument("--candidate", type=Path, required=True, help="Reference candidate measured by the input pack")
    parser.add_argument("--archive", type=Path, required=True, help="Original corpus-logs tar.zst")
    parser.add_argument("--java", default="java")
    args = parser.parse_args()
    pack = json.loads(read_bound(args.pack, args.pack.stem))
    if pack["schema"] != 1:
        raise ValueError("Unknown acceptance pack schema")
    checks = args.candidate / "checks"
    h = pack["application_ledger_sha256"]
    ledger_path = checks / "cohort-history" / ("application-set-" + h + ".json")
    if not ledger_path.exists():
        ledger_path = checks / "application-set.json"
    ledger = json.loads(read_bound(ledger_path, h))
    if ledger["candidate_sha256"] != pack["reference_sha256"]:
        raise ValueError("Candidate ledger and pack disagree")
    recipes = workloads(read_bound(checks / "complete-applications/workloads.toml", ledger["workload_manifest_sha256"]))
    apps = {n: recipes[n] for n in ledger["applications"]}
    if {"app/" + n for n in apps} != {k for k in pack["cases"] if k.startswith("app/")}:
        raise ValueError("Pack and ledger select different application rosters")
    with args.archive.open("rb") as source:
        checksum = hashlib.file_digest(source, "sha256").hexdigest()
        source.seek(0)
        with subprocess.Popen(["zstd", "-qdc"], stdin=source, stdout=subprocess.PIPE) as process:
            try:
                with tarfile.open(fileobj=process.stdout, mode="r|") as members:
                    history = read_archive(members, apps)
            finally:
                process.stdout.close()
            if process.wait():
                raise ValueError("Incomplete compressed archive")
        source.seek(0)
        if hashlib.file_digest(source, "sha256").hexdigest() != checksum:
            raise ValueError("Historical archive changed during preparation")
    data = encode(attach(pack, history, checksum, args.java, args.candidate / "ohmyrasp-agent-all.jar"))
    folder = args.pack.resolve().parent
    project_storage.guard_output(folder, "candidates")
    target = folder / (sha(data) + ".json")
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as pending:
        pending.write(data)
    Path(pending.name).replace(target)
    print(target)


if __name__ == "__main__":
    main()
