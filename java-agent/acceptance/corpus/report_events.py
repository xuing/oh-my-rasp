#!/usr/bin/env python3
"""Find archived agent detections echoed in the same arm's JUnit output without exporting the event payload."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import xml.etree.ElementTree as ET
import zipfile

from evidence import safe_file
from evidence_index import verified
from run import report_arm


def detection_key(record):
    if not isinstance(record, dict) or (
        record.get("kind") != "detection" and record.get("event") != "ohmyrasp-detection"
    ):
        return None
    if not isinstance(record.get("algorithm"), str) or not record["algorithm"] or record.get("action") not in ("log", "monitor", "block"):
        raise ValueError("Invalid detection rule or action")
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).digest()


def report_locations(archive, arm, keys):
    observations = defaultdict(Counter)
    unreadable, foreign = 0, 0
    names = set()
    for member in archive.infolist():
        path = PurePosixPath(member.filename)
        if path.is_absolute() or ".." in path.parts or "\\" in member.filename or path.suffix != ".xml":
            raise ValueError("Invalid member in JUnit archive")
        if path in names:
            raise ValueError("Duplicate member in JUnit archive")
        names.add(path)
        try:
            with archive.open(member) as source:
                root = ET.parse(source).getroot()
        except ET.ParseError:
            unreadable += 1
            continue
        marker = report_arm(root)
        if marker is not None and marker != arm:
            foreign += 1
            continue
        report_id = hashlib.sha256(member.filename.encode()).hexdigest()
        # Report member and document-order ordinals locate output without exposing parameterized test names.
        suite_index = case_index = 0
        for element in root.iter():
            if element.tag == "testsuite":
                suite_index += 1
                ordinal = suite_index
            elif element.tag == "testcase":
                case_index += 1
                ordinal = case_index
            else:
                continue
            name = element.get("classname" if element.tag == "testcase" else "name", "")
            owner = name if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", name, re.ASCII) else ""
            for output in element:
                if output.tag not in ("system-out", "system-err"):
                    continue
                location = (report_id, element.tag, ordinal, owner, output.tag)
                for line in (output.text or "").splitlines():
                    text = line.strip().removeprefix("[OHMYRASP] ").strip()
                    if not text.startswith("{"):
                        continue
                    try:
                        key = detection_key(json.loads(text))
                    except ValueError:
                        continue
                    if key in keys:
                        observations[key][location] += 1
    return observations, unreadable, foreign


def inspect(run, app, arm, rule=None):
    manifest = json.loads(safe_file(run, "run.json").read_bytes())
    if app not in manifest["selected_apps"] or arm not in manifest["selected_arms"]:
        raise ValueError("Application or arm not selected in the run")
    phase = f"{app}/{arm}"
    digest = manifest["phases"][phase]["files_sha256"]
    files = json.loads(verified(run, phase + "/files.json", digest).read_bytes())
    root = run / phase
    candidate = manifest.get("agent_sha256")
    if not candidate or arm not in ("monitor", "block"):
        raise ValueError("Expected a protected measurement")
    verified(run, "agent.jar", candidate)
    summary = json.loads(verified(root, "summary.json", files["summary.json"]).read_bytes())
    if summary.get("app") != app or summary.get("arm") != arm:
        raise ValueError("Measured summary identifies another application or arm")
    if (summary.get("identity") or {}).get("sha256") != candidate or summary.get("agent_changed"):
        raise ValueError("Measured agent differs from the archived JAR")
    rows, occurrences = [], Counter()
    with verified(root, "events.jsonl", files["events.jsonl"]).open(encoding="utf-8") as stream:
        for line_no, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("Expected an agent record")
                key = detection_key(record)
            except ValueError as error:
                raise ValueError(f"Malformed agent event on line {line_no}") from error
            if key is None or (rule is not None and record.get("algorithm") != rule):
                continue
            occurrences[key] += 1
            rows.append((key, {"event_line": line_no, "rule": record.get("algorithm"), "action": record.get("action")}))
    with zipfile.ZipFile(verified(root, "junit.zip", files["junit.zip"])) as archive:
        report_count = len(archive.infolist())
        if manifest["phases"][phase].get("junit_xml") != report_count:
            raise ValueError("JUnit file count differs from the phase receipt")
        observed, unreadable, foreign = report_locations(archive, arm, occurrences)
    counts = Counter()
    for key, row in rows:
        hits = observed.get(key, {})
        if not hits:
            status = "no-output-match"
        elif occurrences[key] > 1 or len(hits) > 1:
            status = "ambiguous"
        else:
            status = "one-output-location"
        counts[status] += 1
        row.update(status=status, locations=[
            {"report_path_sha256": report, "scope": scope, "ordinal": ordinal, "java_name": name or None,
             "stream": channel, "echoes": count}
            for (report, scope, ordinal, name, channel), count in sorted(hits.items())
        ])
    return {"run": run.name, "candidate_sha256": candidate, "phase_manifest_sha256": digest,
            "events_sha256": files["events.jsonl"], "junit_zip_sha256": files["junit.zip"],
            "application": app, "arm": arm, "reports": report_count, "unreadable_reports": unreadable,
            "foreign_reports": foreign, "counts": dict(counts), "rows": [row for _, row in rows]}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("run", type=Path)
    cli.add_argument("--app", required=True)
    cli.add_argument("--arm", choices=("monitor", "block"), default="block")
    cli.add_argument("--rule")
    args = cli.parse_args()
    try:
        print(json.dumps(inspect(args.run, args.app, args.arm, args.rule), indent=2))
    except (ValueError, KeyError, OSError, zipfile.BadZipFile) as error:
        cli.exit(2, f"report events: {error}\n")
