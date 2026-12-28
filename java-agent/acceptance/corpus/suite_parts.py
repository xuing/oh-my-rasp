#!/usr/bin/env python3
"""Plan and verify disjoint parts of an application's complete, pinned workload.

Use a fresh unfiltered baseline for the same app, not the daily selection. No test or JAR is
executed by this tool. run.py can run one part at a time with --split-from and --part.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re


def class_times(file: Path, *, selectable: bool = True) -> dict[str, float]:
    """Only a split needs class names that build tools can select literally."""
    seconds = {}
    for row in file.read_text().splitlines():
        name, elapsed, _, _ = row.split("\t")
        if not name or name in seconds or (selectable and not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)*", name)):
            raise ValueError(f"{file}: ambiguous or repeated test class {name!r}")
        seconds[name] = float(elapsed)
        if not math.isfinite(seconds[name]) or seconds[name] < 0:
            raise ValueError(f"{file}: invalid duration for {name}")
    if not seconds:
        raise ValueError(f"{file}: no test classes")
    return seconds


def divide(seconds: dict[str, float], count: int) -> list[list[str]]:
    """Start the longest classes first. Equal costs, including zero, favour the shortest list."""
    if not 1 <= count <= len(seconds):
        raise ValueError(f"cannot divide {len(seconds)} classes into {count} nonempty parts")
    groups = [[] for _ in range(count)]
    costs = [0.0] * count
    for name in sorted(seconds, key=lambda key: (-seconds[key], key)):
        index = min(range(count), key=lambda i: (costs[i], len(groups[i])))
        groups[index].append(name)
        costs[index] += seconds[name]
    return [sorted(group) for group in groups]


def fraction(spec: str) -> tuple[int, int]:
    if not re.fullmatch("[1-9][0-9]*/[1-9][0-9]*", spec):
        raise ValueError(f"expected a part I/K, got {spec!r}")
    index, count = map(int, spec.split("/"))
    if index > count:
        raise ValueError(f"part {index} exceeds {count}")
    return index, count


def problems(summary: dict, arm: str) -> list[str]:
    """run.py may finish normally after the build it observed stopped partway through."""
    tests, agent = summary["tests"], summary["agent"]
    reasons = []
    if summary["timed_out"]:
        reasons.append("timed out")
    if not tests["total"] or (not summary.get("part") and tests.get("skipped") == tests["total"]):
        reasons.append("no test ran")
    # A build tool can return nonzero for a reported test failure. broken() checks those
    # against the baseline and the retry. An unexplained exit must never pass on partial XML.
    if summary["exit_code"] and not tests["failed"]:
        reasons.append(f"build exited {summary['exit_code']} without a reported test failure")
    if isinstance(summary.get("command"), list) and summary.get("test_step_exits") != [0] * len(summary["command"]):
        reasons.append("test steps failed or did not finish")
    if summary.get("test_fork_crashed") or summary.get("gradle_worker_exits"):
        reasons.append("test worker crashed")
    if tests.get("unreadable_report_files") or tests.get("foreign_report_files") or tests.get("aggregate_report_status", "matched") != "matched":
        reasons.append("unreadable, foreign or inconsistent test reports")
    if arm == "baseline":
        return reasons
    if not agent["starts"] or agent.get("start_failed"):
        reasons.append("agent startup missing or failed")
    elif set(agent.get("startup_modes", {})) != {"monitor" if arm == "record" else "block"}:
        reasons.append("unexpected agent mode")
    if summary.get("agent_changed") or agent.get("malformed_event_lines"):
        reasons.append("agent changed or event log is malformed")
    return reasons


def summary(folder: Path, arm: str) -> dict:
    data = json.loads((folder / "summary.json").read_text())
    tests = data["tests"]
    why = problems(data, arm)
    if not math.isfinite(data["seconds"]) or data["seconds"] < 0:
        raise ValueError(f"{folder}: invalid elapsed time")
    if data["arm"] != arm or why:
        raise ValueError(f"{folder}: incomplete {arm} run: {', '.join(why) or 'wrong arm'}")
    if tests["failed"] or tests["unmarked_report_files"]:
        raise ValueError(f"{folder}: failing or unverified test reports")
    if data["container_limits"] != data["container_end_limits"]:
        raise ValueError(f"{folder}: container limits changed")
    if data.get("platform_ids") is not None:
        raise ValueError(f"{folder}: this workload requires the unpartitioned JUnit Platform comparison")
    receipt = folder / "initial-fixture.json"
    if receipt.is_file():
        fixture = json.loads(receipt.read_text())
        if not fixture.get("path") or not fixture.get("sha256"):
            raise ValueError(f"{folder}: invalid input fixture receipt")
        data["initial_fixture"] = (fixture["path"], fixture["sha256"])
    elif data.get("prepared_fixture"):
        raise ValueError(f"{folder}: missing input fixture receipt")
    return data


def reference(folder: Path) -> dict:
    data = summary(folder, "baseline")
    if data.get("selected_classes", []) is not None or data.get("part") or not unprotected(data):
        raise ValueError(f"{folder}: need a new baseline without an agent or any class selection")
    return data


def unprotected(data: dict) -> bool:
    return (data["arm"] == "baseline" and not data.get("identity") and not data["agent"]["starts"]
            and not data["agent"].get("start_failed") and not data.get("detections"))


def profile(folder: Path, app: dict) -> dict[str, float]:
    """The same validation precedes both scheduling a baseline and using it on a worker."""
    data = reference(folder)
    outcomes(folder, data["tests"])
    if (data["app"] != app["name"] or data["command"] != app["test"] or
            any(data[key] != app[key] for key in ("ref", "image", "java"))):
        raise ValueError(f"{folder}: the reference does not match the pinned workload")
    if app.get("junit_platform_ids"):
        raise ValueError("this workload requires the unpartitioned JUnit Platform comparison")
    if app.get("prepared_fixture", "") != data.get("initial_fixture", ("", ""))[0]:
        raise ValueError(f"{folder}: different or missing input fixture")
    if data["tests"]["passed"] < app["min_tests"]:
        raise ValueError(f"{folder}: too few baseline tests")
    return class_times(folder / "classes.tsv")


def select(folder: Path, app: dict, part: str) -> list[str]:
    index, count = fraction(part)
    return divide(profile(folder, app), count)[index - 1]


def output(root: Path, part: str) -> Path:
    index, count = fraction(part)
    return root / "parts" / f"{index}-of-{count}"


def outcomes(folder: Path, tests: dict, cases: dict | None = None) -> Counter:
    """Reconstruct all occurrences. tests.json alone keeps only the worst outcome of a repeated ID."""
    if cases is None:
        cases = json.loads((folder / "tests.json").read_text())
    repeats = tests["repeated_cases"]
    if not repeats.keys() <= cases.keys():
        raise ValueError(f"{folder}: repeated test ID missing from tests.json")
    counts = Counter()
    for name, status in cases.items():
        if name not in repeats:
            counts[name, status] += 1
            continue
        repeated = Counter()
        for report, entries in repeats[name].items():
            for outcome, times in entries.items():
                if type(times) is not int or times <= 0:
                    raise ValueError(f"{folder}: invalid repetition count")
                counts[name, outcome, report] += times
                repeated[outcome] += times
        if repeated.total() < 2 or status != ("passed" if repeated["passed"] else "skipped"):
            raise ValueError(f"{folder}: inconsistent repeat status for {name}")
    totals = Counter()
    for key, times in counts.items():
        totals[key[1]] += times
    if (totals.keys() - {"passed", "failed", "skipped"} or totals.total() != tests["total"] or
            any(totals[key] != tests[key] for key in ("passed", "failed", "skipped"))):
        raise ValueError(f"{folder}: test occurrences do not match the summary")
    return counts


def check_runtime(path: Path, data: dict) -> None:
    """Check the original start events, including their counts and the actual JDK."""
    runtime = data["agent"]
    if data["detections"]:
        raise ValueError(f"{path}: agent detections require review")
    lines, versions = Counter(), Counter()
    with (path / "events.jsonl").open() as events:
        for line in events:
            if not line.strip():
                continue
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError(f"{path}: invalid event")
            if event.get("diagnostic") == "hook_failure" or event.get("kind") == "detection":
                raise ValueError(f"{path}: agent failure or detection")
            if event.get("kind") == "lifecycle" and (start := re.fullmatch(r"ohmyrasp-(java\d+)-agent-start", str(event.get("event")))):
                if event.get("startup_mode") != "block":
                    raise ValueError(f"{path}: wrong startup mode")
                lines[start.group(1)] += 1
                versions[event["java_version"]] += 1
    if (lines != runtime["starts"] or versions != runtime["startup_versions"] or
            runtime["startup_modes"] != {"block": lines.total()} or
            data.get("java_launches", lines.total()) != lines.total() or
            not any(re.match(rf"^(?:1\.)?{data['java']}(?:[._+-]|$)", version) for version in versions)):
        raise ValueError(f"{path}: runtime evidence missing or inconsistent")


def check(folder: Path, parts: list[Path], agent: Path) -> None:
    base = reference(folder)
    expected = outcomes(folder, base["tests"])
    classes = class_times(folder / "classes.tsv")
    groups = divide(classes, len(parts))
    executed = Counter()
    moved = set()
    digest = hashlib.sha256(agent.read_bytes()).hexdigest()
    actual = Counter()
    remaining = dict(enumerate(groups, 1))
    for path in parts:
        data = summary(path, "block")
        index, count = fraction(data["part"])
        if count != len(parts) or index not in remaining:
            raise ValueError(f"{path}: wrong or repeated part {data['part']}")
        wanted = remaining.pop(index)
        if data["selected_classes"] != wanted:
            raise ValueError(f"{path}: selected classes differ from the plan")
        # A parent test can run a child that has a report of its own. Check ownership
        # across the batch so that every class, including those with zero cases, occurs once.
        ran = class_times(path / "classes.tsv").keys()
        executed.update(ran)
        moved.update(ran - set(wanted))
        if any(data.get(key) != base.get(key) for key in ("app", "ref", "java", "image", "command", "initial_fixture",
                                                         "container_limits", "jvm_budget", "testcontainers_api", "jvm_capture",
                                                         "capture_signature", "quiet_jfr_startup", "source_tree")):
            raise ValueError(f"{path}: workload changed")
        if "java_launches" in base and (not base["java_launches"] or not data.get("java_launches")):
            raise ValueError(f"{path}: unverified JVM launches")
        image = "image_manifest" if base.get("image_manifest") and data.get("image_manifest") else "image_id"
        if not data.get(image) or data[image] != base[image]:
            raise ValueError(f"{path}: runtime image changed")
        if not data.get("identity") or data["identity"]["sha256"] != digest:
            raise ValueError(f"{path}: different agent JAR")
        check_runtime(path, data)
        actual.update(outcomes(path, data["tests"]))
    if executed != Counter(classes.keys()):
        missing = Counter(classes.keys()) - executed
        extra = executed - Counter(classes.keys())
        raise ValueError(f"test classes differ: {missing.total()} missing, {extra.total()} extra or repeated")
    if actual != expected:
        raise ValueError(f"test outcomes differ: {(expected - actual).total()} missing, {(actual - expected).total()} extra")
    if moved:
        print(f"{len(moved)} classes reported by a different part: " + ", ".join(sorted(moved)[:3]))
    print(f"{base['app']}: {len(parts)} parts, {sum(map(len, groups))} classes, {expected.total()} matching test occurrences")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--plan", type=int, help="show the groups and their total class times without running tests")
    parser.add_argument("--agent", type=Path, help="the agent JAR used for every part")
    parser.add_argument("parts", type=Path, nargs="*")
    args = parser.parse_intermixed_args()
    try:
        if args.plan is not None:
            if args.agent or args.parts:
                parser.error("--plan cannot be combined with verification")
            data = reference(args.baseline)
            outcomes(args.baseline, data["tests"])
            seconds = class_times(args.baseline / "classes.tsv")
            for index, group in enumerate(divide(seconds, args.plan), 1):
                print(f"{index}/{args.plan}  {len(group)} classes, {sum(seconds[name] for name in group):.1f} class seconds")
        elif args.agent and args.parts:
            check(args.baseline, args.parts, args.agent)
        else:
            parser.error("provide --plan K or --agent JAR and all block directories")
    except (KeyError, OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
