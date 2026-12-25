#!/usr/bin/env python3
"""Check a pack's recorded decisions, inputs and archive paths with one agent JAR on every Java version it runs on."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tomllib

import archive_reads
import detector_replay
import protocol_types
from detector_replay import evidence_probe
from offline_acceptance import DEADLINE, HERE, bounded_command, policy_key, policy_table, read_bound, sha

LINES = HERE.parents[1] / "java-agent/probes/lines.toml"
sys.path.insert(0, str(LINES.parent / "common"))
import agent_jvm  # noqa: E402


def runtimes(jdks):
    """(row of the JDK table, java executable) for every Java version that the probes cover."""
    found = []
    for line in tomllib.loads(LINES.read_text())["line"]:
        java = str(jdks / line["jdk"] / "bin/java")
        observed = agent_jvm.java_major(java)
        if str(observed) != line["jdk"]:
            raise ValueError(f"Expected JDK {line['jdk']}, observed {observed}")
        found.append((line, java))
    return found


def selected_cases(pack, args):
    if args.case:
        available = {**pack["cases"], **pack.get("samples", {})}
        cases = {k: available[k] for k in args.case}
    else:
        prefix = {"advisories": "advisory/", "applications": "app/", "all": ""}[args.cohort]
        cases = {k: v for k, v in pack["cases"].items() if k.startswith(prefix)}
    if not cases:
        raise ValueError("No selected cases")
    return cases


def compare(line, java, jar, classes, pack, cases, keys):
    changes, unknown = {}, set()
    table = policy_table(java, jar, keys, classes)
    for key, conditions in table.items():
        delta = {i: {"reference": pack["expected"][key][i], "observed": value}
                 for i, value in conditions.items() if pack["expected"][key][i] != value}
        if any(not value[0] for value in conditions.values()):
            unknown.add(key)
        if delta:
            changes[key] = delta
    # The recorded protocol types belong to a library that needs Java 11.
    leave_out = {protocol_types.KIND} if int(line["jdk"]) < 11 else ()
    inputs, detail = detector_replay.replay(java, jar, pack, cases, None, classes=classes, leave_out=leave_out)
    reads = archive_reads.replay(java, jar, pack, cases, None, classes)
    affected = {name for name, row in cases.items() if changes.keys() & set(row["observations"])}
    affected.update(name for name, row in inputs.items() if row["changed"])
    affected.update(name for name, row in reads.items() if row["differences"])
    return dict(line=line["id"], jdk=line["jdk"], package=jar.name, sha256=sha(jar.read_bytes()),
                comparisons=sum(map(len, table.values())), changes=changes, unknown=sorted(unknown),
                inputs=detail.get("distinct_inputs", 0), input_changes=detail.get("changes", {}),
                archive_reads=sum(row["comparisons"] for row in reads.values()),
                archive_read_changes={name: row["differences"] for name, row in reads.items() if row["differences"]},
                affected_cases=sorted(affected))


def matrix(args):
    started = time.monotonic()
    pack = json.loads(read_bound(args.pack, args.pack.stem))
    if pack["schema"] != 1:
        raise ValueError("Unsupported evidence pack")
    cases = selected_cases(pack, args)
    keys = sorted({key for case in cases.values() for key in case["observations"]})
    # Only IDs and decision bases are sent to the JVM. Validate the complete input before launching it.
    for key in keys:
        rule, basis = key.split("|")
        if policy_key(rule, basis) != key or key not in pack["expected"]:
            raise ValueError("Invalid frozen policy key")
    jar = args.jar.resolve(strict=True)
    digest = sha(jar.read_bytes())
    javas = runtimes(args.jdks.resolve())
    with tempfile.TemporaryDirectory(prefix="rasp-package-policy-") as classes:
        newest = max(javas, key=lambda row: int(row[0]["jdk"]))[1]
        evidence_probe.compile_probe(newest, classes)
        subprocess.run([Path(newest).with_name("javac"), "--release", "8", "-Xlint:-options", "-proc:none", "-cp", jar,
                        "-d", classes, HERE / "OfflinePolicy.java"], capture_output=True, check=True, timeout=DEADLINE)
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda row: compare(*row, jar, classes, pack, cases, keys), javas))
    if {row["sha256"] for row in results} != {digest}:
        raise ValueError("Candidate JAR changed during the check")
    unknown = {key for row in results for key in row["unknown"]}
    return dict(pack_sha256=args.pack.stem, reference_sha256=pack["reference_sha256"], candidate_sha256=digest,
                registry_sha256=sha(LINES.read_bytes()), cases=len(cases), distinct_findings=len(keys),
                cases_without_inputs=sorted(k for k, v in cases.items() if not v["observations"]),
                cases_with_unknown_rules=sorted(k for k, v in cases.items() if unknown.intersection(v["observations"])),
                affected_cases=sorted({name for row in results for name in row["affected_cases"]}),
                results=results, seconds=round(time.monotonic() - started, 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Exit statuses: 0 = all selected inputs agree, "
                                     "1 = differences, 2 = missing inputs or unknown rule IDs, 3 = invalid or incomplete check.")
    parser.add_argument("pack", type=Path)
    parser.add_argument("--jar", type=Path, required=True, help="Agent JAR to check")
    parser.add_argument("--jdks", required=True, type=Path,
                        help="Directory containing full JDKs by major version, such as /opt/jdk of the probe image")
    select = parser.add_mutually_exclusive_group()
    select.add_argument("--cohort", choices=("advisories", "applications", "all"), default="all")
    select.add_argument("--case", action="append", help="Select a case ID from the frozen pack (repeatable)")
    result = matrix(parser.parse_args())
    print(json.dumps(result, sort_keys=True))
    if result["affected_cases"]:
        return 1
    return 2 if result["cases_without_inputs"] or result["cases_with_unknown_rules"] else 0


if __name__ == "__main__":
    try:
        if sys.argv[1:2] != ["_worker"]:
            sys.exit(bounded_command([sys.executable, __file__, "_worker", *sys.argv[1:]], DEADLINE))
        del sys.argv[1]
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f"Package check unavailable: {error}", file=sys.stderr)
        sys.exit(3)
