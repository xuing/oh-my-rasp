#!/usr/bin/env python3
"""Compare frozen policy inputs on the JDK and packaged JAR of each registered agent line."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tomllib
import zipfile

import archive_reads

from offline_acceptance import DEADLINE, HERE, bounded_command, parse_policy_table, policy_key, read_bound, sha

LINES = HERE.parents[1] / "java-agent/probes/lines.toml"
sys.path.insert(0, str(LINES.parent / "common"))
import agent_track  # noqa: E402


def runtime_table(output, major, family, keys):
    header, *rows = output.splitlines()
    kind, specification, version = header.split("\t")
    if kind != "runtime" or not version or specification.removeprefix("1.") != major:
        raise ValueError(f"Expected JDK {major}, observed {specification}")
    indices = {"backport": "0123", "primary": "4567"}[family]
    return version, parse_policy_table(rows, keys, indices)


def package_tracks(lines, universal):
    expected = {}
    for line in lines:
        track = agent_track.PRIMARY if line["family"] == "primary" else line["id"].removeprefix("java").split("-")[0]
        expected.setdefault(Path(line["jar"]).name, set()).add(track)
    if any(len(tracks) != 1 for tracks in expected.values()):
        raise ValueError("Line registry assigns one JAR to different implementations")
    expected[universal] = set().union(*expected.values())
    return expected


def matrix(args):
    started = time.monotonic()

    def invoke(command, text=None):
        remaining = DEADLINE - (time.monotonic() - started)
        if remaining <= 0:
            raise TimeoutError("Policy comparison exceeded the wall-clock budget")
        return subprocess.run(command, input=text, capture_output=True, check=True, text=True, timeout=remaining).stdout

    pack = json.loads(read_bound(args.pack, args.pack.stem))
    if pack["schema"] != 1:
        raise ValueError("Unsupported evidence pack")
    if args.case:
        available = {**pack["cases"], **pack.get("samples", {})}
        cases = {k: available[k] for k in args.case}
    else:
        prefix = {"advisories": "advisory/", "applications": "app/", "all": ""}[args.cohort]
        cases = {k: v for k, v in pack["cases"].items() if k.startswith(prefix)}
    if not cases:
        raise ValueError("No selected cases")
    keys = sorted({key for case in cases.values() for key in case["observations"]})
    # Only IDs and decision bases are sent to the JVM. Validate the complete input before launching it.
    for key in keys:
        rule, basis = key.split("|")
        if policy_key(rule, basis) != key or key not in pack["expected"]:
            raise ValueError("Invalid frozen policy key")
    records = "".join(k.replace("|", "\t") + "\n" for k in keys)
    registry_bytes = LINES.read_bytes()
    registry = tomllib.loads(registry_bytes.decode())
    lines = registry["line"]
    universal = Path(registry["universal"]["jar"]).name
    packages = json.loads((args.candidate / "build.json").read_bytes())["package_sha256"]
    failures = set()
    unknown = set()
    results = []
    paths, owners = {}, {}
    if getattr(args, "archive_reads", False):
        for case, profile in pack.get("archive_reads", {}).items():
            if case in cases:
                observed = archive_reads.selected_paths(pack["detectors"], case, profile, cases[case])
                owners[case] = set(observed)
                paths.update(observed)
        if not paths:
            raise ValueError("No archived paths for the requested scope")
    affected_reads = set()
    with tempfile.TemporaryDirectory(prefix="rasp-package-policy-") as tmp:
        work = Path(tmp)
        classes = work / "classes"
        classes.mkdir()
        for name, expected_tracks in package_tracks(lines, universal).items():
            folder = args.candidate if name == universal else args.candidate / "jars"
            jar = work / name
            jar.write_bytes(read_bound(folder / name, packages[name]))
            if agent_track.tracks_in(jar) != expected_tracks:
                raise ValueError(f"Packaged agent lines differ from the registry for {name}")
        newest = max(int(line["jdk"]) for line in lines)
        invoke([args.jdks / str(newest) / "bin/javac", "--release", "8", "-proc:none", "-cp", work / universal,
                "-d", classes, HERE / "OfflinePolicy.java"])
        if paths:
            archive_reads.compile_reader(args.jdks / str(newest) / "bin/java", classes)
        for line in lines:
            names = [Path(line["jar"]).name]
            if not line.get("no_universal"):
                names.append(universal)
            for name in names:
                jar = work / name
                output = invoke([args.jdks / line["jdk"] / "bin/java", "-cp", os.pathsep.join(map(str, (classes, jar))),
                                 "OfflinePolicy", jar, "native-policy", line["family"]], records)
                version, table = runtime_table(output, line["jdk"], line["family"], keys)
                changes = {}
                for key, conditions in table.items():
                    delta = {i: {"reference": pack["expected"][key][i], "observed": value}
                             for i, value in conditions.items() if pack["expected"][key][i] != value}
                    if any(not value[0] for value in conditions.values()):
                        unknown.add(key)
                    if delta:
                        changes[key] = delta
                failures.update(changes)
                result = dict(line=line["id"], jdk=version, family=line["family"], package=name,
                              sha256=packages[name], comparisons=sum(map(len, table.values())), changes=changes)
                if paths:
                    engine = "primary" if line["family"] == "primary" else line["id"].removeprefix("java").split("-")[0]
                    unexpected = archive_reads.evaluate(args.jdks / line["jdk"] / "bin/java", jar, classes, engine,
                                                        paths, attached=True)
                    affected_reads.update(k for k, ids in owners.items() if ids.intersection(unexpected))
                    result["archive_reads"] = dict(comparisons=len(paths), rule=archive_reads.rule_id(engine),
                                                   differences=unexpected)
                results.append(result)
    missing = sorted(k for k, v in cases.items() if not v["observations"])
    return dict(pack_sha256=args.pack.stem, reference_sha256=pack["reference_sha256"], candidate_sha256=packages[universal],
                registry_sha256=sha(registry_bytes), harness_sha256=sha((HERE / "OfflinePolicy.java").read_bytes()),
                cases=len(cases), cases_without_inputs=missing, distinct_findings=len(keys),
                cases_with_unknown_rules=sorted(k for k, v in cases.items() if unknown.intersection(v["observations"])),
                affected_cases=sorted(affected_reads | {k for k, v in cases.items() if failures.intersection(v["observations"])}),
                archive_read_cases=sorted(owners), archive_reader_sha256=sha(archive_reads.DRIVER.read_bytes()) if paths else None,
                results=results, seconds=round(time.monotonic() - started, 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Exit statuses: 0 = all selected inputs agree, "
                                     "1 = differences, 2 = missing inputs or unknown rule IDs, 3 = invalid or incomplete check.")
    parser.add_argument("pack", type=Path)
    parser.add_argument("--candidate", type=Path, required=True, help="Sealed build directory including the line JARs")
    parser.add_argument("--jdks", required=True, type=Path, help="Directory containing JDKs by major version")
    parser.add_argument("--archive-reads", action="store_true",
                        help="Check every selected observed archive path on every native package and JDK")
    select = parser.add_mutually_exclusive_group()
    select.add_argument("--cohort", choices=("advisories", "applications", "all"), default="all")
    select.add_argument("--case", action="append", help="Select a case ID from the frozen pack (repeatable)")
    args = parser.parse_args()
    args.jdks = args.jdks.resolve()
    result = matrix(args)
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
    except (OSError, ValueError, TypeError, KeyError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
        print(f"Package policy comparison unavailable: {error}", file=sys.stderr)
        sys.exit(3)
