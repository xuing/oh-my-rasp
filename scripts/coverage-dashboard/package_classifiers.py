#!/usr/bin/env python3
"""Check archived classifier inputs on the corresponding backport JARs and JDKs.

Only literal classifier inputs and independent ordinary controls are used. The
result does not establish what happened in a live application. Missing inputs
and observations that cannot be attributed to a case stay outside the results.
"""
import argparse
import base64
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile
import time
import tomllib

import detector_fields
import detector_operands
import detector_replay
import protocol_types
from cohort_audit import digest, encode
from coverage_data import valid_sha
from offline_acceptance import read_bound
from package_policy import LINES, agent_track, package_tracks

DRIVER = Path(__file__).with_name("PackagedClassifiers.java")
MAIN = "io.ohmyrasp.agent.backport.PackagedClassifiers"
KINDS = {"config-field", "expression-field", "derby-statement", "read", "path", "upload", "write",
         "naming", "lookup-field", "script-text", "jdbc-text", protocol_types.KIND}


def select(pack):
    """Resolve private fields from sealed logs and require a matching negative control per predicate."""
    resolved = detector_fields.resolve(pack)
    resolved.update(detector_operands.resolve(pack))
    ext = pack["detectors"]
    selected, groups = {}, defaultdict(dict)
    if pack["schema"] != 1 or ext["schema"] != 1 or ext["cases"].keys() != pack["cases"].keys() | pack.get("samples", {}).keys():
        raise ValueError("Different case selection")
    for name, case in ext["cases"].items():
        if not name.startswith("advisory/") or not case["checks"]:
            continue
        roles = defaultdict(set)
        rows = []
        for key, label, source, raw, count in case["checks"]:
            line, kind, value, expected = resolved.get(key, ext["inputs"][key])
            if (not valid_sha(raw) or type(count) is not int or count <= 0 or kind not in KINDS
                    or not isinstance(label, str) or not detector_replay.RESULT.fullmatch(label) or label == "-"
                    or line not in ("8", "11", "17") or not isinstance(value, str) or not 0 < len(value) <= 8192
                    or key != digest(encode([line, kind, value])) or not detector_replay.RESULT.fullmatch(expected)
                    or source not in ("control", "archived-event") or (expected == "-") != (source == "control")
                    or (kind in detector_replay.PRIVATE_KINDS and key not in resolved)):
                raise ValueError("Invalid classifier input or provenance")
            if kind == protocol_types.KIND and (line != "11" or len(value) >= 256
                    or (value not in protocol_types.PUBLIC and not protocol_types.NAME.fullmatch(value))
                    or expected not in ("-", protocol_types.RULE)):
                raise ValueError("Unrecognized protocol control")
            groups[line][key] = [line, kind, value, expected]
            roles[line, kind, label].add(source)
            rows.append((line, key, source))
        if any(s != {"control", "archived-event"} for s in roles.values()):
            raise ValueError("Missing independent control for archived operation")
        selected[name] = rows
    if not selected:
        raise ValueError("No attributable historical classifier inputs")
    return selected, groups


def jobs(registry, groups, packages):
    """Use the actual launcher choice, including the standalone 17-on-21 compatibility run."""
    universal = Path(registry["universal"]["jar"]).name
    tracks = package_tracks(registry["line"], universal)
    if tracks.keys() != packages.keys():
        raise ValueError("Incomplete package inventory")
    checks = []
    for spec in registry["line"]:
        if spec["family"] != "backport":
            continue
        line = spec["id"].removeprefix("java").split("-")[0]
        major = spec["jdk"]
        if line not in groups:
            continue
        if not major.isdigit():
            raise ValueError("Invalid Java release")
        for name in [Path(spec["jar"]).name] + ([] if spec.get("no_universal") else [universal]):
            if agent_track.launcher_choice(tracks[name], int(major)) != line:
                raise ValueError("Incorrect packaged agent line")
            checks.append((line, major, name))
    if set(groups) != {c[0] for c in checks} or len(set(checks)) != len(checks):
        raise ValueError("Missing or repeated runtime")
    return checks


def observed(lines, inputs, major):
    header, *rows = lines
    marker, version = header.split("\t")
    prefix = "1.8." if major == "8" else major + "."
    if marker != "runtime" or not version.startswith(prefix):
        raise ValueError("Unexpected Java runtime")
    return version, detector_replay.parse(rows, inputs)


def records(inputs):
    return "".join(k + "\t" + v[1] + "\t" + base64.b64encode(v[2].encode()).decode() + "\n"
                   for k, v in sorted(inputs.items()))


def compile_reader(jar, classes):
    subprocess.run(["javac", "--release", "8", "-proc:none", "-cp", jar,
                    "-d", classes, DRIVER], capture_output=True, timeout=10, check=True)


def run(args):
    start = time.monotonic()
    if not re.fullmatch("sha256:[0-9a-f]{64}", args.image):
        raise ValueError("Use the immutable ID of the local probe image")
    pack = json.loads(read_bound(args.pack, args.pack.stem))
    selected, groups = select(pack)
    manifest = (args.candidate / "build.json").read_bytes()
    packages = json.loads(manifest)["package_sha256"]
    source = LINES.read_bytes()
    registry = tomllib.loads(source.decode())
    universal = Path(registry["universal"]["jar"]).name
    work = jobs(registry, groups, packages)

    with tempfile.TemporaryDirectory(prefix="packaged-classifiers-") as directory:
        root = Path(directory)
        classes = root / "classes"
        classes.mkdir()
        for name, tracks in package_tracks(registry["line"], universal).items():
            path = args.candidate if name == universal else args.candidate / "jars"
            (root / name).write_bytes(read_bound(path / name, packages[name]))
            if agent_track.tracks_in(root / name) != tracks:
                raise ValueError("Incorrect package contents")
        compile_reader(root / universal, classes)
        if any(row[1] == protocol_types.KIND for row in groups.get("11", {}).values()):
            protocol_types.stage(root)
            subprocess.run(["javac", "--release", "11", "-proc:none", "-cp", root / universal,
                            "-d", classes, protocol_types.DRIVER], capture_output=True, timeout=10, check=True)

        def compare(job):
            line, major, name = job
            values = groups[line]
            plain = {k: v for k, v in values.items() if v[1] != protocol_types.KIND}
            types = {k: v for k, v in values.items() if v[1] == protocol_types.KIND}
            package = "/input/" + name
            java = f"/opt/jdk/{major}/bin/java"
            with tempfile.TemporaryDirectory(dir=root.parent, prefix="classifier-log-") as tmp:
                out = Path(tmp)

                def execute(main, params, rows, opts=()):
                    # No input value is a JVM option, path, executable, or shell command.
                    cmd = ["docker", "run", "--rm", "-i", "--init", "--network=none", "--pull=never",
                           "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                           "--user", f"{os.getuid()}:{os.getgid()}", "--memory=512m", "--cpus=2",
                           "--tmpfs", "/tmp:rw,size=64m", "-v", f"{root}:/input:ro", "-v", f"{out}:/output",
                           "-w", "/input", "--entrypoint", "timeout", args.image, "-k", "1", "10", java,
                           "-Xmx192m", "-Dohmyrasp.standalone=true", "-Dohmyrasp.mode=block",
                           "-Dohmyrasp.log.sync=true", "-Dohmyrasp.log=/output/" + main + ".jsonl",
                           *opts, "-cp", "/input/classes:" + package, main, package, *params]
                    proc = subprocess.run(cmd, input=rows.encode(), capture_output=True, timeout=15)
                    if proc.returncode:
                        raise ValueError(f"Classifier check failed on Java {major} with {name}")
                    return proc.stdout.decode().splitlines()

                text = records(plain)
                release, actual = observed(execute(MAIN, [line, "1.8" if major == "8" else major], text), plain, major)
                if types:
                    rows = "".join(k + "\t" + v[2] + "\n" for k, v in sorted(types.items()))
                    printed = execute(protocol_types.DRIVER.stem, [], rows, ["-Xlog:class+init=info:file=/output/init.log"])
                    log = out / (protocol_types.DRIVER.stem + ".jsonl")
                    actual.update(protocol_types.results(types, printed, log.read_bytes().splitlines() if log.exists() else [],
                                                         (out / "init.log").read_bytes()))
                changed = {key for key, row in values.items() if row[3] != actual[key]}
                affected = sorted(case for case, items in selected.items() if any(k in changed for _, k, _ in items))
                return dict(package=name, sha256=packages[name], line=line, jdk=release, comparisons=len(actual),
                            differences=len(changed), affected_cases=affected)

        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(compare, work))
    return dict(pack_sha256=args.pack.stem, build=packages[universal], manifest=digest(manifest), image=args.image,
                registry=digest(source), readers={p.name: digest(p.read_bytes()) for p in
                    (DRIVER, protocol_types.DRIVER, Path(__file__), Path(protocol_types.__file__))},
                cases=sorted(selected), distinct_inputs=sum(len(g) for g in groups.values()), results=results,
                affected_cases=sorted({name for row in results for name in row["affected_cases"]}),
                seconds=round(time.monotonic()-start, 3))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pack", type=Path)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--image", required=True, help="Local probe image ID with JDKs under /opt/jdk")
    try:
        report = run(parser.parse_args())
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile):
        parser.exit(3, "Packaged classifier observations could not be verified.\n")
    print(json.dumps(report, sort_keys=True))
    sys.exit(int(bool(report["affected_cases"])))
