#!/usr/bin/env python3
"""Compare Gradle's native test names and outcomes against the JUnit reports of an archived pair."""
import argparse
import base64
from collections import Counter, defaultdict
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile

from cohort_audit import encode, evidence, publish
from coverage_data import KEY, RUN
from offline_acceptance import DEADLINE, GRADLE_IDENTITY_SCHEMA, read_bound, sha

HERE = Path(__file__).resolve().parent
STATES = {"SUCCESS", "FAILURE", "SKIPPED"}
GRADLE_LIBRARY = re.compile(r"gradle-(daemon-main|testing-base)-([0-9][A-Za-z0-9.+-]*)\.jar")
TASK = re.compile(r"^> Task (:[^\s]+)(?: (UP-TO-DATE|FROM-CACHE|SKIPPED|NO-SOURCE|FAILED))?\s*$")


class MissingEvidence(ValueError):
    pass


def reader_image():
    for line in (HERE.parents[1] / "java-agent/Dockerfile").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "FROM" and parts[1].startswith("gradle:"):
            return parts[1]
    raise ValueError("Missing trusted Gradle image")


def bound(root, name, digest):
    file = evidence.safe_file(root, name)
    if evidence.sha256(file) != digest:
        raise ValueError("Archive checksum mismatch for " + name)
    return file


def writer_libraries(inventory):
    versions, readers = set(), set()
    for location, info in (inventory.get("open_archives", {}) | inventory["entries"]).items():
        match = GRADLE_LIBRARY.fullmatch(PurePosixPath(location).name)
        if match and info.get("sha256"):
            versions.add(match[2])
            if match[1] == "testing-base":
                readers.add(info["sha256"])
    return sorted(versions), sorted(readers)


def inputs(run, app, arm, meta, scratch, stores):
    from run import report_arm, scan_console

    pair = app + "/" + arm
    if pair not in meta["phases"]:
        raise MissingEvidence("Unsealed arm: " + pair)
    phase = meta["phases"][pair]["files_sha256"]
    files = json.loads(bound(run, pair + "/files.json", phase).read_bytes())
    if not {"summary.json", "junit.zip", "gradle-test-results.zip"} <= files.keys():
        raise MissingEvidence("Missing results in " + pair)
    folder = run / pair
    summary = json.loads(bound(folder, "summary.json", files["summary.json"]).read_bytes())
    if summary["arm"] != arm or summary["app"] != app:
        raise ValueError("Mislabelled arm summary")
    if arm == "block" and ((summary.get("identity") or {}).get("sha256") != meta["agent_sha256"] or summary["agent_changed"]):
        raise ValueError("Wrong protected JAR")
    if arm == "baseline" and (summary.get("identity") or summary["agent"]["starts"]):
        raise ValueError("Unexpected agent in baseline")
    crashed = summary.get("test_fork_crashed")
    worker_exits = summary.get("gradle_worker_exits", [])
    tasks = defaultdict(set)
    if "test.console.log" in files:
        worker_exits = []
        console = bound(folder, "test.console.log", files["test.console.log"])
        _, crashed = scan_console(console, worker_exits=worker_exits)
        with console.open(encoding="utf-8", errors="replace") as lines:
            for line in lines:
                if match := TASK.fullmatch(line):
                    tasks[match[1]].add(match[2] or "executed")
        if ("test_fork_crashed" in summary and summary["test_fork_crashed"] != crashed
                or "gradle_worker_exits" in summary and summary["gradle_worker_exits"] != worker_exits):
            raise ValueError("Worker exit evidence differs from the arm summary")
    xml = Counter()
    xml_members = set()
    xml_suite_reports_failure = False
    with zipfile.ZipFile(bound(folder, "junit.zip", files["junit.zip"])) as archive:
        for member in archive.infolist():
            path = PurePosixPath(member.filename)
            if path in xml_members or path.is_absolute() or ".." in path.parts or path.suffix != ".xml":
                raise ValueError("Invalid or repeated JUnit member")
            xml_members.add(path)
            with archive.open(member) as stream:
                suite = ET.parse(stream).getroot()
            if report_arm(suite) != arm:
                raise ValueError("JUnit arm missing or different")
            for node in suite.iter():
                if node.tag not in ("testsuite", "testsuites"):
                    continue
                xml_suite_reports_failure |= (any(int(node.get(k, 0)) > 0 for k in ("errors", "failures"))
                                              or any(child.tag in ("error", "failure") for child in node))
            for case in suite.iter("testcase"):
                verdict = "SUCCESS"
                if case.find("failure") is not None or case.find("error") is not None:
                    verdict = "FAILURE"
                elif case.find("skipped") is not None:
                    verdict = "SKIPPED"
                xml[path.parent.as_posix(), case.attrib["classname"], case.attrib["name"], verdict] += 1
    if sum(xml.values()) != summary["tests"]["total"]:
        raise ValueError("JUnit case count differs from the archived arm")
    binaries = {}
    with zipfile.ZipFile(bound(folder, "gradle-test-results.zip", files["gradle-test-results.zip"])) as archive:
        for member in archive.infolist():
            path = PurePosixPath(member.filename)
            if path.parts[-2:] != ("binary", "results-generic.bin"):
                continue
            task = path.parent.parent.as_posix()
            if path.is_absolute() or ".." in path.parts or task in binaries:
                raise ValueError("Repeated Gradle result store for " + task)
            directory = scratch / str(len(stores))
            directory.mkdir()
            binary = directory / "results-generic.bin"
            with archive.open(member) as stream, binary.open("wb") as dest:
                shutil.copyfileobj(stream, dest)
            binaries[task] = evidence.sha256(binary)
            stores["/stores/" + directory.name] = arm, task
    versions, readers = [], []
    if "classpath.json" in files:
        inventory = json.loads(bound(folder, "classpath.json", files["classpath.json"]).read_bytes())
        versions, readers = writer_libraries(inventory)
    proof = dict(writer_versions=versions, writer_reader_jars=readers, phase_sha256=phase, junit_sha256=files["junit.zip"], gradle_zip_sha256=files["gradle-test-results.zip"],
                 xml_suite_reports_failure=xml_suite_reports_failure, native_store_sha256=binaries, command_exit=summary["exit_code"], timed_out=summary["timed_out"],
                 step_exits=summary.get("test_step_exits"), test_fork_crashed=crashed, gradle_worker_exits=worker_exits)
    return xml, proof, tasks


def leaves(stdout, stores, root_tasks=None):
    records = {}
    group = None
    for line in stdout.splitlines():
        fields = line.split("\t")
        if fields[0] == "STORE":
            _, group = fields
            if group not in stores or group in records:
                raise ValueError("Unexpected native store")
            records[group] = {}
            continue
        ident, parent, result, cls, name, display = fields
        if group is None or ident in records[group] or result not in STATES or not ident.isdecimal():
            raise ValueError("Invalid native test record")
        values = tuple(None if v == "-" else base64.b64decode(v, validate=True).decode() for v in (cls, name, display))
        records[group][ident] = parent, result, *values
    if records.keys() != stores.keys():
        raise ValueError("Incomplete native reader output")
    result = {"baseline": Counter(), "block": Counter()}
    for group, nodes in records.items():
        arm, task = stores[group]
        children = defaultdict(list)
        for ident, (parent, *_) in nodes.items():
            children[parent].append(ident)
        if root_tasks is not None:
            roots = [nodes[ident][3] or "" for ident in children["null"]]
            match = re.fullmatch(r"Gradle Test Run (:[^\s]+)", roots[0]) if len(roots) == 1 else None
            root_tasks[arm][task] = match[1] if match else None
        pending = [(ident, ()) for ident in children["null"]]
        visited = set()
        while pending:
            ident, ancestors = pending.pop()
            if ident in visited:
                raise ValueError("Cycle in Gradle test hierarchy")
            visited.add(ident)
            _, outcome, cls, name, display = nodes[ident]
            if ident in children:
                path = (*ancestors, (cls or "", name or "", outcome))
                pending.extend((child, path) for child in children[ident])
            else:
                result[arm][task, cls, name, ancestors, display, outcome] += 1
        if visited != nodes.keys():
            raise ValueError("Disconnected Gradle test hierarchy")
    return result


def comparison(xml, rows):
    native = {}
    displays = {}
    counts = {}
    owners = {}
    outcome_counts = {}
    nonpassing_ancestors = {}
    container_failure = False
    for arm, leaves_ in rows.items():
        views, ids = Counter(), Counter()
        labels = defaultdict(Counter)
        by_display = defaultdict(set)
        outcomes = Counter()
        nonpassing_ancestors[arm] = 0
        for (task, cls, name, ancestors, display, outcome), count in leaves_.items():
            if not all(isinstance(field, str) and field for field in (cls, name, display)):
                return dict(status="missing-native-name", arm=arm)
            if any(parent_outcome != "SUCCESS" for _, _, parent_outcome in ancestors):
                nonpassing_ancestors[arm] += count
                container_failure |= any(parent_outcome == "FAILURE" for _, _, parent_outcome in ancestors)
            by_display[task, cls, display, outcome].add((name, ancestors))
            outcomes[outcome] += count
            views[task, cls, display, outcome] += count
            ids[task, cls, name, ancestors, outcome] += count
            labels[task, cls, name, ancestors][display, outcome] += count
        if not views or views != xml[arm]:
            return dict(status="unlinked-xml", arm=arm, xml_occurrences=sum(xml[arm].values()),
                        native_leaves=sum(views.values()), linked_occurrences=sum((views & xml[arm]).values()))
        native[arm], displays[arm] = ids, labels
        counts[arm] = sum(ids.values())
        owners[arm] = by_display
        outcome_counts[arm] = dict(outcomes)
    a, b = native["baseline"], native["block"]
    changed = []
    for k in sorted(displays["baseline"].keys() & displays["block"].keys()):
        before, after = (displays[side][k] for side in ("baseline", "block"))
        if before == after:
            continue
        unique_pass = all(
            sum(group.values()) == 1 and outcome == "SUCCESS" and len(owners[arm][k[0], k[1], display, outcome]) == 1
            for arm, group in (("baseline", before), ("block", after)) for display, outcome in group
        )
        changed.append(dict(task=k[0], test_class=k[1], native_name=k[2], native_ancestors=k[3], uniquely_passing=unique_pass))
    if a != b:
        status = "different-native-outcomes"
    elif container_failure:
        status = "failed-native-container"
    elif any(nonpassing_ancestors.values()):
        status = "nonpassing-native-container"
    elif any(not v["uniquely_passing"] for v in changed):
        status = "ambiguous-or-nonpassing-display"
    else:
        status = "different-display-labels" if changed else "equal"
    return dict(status=status, occurrences=counts, outcome_counts=outcome_counts, matching_native_occurrences=sum((a & b).values()),
                leaves_with_nonpassing_ancestors=nonpassing_ancestors, baseline_only=sum((a-b).values()), block_only=sum((b-a).values()), changed_labels=changed)


def attach(pack_path, proof):
    pack = json.loads(read_bound(pack_path, pack_path.stem))
    if pack["schema"] != 1 or pack["reference_sha256"] != proof["candidate_sha256"]:
        raise ValueError("Gradle pair belongs to a different reference JAR")
    case = pack["cases"]["app/" + proof["app"]]
    if not case.get("paired") or case.get("run") != proof["run"]:
        raise ValueError("Gradle pair differs from the selected original run")
    phases = case.get("phase_sha256") or case.get("worker_options", {}).get("phase_sha256")
    if phases != {arm: proof["arms"][arm]["phase_sha256"] for arm in ("baseline", "block")}:
        raise ValueError("The pack does not bind these Gradle phases")
    if case["tests"] != proof["occurrences"]["block"]:
        raise ValueError("Gradle pair and frozen JUnit totals differ")
    # Timing belongs to this command's report. Rechecking the same sealed inputs should reuse the pack.
    case["gradle_identities"] = {k: v for k, v in proof.items() if k != "seconds"}
    data = encode(pack)
    target = pack_path.resolve().with_name(sha(data) + ".json")
    if target.exists():
        read_bound(target, target.stem)
    else:
        publish(target, data, "candidates")
    return target


def check(args, scratch, container):
    start = time.monotonic()
    run = args.run.resolve(strict=True)
    if not KEY.fullmatch(args.app) or not RUN.fullmatch(run.name):
        raise ValueError("Invalid run or application")
    meta = json.loads(evidence.safe_file(run, "run.json").read_bytes())
    if args.app not in meta["selected_apps"]:
        raise ValueError("Application absent from run")
    bound(run, "agent.jar", meta["agent_sha256"])
    stores, xml, proofs, tasks = {}, {}, {}, {}
    for arm in ("baseline", "block"):
        xml[arm], proofs[arm], tasks[arm] = inputs(run, args.app, arm, meta, scratch, stores)
    if not stores:
        raise MissingEvidence("No Gradle result stores")
    image = subprocess.check_output(["docker", "image", "inspect", args.reader_image, "--format", "{{.Id}}"], text=True).strip()
    driver = HERE / "NativeGradleResults.java"
    remaining = int(DEADLINE - (time.monotonic() - start) - 2)
    if remaining <= 0:
        raise TimeoutError("Archive read exhausted the deadline")
    dependencies = []
    lib = "/opt/gradle/lib"
    if args.gradle_home:
        directory = (args.gradle_home / "lib").resolve(strict=True)
        lib = "/reader-lib"
        dependencies = ["-v", f"{directory}:{lib}:ro"]
    cmd = ["docker", "run", "--name", container, "--rm", "--pull=never", "--network", "none", "--read-only",
           "--cpus", "2", "--memory", "1g", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "--tmpfs", "/tmp:rw,exec", "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{driver}:/input/{driver.name}:ro",
           "-v", f"{scratch}:/stores:ro", *dependencies, "--entrypoint", "timeout", image, "--kill-after=1", str(remaining),
           "java", "-cp", lib + "/*:" + lib + "/plugins/*", "/input/" + driver.name, *stores]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=remaining+1)
    if p.returncode:
        raise ValueError("Trusted Gradle reader could not decode the archive")
    header, _, records = p.stdout.partition("\n")
    marker, version, jar_hash = header.split("\t")
    if marker != "READER" or not re.fullmatch("[0-9a-f]{64}", jar_hash):
        raise ValueError("Missing trusted reader identity")
    root_tasks = {"baseline": {}, "block": {}}
    result = comparison(xml, leaves(records, stores, root_tasks))
    version_matches = True
    tasks_executed = True
    for arm, proof in proofs.items():
        version_matches &= proof["writer_versions"] == [version] and proof["writer_reader_jars"] in ([], [jar_hash])
        reported = {folder: dict(task=name, states=sorted(tasks[arm].get(name, ()))) for folder, name in root_tasks[arm].items()}
        proof["test_tasks"] = reported
        tasks_executed &= bool(reported) and all(v["states"] == ["executed"] for v in reported.values())
    if all(outcome == "SUCCESS" for counts in xml.values() for *_, outcome in counts):
        before, after = ({cls + "#" + display for _, cls, display, _ in xml[arm]} for arm in ("baseline", "block"))
        differences = {k: {"baseline": "passed" if k in before else None, "observed": "passed" if k in after else None}
                       for k in before ^ after}
        result["xml_outcome_changes_sha256"] = sha(encode(differences))
    result.update(reader_gradle_version=version, reader_jar_sha256=jar_hash, matching_gradle_version=version_matches,
                  executed_tasks_confirmed=tasks_executed)
    current = json.loads(evidence.safe_file(run, "run.json").read_bytes())
    for arm, proof in proofs.items():
        if current["phases"][args.app + "/" + arm]["files_sha256"] != proof["phase_sha256"]:
            raise ValueError("Phase changed while reading the archive")
    result.update(schema=GRADLE_IDENTITY_SCHEMA, matcher_sha256=sha(Path(__file__).read_bytes()), run=run.name, app=args.app, candidate_sha256=meta["agent_sha256"], arms=proofs,
                  reader_image=image, reader_sha256=sha(driver.read_bytes()), seconds=round(time.monotonic()-start, 3))
    if any(v["command_exit"] != 0 or v["timed_out"] or v["test_fork_crashed"] or v["gradle_worker_exits"] or v["xml_suite_reports_failure"]
           or any(exit_code != 0 for exit_code in v["step_exits"] or []) for v in proofs.values()):
        code = 1
    else:
        code = {"equal": 0, "different-display-labels": 0, "different-native-outcomes": 1, "failed-native-container": 1}.get(result["status"], 2)
    if code == 0 and not (version_matches and tasks_executed):
        result["identity_comparison"] = result["status"]
        result["status"] = "unconfirmed-writer-or-task"
        code = 2
    if args.attach_to_pack and code == 0:
        result = dict(result, output_pack=str(attach(args.attach_to_pack, result)))
    print(json.dumps(result, sort_keys=True))
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__,
        epilog=f"Time limit {DEADLINE}s. Returns 0 for matching identities and successful commands, 1 for different "
               "native outcomes or failed commands, 2 for missing or ambiguous evidence, and 3 for invalid input, timeout or an unavailable reader.")
    parser.add_argument("run", type=Path)
    parser.add_argument("--app", required=True)
    parser.add_argument("--gradle-home", type=Path, help="Trusted local Gradle installation matching the recorded writer")
    parser.add_argument("--reader-image", default=reader_image(), help="Locally installed trusted Gradle image")
    parser.add_argument("--attach-to-pack", type=Path, help="Attach a verified pair to the selected immutable acceptance pack")
    return parser.parse_args()


if __name__ == "__main__":
    if sys.argv[1:2] == ["_worker"]:
        scratch, container = Path(sys.argv[2]), sys.argv[3]
        del sys.argv[1:4]
        try:
            sys.exit(check(main(), scratch, container))
        except MissingEvidence as ex:
            print(json.dumps(dict(status="missing-evidence", reason=str(ex))))
            sys.exit(2)
        except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile, ET.ParseError, subprocess.SubprocessError) as ex:
            print(json.dumps(dict(status="unavailable", reason=str(ex))))
            sys.exit(3)
    main()
    with tempfile.TemporaryDirectory(prefix="rasp-gradle-identities-") as work:
        name = "rasp-gradle-ids-" + uuid.uuid4().hex[:16]
        proc = subprocess.Popen([sys.executable, __file__, "_worker", work, name, *sys.argv[1:]], start_new_session=True)
        try:
            sys.exit(proc.wait(timeout=DEADLINE))
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            try:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=4)
            except (OSError, subprocess.TimeoutExpired):
                pass
            print(json.dumps(dict(status="timeout", seconds=DEADLINE)))
            sys.exit(3)
