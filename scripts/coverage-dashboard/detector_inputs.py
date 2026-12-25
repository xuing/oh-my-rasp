#!/usr/bin/env python3
"""Add source-bound classifier inputs to a frozen pack without invoking the candidate."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import subprocess
import tarfile

from cohort_audit import encode, save
from coverage_data import KEY, RUN, valid_sha
from offline_acceptance import read_bound, sha
import archive_reads
import detector_replay
import junit_inputs
import project_storage
import servlet_controls
import process_events

# Rule -> kind of input and the recorded details that make it. Each input is one literal, never a program, object
# graph or request body. The probe has no facility for executing the strings it receives.
FIELDS = {
    "writeFile_script": ("write", "path"),
    "readFile_unwanted": ("read", "path"),
    "deserialization_blacklist": ("type", "class"),
    "deserialization_gadget": ("type", "class"),
    "request_path_confusion": ("path", "uri"),
    "jndi_disable_all": ("naming", "name"),
    "xxe_protocol": ("entity", "name", "systemId"),
    "fileUpload_multipart_script": ("upload", "filename"),
    "fileUpload_multipart_html": ("upload", "filename"),
    "fileUpload_path_traversal": ("upload", "filename"),
}
# The same for the older agents, whose rule ids start with java8_, java11_ or java17_.
OLDER_FIELDS = {
    "file_script_write": ("write", "path"),
    "file_sensitive_read": ("read", "path"),
    "deserialization_gadget_class": ("type", "class"),
    "request_path_confusion": ("path", "uri"),
    "jndi_remote_lookup": ("naming", "lookup"),
    "xxe_external_entity_protocol": ("entity", "entity"),
}
BINARY_NAME = re.compile(r"[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)+")
PREFIX = re.compile(r"java(8|11|17)_")
CONTROLS = {
    "path": "/reports/monthly",
    "write": "/reports/monthly.csv",
    "upload": "monthly.csv",
    "naming": "java:comp/env/reports",
    "entity": "report relative-catalog.xml",
    "type": "org.example.MonthlyReport",
    "process-stack": "java.lang.ProcessBuilder\norg.example.MonthlyReport",
    "read": "/reports/monthly.csv",
}


def project(event):
    """Project only the input of a particular predicate, with an independent expected result."""
    rule = event["algorithm"]
    older = PREFIX.match(rule)
    selected = OLDER_FIELDS.get(rule[older.end():]) if older else FIELDS.get(rule)
    if selected is None:
        return "unsupported"
    kind, *names = selected
    details = event.get("details") or {}
    # With a request body the agent withholds the operand and records only its kind and character count.
    values = [details.get(name) for name in names]
    if not all(isinstance(value, str) for value in values):
        return "incomplete"
    value = " ".join(values)
    if (not all(values) or len(value) >= 1200
            or any(s in value.lower() for s in ("...", "***", "[redacted]", "<redacted>", "\0", "\n", "\r"))):
        return "incomplete"
    expected = rule
    if kind == "path":
        if older:
            # These logs store the request path and the normalized match. Never supply
            # the expected match as part of the argument to the classifier.
            if value.count(" -> ") != 1:
                return "incomplete"
            value, matched = value.split(" -> ")
            if not matched:
                return "incomplete"
            expected = sha(matched.encode())
        if not value.startswith("/"):
            return "incomplete"
    elif kind == "type":
        if not BINARY_NAME.fullmatch(value):
            return "incomplete"
        expected = "listed"
    elif kind == "read":
        if not value.startswith("/") or details.get("decision_basis") not in (None, "normalized_read_location"):
            return "incomplete"
        expected = "protected" if older else rule
    elif kind == "entity":
        if not re.fullmatch(r"\S+ \S.*", value):
            return "incomplete"
    elif kind == "naming" and "://" not in value:
        return "incomplete"
    return kind, value, expected


class Corpus:
    """Deduplicate JVM work while retaining every case, source digest and event multiplicity."""
    def __init__(self, names):
        self.inputs = {}
        self.by_case = {key: Counter() for key in names}
        self.gaps = {key: Counter() for key in names}
        self.unassigned = set()

    def add(self, name, rule, source, digest, kind, value, expected):
        prefix = PREFIX.match(rule)
        line = prefix[1] if prefix else detector_replay.evidence_probe.PRESENT
        args = [line, kind, value]
        key = sha(encode(args))
        item = [*args, expected]
        if self.inputs.setdefault(key, item) != item:
            raise ValueError("Conflicting independent outcomes for a classifier input")
        self.by_case[name][key, rule, source, digest] += 1

    def events(self, name, rows, digest):
        for event in rows:
            rule = event["algorithm"]
            sample = project(event)
            if isinstance(sample, str):
                self.gaps[name][rule, sample] += 1
                continue
            self.add(name, rule, "archived-event", digest, *sample)

    def document(self):
        cases = {}
        for name, checks in sorted(self.by_case.items()):
            controls = {(rule, self.inputs[key][1]) for key, rule, source, _ in checks if source == "archived-event"}
            for rule, kind in sorted(controls):
                value = CONTROLS[kind]
                self.add(name, rule, "control", sha(encode([kind, value])), kind, value, "-")
            cases[name] = dict(checks=[[*key, n] for key, n in sorted(checks.items())],
                               gaps=[[*key, n] for key, n in sorted(self.gaps[name].items())])
        detached = cases.pop("unassigned", None)
        return dict(schema=1, inputs=self.inputs, cases=cases, unassigned=detached)


def detections(raw, skip=()):
    for number, line in enumerate(raw.splitlines(), 1):
        if number not in skip and line.strip():
            event = json.loads(line)
            if event.get("event") == "ohmyrasp-detection" or event.get("kind") == "detection":
                yield event


def test_classes(corpus, case, raw):
    # Test class names are constructed negative controls. No claim that a test deserialized them.
    names = {key.partition("#")[0] for key, result in json.loads(raw).items() if result == "passed" and "#" in key}
    digest = sha(raw)
    for name in sorted(names):
        if BINARY_NAME.fullmatch(name):
            corpus.add(case, "deserialization_blacklist", "test-class", digest, "type", name, "-")


def historical_apps(pack, archive, corpus):
    """Use the same compressed bytes as the application history, with per-stream digest checks."""
    apps = {k: v["historical_application"] for k, v in pack["cases"].items() if k.startswith("app/")}
    wanted = {(name, "block/events.jsonl") for name in apps}
    historical_controls = {name for name in apps if not pack["cases"][name].get("paired")}
    parameters = {name: {} for name in historical_controls & {junit_inputs.FILES, junit_inputs.FORM}}
    wanted.update((name, "block/tests.json") for name in parameters)
    wanted.update((name, path) for name in historical_controls for path in ("baseline/tests.json", "baseline/summary.json"))
    with archive.open("rb") as source:
        if project_storage.file_digest(archive) != pack["application_history_archive_sha256"]:
            raise ValueError("Unexpected application archive")
        with subprocess.Popen(["zstd", "-qdc"], stdin=source, stdout=subprocess.PIPE) as proc:
            with proc.stdout, tarfile.open(fileobj=proc.stdout, mode="r|") as members:
                for member in members:
                    parts = member.name.split("/")
                    if len(parts) != 5 or parts[:2] != ["logs", "corpus"]:
                        continue
                    case, field = "app/" + parts[2], "/".join(parts[3:])
                    if field == "block/tests.json":
                        if case not in parameters:
                            continue
                    elif case not in apps or field not in ("block/events.jsonl", "baseline/tests.json", "baseline/summary.json"):
                        continue
                    if field.startswith("baseline/") and case not in historical_controls:
                        continue
                    if not member.isfile() or (case, field) not in wanted:
                        raise ValueError("Unexpected or duplicate application archive member")
                    wanted.remove((case, field))
                    raw = members.extractfile(member).read()
                    if case in parameters and field.endswith("/tests.json"):
                        parameters[case][field] = raw
                    if field == "block/events.jsonl":
                        if sha(raw) != apps[case]["events_sha256"]:
                            raise ValueError("Changed application events")
                        corpus.events(case, detections(raw), sha(raw))
                    elif field == "baseline/summary.json":
                        info = json.loads(raw)
                        if (info["ref"] != apps[case]["upstream_commit"] or info["app"] != parts[2]
                                or info["arm"] != "baseline"):
                            raise ValueError("Unrelated baseline application")
                        if case in parameters:
                            parameters[case]["java"] = info["java"]
                    elif field == "baseline/tests.json":
                        test_classes(corpus, case, raw)
            if proc.wait():
                raise ValueError("Incomplete compressed application archive")
        if wanted or project_storage.file_digest(archive) != pack["application_history_archive_sha256"]:
            raise ValueError("Changed or incomplete application archive")
    return junit_inputs.attach(pack, corpus, parameters)


def stack_samples(corpus, case, events, observation, files, expected):
    """Match only unique temporal links. Do not replay arguments or infer the actual caller JVM."""
    if (observation["phase_manifest_sha256"] != expected or observation["events_sha256"] != files["events.jsonl"]
            or not observation["measured_agent_verified"] or observation["arm"] != "block"):
        raise ValueError("Process evidence does not match the measured phase")
    lines = events.splitlines()
    used = set()
    for row in observation["rows"]:
        if row["status"] != "unique-temporal-match" or row["action"] != "log":
            continue
        number = row["line"]
        if number in used or not 1 <= number <= len(lines):
            raise ValueError("Invalid or duplicate process event")
        event = json.loads(lines[number - 1])
        rule = row["algorithm"]
        if (event["algorithm"] != rule or event["action"] != row["action"]
                or row["command_sha256"] != row["start"]["command_sha256"]
                or row["command_sha256"] != process_events.command_digest(event["details"]["command"])):
            raise ValueError("Process event and recording disagree")
        older = rule.endswith("_command_execution_exploit_primitive")
        if not (older or rule == "script_runtime") or event["details"].get("decision_basis") != "script_evaluation":
            continue
        frames = row["start"]["stack"]
        if not frames or not all("." in frame and "\n" not in frame for frame in frames):
            continue
        names = "\n".join(frame.rpartition(".")[0] for frame in frames)
        if len(names) > 8192:
            continue
        recording = row["start"]["source"]
        source = files[recording]
        corpus.add(case, rule, "archived-event", source, "process-stack", names,
                   "script_evaluation" if older else rule)
        used.add(number)
    return used


def measured_apps(pack, store, corpus, jfr=None):
    process_links, profiles = {}, {}
    for case, row in {**pack["cases"], **pack.get("samples", {})}.items():
        if not row.get("paired"):
            continue
        name = case.split("/")[1]
        if not KEY.fullmatch(name) or not RUN.fullmatch(row["run"]):
            raise ValueError("Invalid application path")
        root = store / row["run"] / name
        for arm, digest in row["phase_sha256"].items():
            if arm not in ("baseline", "block"):
                raise ValueError("Invalid arm")
            phase = root / arm
            files = json.loads(read_bound(phase / "files.json", digest))
            if arm == "block":
                if "events.jsonl" in files:
                    raw = read_bound(phase / "events.jsonl", files["events.jsonl"])
                    selected = set()
                    if jfr and any(k.endswith("|script_evaluation") for k in row["observations"]):
                        proof = process_events.inspect(root.parent, name, arm, jfr, 100)
                        if proof["candidate_sha256"] != pack["reference_sha256"]:
                            raise ValueError("Process recording belongs to a different build")
                        selected = stack_samples(corpus, case, raw, proof, files, digest)
                        process_links[case] = dict(phase_sha256=digest, event_lines=sorted(selected),
                            statuses=dict(Counter(o["status"] for o in proof["rows"])), window_ms=proof["window_ms"],
                            reader_sha256=sha(Path(process_events.__file__).read_bytes()))
                    corpus.events(case, detections(raw, selected), sha(raw))
                continue
            if "tests.json" in files:
                test_classes(corpus, case, read_bound(phase / "tests.json", files["tests.json"]))
            if "classpath.json" in files:
                classpath = files["classpath.json"]
                paths = json.loads(read_bound(phase / "classpath.json", classpath)).get("open_archives", {})
                observed = 0
                for path, item in paths.items():
                    if (path.startswith("/") and item.get("processes") and item.get("status") == "jar"
                            and valid_sha(item.get("sha256"))):
                        corpus.add(case, archive_reads.RULE, "archive-read", classpath, "read", path, "-")
                        observed += 1
                if observed:
                    summary = json.loads(read_bound(phase / "summary.json", files["summary.json"]))
                    if (summary["app"] != name or summary["arm"] != arm or summary["java"] not in archive_reads.JDKS):
                        raise ValueError("Archive input does not match the application's baseline")
                    profiles[case] = dict(java=summary["java"], paths=observed, baseline_sha256=digest,
                                          classpath_sha256=classpath)

    return process_links, profiles


def grouped(events):
    return Counter((e["algorithm"], (e.get("details") or {}).get("decision_basis"), e["action"]) for e in events)


def advisory_stream(corpus, name, observations, raw):
    """An old filename alone is not evidence. Require the entire retained multiset."""
    expected = Counter()
    for observation in observations:
        expected[observation["rule"], observation["basis"], observation["archived_action"]] += observation["count"]
    rows = list(detections(raw)) if raw is not None else []
    gap = None
    if any(row["shared"] for row in observations):
        gap = "shared"
    elif raw is None:
        gap = "missing"
    elif grouped(rows) != expected:
        gap = "mismatch"
    if gap:
        for (rule, _, _), count in expected.items():
            corpus.gaps[name][rule, gap] += count
        # The event can still check its own literal classification. Keep it out
        # of all application and advisory rows, even where some fields match.
        if rows and sha(raw) not in corpus.unassigned:
            corpus.unassigned.add(sha(raw))
            corpus.by_case.setdefault("unassigned", Counter())
            corpus.gaps.setdefault("unassigned", Counter())
            corpus.events("unassigned", rows, sha(raw))
        return False
    corpus.events(name, rows, sha(raw))
    return True


def qualify_paths(corpus, jar, java):
    """A path event records the URI, but not necessarily the query used to classify it.

    Qualify historical projections on the reference build before reading any candidate
    outputs. Preserve disagreements as explicit gaps.
    """
    inputs = {key: item for key, item in corpus.inputs.items() if item[1] == "path" and item[3] != "-"}
    observed = detector_replay.run(java, jar, inputs)
    rejected = {key: value for key, value in observed.items() if not detector_replay.agrees(inputs[key], value)}
    for case, checks in corpus.by_case.items():
        for binding in list(checks):
            key, rule, source, _ = binding
            if key in rejected and source == "archived-event":
                corpus.gaps[case][rule, "incomplete"] += checks.pop(binding)
    return dict(compared=len(inputs), rejected=rejected,
                reader_sha256=sha(detector_replay.evidence_probe.SOURCE.read_bytes()))


def advisories(pack, checks, logs, corpus, prior):
    doc = json.loads(read_bound(checks / "retained-policy-comparison/comparison.json", pack["advisory_report_sha256"]))
    if (doc["candidate_sha256"] != pack["reference_sha256"]
            or {"advisory/" + k for k in doc["cohort"]} != {k for k in pack["cases"] if k.startswith("advisory/")}):
        raise ValueError("Different advisory roster or reference")
    store = checks / "advisory-observations"
    sealed = {}
    if "recovery_sha256" in doc:
        key = doc["recovery_sha256"]
        recovery = json.loads(read_bound(store / (key + ".json"), key))
        sealed = {r["kind"] + "/" + r["path"]: r["sha256"] for r in recovery["streams"] if r["kind"] != "inventory"}
    inputs = {}
    for name, row in doc["cohort"].items():
        sources = defaultdict(list)
        for obs in row["observations"]:
            sources[obs["source"]].append(obs)
        for source, observations in sources.items():
            raw = None
            identifier = sha(source.encode())
            if source in sealed or prior is not None:
                digest = sealed.get(source) if source in sealed else prior[identifier]
                if digest is not None and not valid_sha(digest):
                    raise ValueError("Invalid event stream digest")
                if digest is not None:
                    raw = read_bound(store / "objects" / digest, digest)
            elif logs:
                relative = source.removeprefix("inventory/").removeprefix("logs/")
                path = (logs / relative).resolve()
                if not path.is_relative_to(logs.resolve()) or path.name != "events.jsonl":
                    raise ValueError("Invalid advisory stream path")
                if path.is_file():
                    raw = path.read_bytes()
            advisory_stream(corpus, "advisory/" + name, observations, raw)
            inputs[identifier] = sha(raw) if raw is not None else None
            if raw is not None:
                # Preserve mismatches too, without promoting them to accepted inputs.
                target = store / "objects" / sha(raw)
                if target.exists():
                    read_bound(target, target.name)
                else:
                    save(target, raw)
    return inputs


def attach(args):
    pack = json.loads(read_bound(args.pack, args.pack.stem))
    if pack["schema"] != 1 or "detectors" in pack:
        raise ValueError("Expected a policy pack without a detector extension")
    checks = args.candidate.resolve() / "checks"
    project_storage.guard_output(checks, "candidates")
    reference = checks.parent / "ohmyrasp-agent-all.jar"
    if project_storage.file_digest(reference) != pack["reference_sha256"]:
        raise ValueError("Wrong reference candidate")
    corpus = Corpus([*pack["cases"], *pack.get("samples", {})])
    historical = historical_apps(pack, args.archive, corpus) if args.archive else {}
    prior = None
    if args.reuse:
        previous = json.loads(read_bound(args.reuse, args.reuse.stem))
        if previous["advisory_report_sha256"] != pack["advisory_report_sha256"]:
            raise ValueError("Cannot reuse streams from a different advisory report")
        prior = previous["detectors"]["streams"]
    streams = advisories(pack, checks, args.logs, corpus, prior)
    proof = qualify_paths(corpus, reference, args.java)
    if project_storage.file_digest(reference) != pack["reference_sha256"]:
        raise ValueError("Reference JAR changed during calibration")
    process_links, pack["archive_reads"] = measured_apps(pack, checks.parents[2] / "jvm-evidence", corpus, args.jfr)
    pack["archive_reads"].update(historical)
    pack["detectors"] = dict(corpus.document(), streams=streams, parent_pack_sha256=args.pack.stem,
                             process_links=process_links,
                             historical_paths=proof,
                             junit_reader_sha256=sha(Path(junit_inputs.__file__).read_bytes()),
                             extractor_sha256=sha(Path(__file__).read_bytes()))
    if getattr(args, "runner_archive", None):
        import runner_findings

        runner_findings.attach(pack, checks, *args.runner_archive, args.java)
    if getattr(args, "request_controls", False):
        import request_rule_controls

        pack["request_controls"] = request_rule_controls.profile(pack)
    if args.servlet:
        pack["servlet"] = servlet_controls.fixtures(pack, checks.parents[2] / "jvm-evidence")
    data = encode(pack)
    target = checks / "offline-acceptance" / (sha(data) + ".json")
    save(target, data)
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pack", type=Path)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--archive", type=Path, help="The application history tar.zst bound by the pack")
    parser.add_argument("--java", default="java")
    parser.add_argument("--jfr", help="JDK jfr executable to verify recorded ProcessStart stack observations")
    parser.add_argument("--runner-archive", nargs=2, metavar=("OUTPUT_TAR_ZST", "SHA256"),
                        help="Bind structured findings to the original runner summaries and their sibling logs")
    parser.add_argument("--request-controls", action="store_true",
                        help="Include independent classifier assertions for the verified setup boundaries")
    parser.add_argument("--servlet", action="store_true", help="Include miniature servlet controls using pinned API objects")
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--logs", type=Path, help="Local directory of retained advisory logs")
    sources.add_argument("--reuse", type=Path, help="Previous extended pack pinning private stream objects")
    print(attach(parser.parse_args()))
