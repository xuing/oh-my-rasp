#!/usr/bin/env python3
"""Attach independently reviewed Java source text to saved compilation alerts. No compilation occurs here."""
import argparse
from collections import Counter
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile

from cohort_audit import digest, encode, evidence, save
from coverage_data import KEY, RUN, valid_sha
import detector_inputs
from detector_replay import compile_rule, evidence_probe
from evidence_index import verified
from offline_acceptance import read_bound
import project_storage

RULE = compile_rule(evidence_probe.PRESENT)
OLDER = re.compile(r"java(8|11|17)_java_compile_runtime_execution")
CONTROLS = (
    ("class Report { void run(Thread t) { t.start(); /* ProcessBuilder */ } }", False),
    ('class Help { String text = "ProcessBuilder.start()"; }', False),
    ('class Version { void run() throws Exception { new ProcessBuilder("java", "-version").start(); } }', True),
)


def logged_source(rule, text):
    """What an alert of this rule records of a complete source file."""
    if not 0 < len(text) <= 1024 * 1024:
        raise ValueError("Invalid Java source length")
    limit = 300
    if rule != RULE:
        # The older agents trimmed the text and kept more of it.
        text, limit = text.strip("".join(map(chr, range(33)))), 1200
    # Java counts UTF-16 code units, so the cut can halve a character. An ellipsis follows if the text was truncated.
    units = text.encode("utf-16-le")
    return "javac " + units[:2 * limit].decode("utf-16-le", "replace") + ("..." if len(units) > 2 * limit else "")


def alert_source(event):
    """(rule, recorded source) of a logged compilation alert, or None."""
    if event.get("action") != "log":
        return None
    rule, details = event.get("algorithm", ""), event.get("details") or {}
    if rule == RULE and event.get("kind") == "detection" and event.get("hook") == "java_compile":
        return rule, f"{details.get('compiler')} {details.get('source')}"
    if OLDER.fullmatch(rule) and event.get("event") == "ohmyrasp-detection" and event.get("hook") == "JavaCompiler.getTask":
        return rule, details.get("source")
    return None


def validate_text(raw, observation, review):
    """A log excerpt alone is not a complete source file or an expected result."""
    if digest(raw) != review["source_sha256"] or type(review["expected"]) is not bool:
        raise ValueError("Unreviewed compilation input")
    alert = alert_source(observation)
    if alert is None:
        raise ValueError("Expected a compiler alert")
    rule, source = alert
    text = raw.decode("utf-8")
    if source != logged_source(rule, text):
        raise ValueError("Source and compilation alert disagree")
    return rule, text, rule if review["expected"] else "-"


def current_alerts(pack, case, record, store, read):
    """Match current alerts to previously reviewed files at the same unmodified commit.

    A truncated excerpt can identify several files. Leave those alerts unexplained.
    Multiple reviews or earlier runs of the same file cannot multiply the count.
    A file reviewed for an older agent's alert also explains the present agent's alert about it.
    """
    def verified_bytes(file, checksum):
        data = read(file)
        if digest(data) != checksum:
            raise ValueError("Different compiler observation")
        return data

    phase = store / record["run"] / case.removeprefix("app/") / "block"
    files = json.loads(verified_bytes(phase / "files.json", record["phase_sha256"]["block"]))
    tree = json.loads(verified_bytes(phase / "source-tree.json", files["source-tree.json"]))
    if tree["state"] != "observed" or tree.get("patch_sha256"):
        return {}

    review = pack["compiler_sources"]["review"]
    if review["reference_sha256"] != pack["reference_sha256"]:
        raise ValueError("Different compiler review")
    units = {}
    for row in review["units"]:
        if row["case"] == case and row["commit"] == tree["commit"]:
            units.setdefault(row["source_sha256"], set()).add((row["path"], row["expected"]))
    matches = {}
    detectors = pack["detectors"]
    for key, rule, source, checksum, _ in detectors["cases"][case]["checks"]:
        if source != "compiler-source" or checksum not in units:
            continue
        line, kind, text, expected = detectors["inputs"][key]
        if (rule != compile_rule(line) or kind != "java-source" or digest(text.encode()) != checksum
                or expected not in ("-", rule)):
            raise ValueError("Unbound Java source")
        for path, positive in units[checksum]:
            if positive is not (expected == rule):
                raise ValueError("Conflicting source review")
            for name in {rule, RULE}:
                matches.setdefault((name, logged_source(name, text)), set()).add((path, checksum, positive))

    counts = Counter()
    for raw in verified_bytes(phase / "events.jsonl", files["events.jsonl"]).splitlines():
        found = matches.get(alert_source(json.loads(raw)), ())
        if len(found) == 1:
            (_, _, positive), = found
            counts["expected" if positive else "unexpected"] += 1
    return dict(run=record["run"], **counts) if counts else {}


def source_at(checkouts, app, revision, name):
    path = PurePosixPath(name)
    if (not re.fullmatch("[0-9a-f]{40}", revision) or not KEY.fullmatch(app)
            or path.is_absolute() or ".." in path.parts or path.suffix != ".java" or ":" in name):
        raise ValueError("Invalid archived source location")
    directory = (checkouts / app).resolve(strict=True)
    if directory.parent != checkouts.resolve():
        raise ValueError("Redirected application checkout")
    return subprocess.check_output(["git", "-C", directory, "cat-file", "blob", revision + ":" + name], timeout=10)


def historical_events(pack, archive, names):
    """Read named event streams from the same archive as the application history."""
    if not names:
        return {}
    expected = pack["application_history_archive_sha256"]
    if not archive or project_storage.file_digest(archive) != expected:
        raise ValueError("Expected the verified historical application archive")
    entries = {"logs/corpus/" + case[4:] + "/block/events.jsonl": case for case in names}
    result = {}
    with archive.open("rb") as stream, subprocess.Popen(["zstd", "-qdc"], stdin=stream,
                                                       stdout=subprocess.PIPE) as decoder:
        with decoder.stdout, tarfile.open(fileobj=decoder.stdout, mode="r|") as source:
            for member in source:
                if member.name not in entries:
                    continue
                case = entries[member.name]
                if not member.isfile() or case in result:
                    raise ValueError("Expected one stream for every earlier application")
                raw = source.extractfile(member).read()
                if digest(raw) != pack["cases"][case]["historical_application"]["events_sha256"]:
                    raise ValueError("Historical events have changed")
                result[case] = raw.splitlines()
        if decoder.wait() or set(result) != names or project_storage.file_digest(archive) != expected:
            raise ValueError("Incomplete historical event archive")
    return result


def attach(pack, review, store, checkouts, history=None):
    if (review.get("schema") != 1 or review["reference_sha256"] != pack["reference_sha256"]
            or not review["units"] or "compiler_sources" in pack):
        raise ValueError("Expected a new review of this build")
    detectors = pack["detectors"]
    corpus = detector_inputs.Corpus(pack["cases"])
    seen, linked, receipts = set(), set(), {}
    earlier = historical_events(pack, history, {e["case"] for e in review["units"] if e["run"] == "history"})
    contents = {}
    for entry in review["units"]:
        case = entry["case"]
        row = pack["cases"][case]
        app = case.removeprefix("app/")
        if not (case.startswith("app/") and KEY.fullmatch(app) and row["paired"]
                and RUN.fullmatch(row["run"]) and entry["run"] in ("history", row["run"])):
            raise ValueError("Unexpected application or run")
        if case not in receipts:
            folder = store / row["run"] / app / "block"
            files = json.loads(verified(folder, "files.json", row["phase_sha256"]["block"]).read_bytes())
            tree = json.loads(verified(folder, "source-tree.json", files["source-tree.json"]).read_bytes())
            patch = b""
            if tree.get("patch_sha256"):
                patch = read_bound(evidence.object_path(store, tree["patch_sha256"]), tree["patch_sha256"])
            events = verified(folder, "events.jsonl", files["events.jsonl"]).read_bytes().splitlines()
            receipts[case] = tree, patch, events
        tree, patch, events = receipts[case]
        if entry["run"] == "history":
            if row["historical_application"]["upstream_commit"] != tree["commit"]:
                raise ValueError("Different historical application revision")
            events = earlier[case]
        line = entry["line"]
        identity = (case, entry["run"], line)
        if (type(line) is not int or not 1 <= line <= len(events) or identity in seen
                or digest(events[line - 1]) != entry["event_sha256"] or tree["state"] != "observed"
                or tree["commit"] != entry["commit"] or entry["path"].encode() in patch):
            raise ValueError("Unbound or repeated source observation")
        seen.add(identity)
        key = (app, entry["commit"], entry["path"])
        if key not in contents:
            contents[key] = source_at(checkouts, *key)
        raw = contents[key]
        rule, text, expected = validate_text(raw, json.loads(events[line - 1]), entry)
        if not any(k.partition("|")[0] == rule for k in row["observations"]):
            raise ValueError("Rule was absent from this application run")
        corpus.add(case, rule, "compiler-source", digest(raw), "java-source", text, expected)
        linked.add((case, rule))
    for case, rule in sorted(linked):
        for text, positive in CONTROLS:
            corpus.add(case, rule, "control", digest(text.encode()), "java-source", text, rule if positive else "-")
        target = detectors["cases"][case]
        count = sum(n for (_, label, origin, _), n in corpus.by_case[case].items()
                    if label == rule and origin == "compiler-source")
        gap = next((g for g in target["gaps"] if g[:2] == [rule, "unsupported"]), None)
        if gap is None or gap[2] < count:
            raise ValueError("Review exceeds the number of recorded unhandled alerts")
        gap[2] -= count
        if gap[2] == 0:
            target["gaps"].remove(gap)
    for key, value in corpus.inputs.items():
        if detectors["inputs"].setdefault(key, value) != value:
            raise ValueError("Conflicting compiler expectations")
    for case, counts in corpus.by_case.items():
        if counts:
            checks = detectors["cases"][case]["checks"]
            checks.extend([*key, n] for key, n in counts.items())
            checks.sort()
    pack["compiler_sources"] = dict(review=review, cases=dict(Counter(key for key, _, _ in seen)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pack", type=Path)
    parser.add_argument("review", type=Path, help="Reviewed event and source hashes with independent expected decisions")
    parser.add_argument("--checkouts", required=True, type=Path)
    parser.add_argument("--history", type=Path, help="Original local event archive when reviewing older compiler observations")
    args = parser.parse_args()
    pack_path = args.pack.resolve(strict=True)
    folder = pack_path.parent
    project_storage.guard_output(folder, "candidates")
    if not (valid_sha(pack_path.stem) and valid_sha(args.review.stem)):
        raise ValueError("Expected content-addressed inputs")
    pack = json.loads(read_bound(pack_path, pack_path.stem))
    if folder.parents[1].name != "sha256-" + pack["reference_sha256"]:
        raise ValueError("Pack is outside its original build")
    review = json.loads(read_bound(args.review, args.review.stem))
    attach(pack, review, folder.parents[3] / "jvm-evidence", args.checkouts, args.history)
    pack["compiler_sources"].update(parent=pack_path.stem, review_sha256=args.review.stem,
                                    importer_sha256=digest(Path(__file__).read_bytes()))
    data = encode(pack)
    path = folder / (digest(data) + ".json")
    save(path, data)
    print(path)


if __name__ == "__main__":
    main()
