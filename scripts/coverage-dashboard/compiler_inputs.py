"""Count the compiler alerts of a run whose complete source file was reviewed before. Nothing is compiled."""
from collections import Counter
import json
import re

from cohort_audit import digest

RULE = "java_compile_runtime"
OLDER = re.compile(r"java(8|11|17)_java_compile_runtime_execution")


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
        if (rule != (RULE if line == "21" else f"java{line}_java_compile_runtime_execution") or kind != "java-source" or digest(text.encode()) != checksum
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
