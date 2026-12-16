"""Recover complete individual fields from sealed historical runner logs for literal classification.

The pack stores hashes and counts. Rechecks resolve the hashes against the same
archived log and never copy field values to reports or reconstruct a request.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from cohort_audit import digest, encode
import project_storage
import runner_findings

RULES = {
    "java8_request_expression_parameter": ("HttpServlet.service", "expression-field"),
    "java8_request_dynamic_script_config": ("HttpServlet.requestBody", "config-field"),
    "java8_sql_derby_code_execution": ("Statement.execute", "derby-statement"),
}
KINDS = frozenset(kind for _, kind in RULES.values())


def intact(value, limit):
    """The recorder cuts Java strings by UTF-16 units. Treat even an exact fit as ambiguous."""
    if not isinstance(value, str) or not value.strip():
        return False
    if any(s in value.lower() for s in ("...", "…", "***", "redacted", "\0", "\n", "\r", "\t")):
        return False
    try:
        return len(value.encode("utf-16le")) < 2 * limit
    except UnicodeError:
        return False


def field(event):
    rule = event.get("algorithm")
    if rule not in RULES:
        return None
    hook, kind = RULES[rule]
    if event.get("hook") != hook or event.get("action") != "block":
        return None
    data = event.get("details", {})
    if kind == "derby-statement":
        value = data.get("query")
        if not intact(value, 1200):
            return None
        control = "select count(*) from reports"
    else:
        name, value = data.get("input_field"), data.get("input_value")
        if not (intact(name, 64) and intact(value, 256)):
            return None
        value, control = name + "\t" + value, name + "\tmonthly report"
    return kind, value, control


def archived(fixture, relative):
    """Cross-check paths and siblings against the original shard summaries on every read."""
    proof = fixture["runner_findings"]
    records = runner_findings.validate(fixture)
    history = project_storage.project_path("history").resolve(strict=True)
    path = history / relative
    if (Path(relative).is_absolute() or path.resolve() != path or not path.is_relative_to(history)
            or not path.name.endswith(".tar.zst")):
        raise ValueError("Invalid location for the runner archive")
    blobs = runner_findings.archive_members(path, proof["archive_sha256"])
    seen = set()
    for member, raw in blobs.items():
        if member.name != "summary.json" or (shard := digest(raw)) not in proof["shards"]:
            continue
        for row in json.loads(raw)["results"]:
            script = row["script"]
            case = "advisory/" + script
            receipt = records[case]
            log = member.parent / "logs" / (script.replace("/", "__") + ".log")
            if (case in seen or receipt["summary_sha256"] != shard or row["log_file"] != "/" + str(log)
                    or receipt["fingerprint"] != row["fingerprint"] or receipt["status"] != row["status"]
                    or log not in blobs or digest(blobs[log]) != receipt["log_sha256"]
                    or runner_findings.observations(blobs[log]) != receipt["decisions"]):
                raise ValueError("Field evidence does not match the archived run")
            seen.add(case)
            yield case, receipt["log_sha256"], runner_findings.detections(blobs[log])
    if seen != records.keys():
        raise ValueError("Incomplete archive for recorded fields")


def candidates(streams):
    values, pairs = {}, Counter()
    for case, source, events in streams:
        for event in events:
            sample = field(event)
            if not sample:
                continue
            kind, positive, negative = sample
            rule = event["algorithm"]
            keys = []
            for value, result in ((positive, rule.removeprefix("java8_")), (negative, "-")):
                row = ["8", kind, value, result]
                key = digest(encode(row[:3]))
                if values.setdefault(key, row) != row:
                    raise ValueError("Conflicting field comparisons")
                keys.append(key)
            pairs[case, rule, source, *keys] += 1
    return values, pairs


def bindings(values, pairs, excluded):
    """A case receives evidence only when the old classifier recognized the saved input."""
    result = defaultdict(Counter)
    for (case, rule, source, positive, negative), times in pairs.items():
        if positive in excluded:
            continue
        result[case][positive, rule, "archived-event", source] += times
        result[case][negative, rule, "control", digest(encode(values[negative][:3]))] = 1
    return {case: [[*item, n] for item, n in sorted(counts.items())] for case, counts in result.items()}


def attach(fixture, relative, handoff, java):
    import detector_replay

    if ("recorded_fields" in fixture or project_storage.file_digest(handoff) != fixture["runner_findings"]["jar_sha256"]):
        raise ValueError("Expected the original JAR and an unextended evidence pack")
    values, pairs = candidates(archived(fixture, relative))
    if not pairs:
        raise ValueError("No complete observed fields")
    observed = detector_replay.run(java, handoff, values)
    if project_storage.file_digest(handoff) != fixture["runner_findings"]["jar_sha256"]:
        raise ValueError("Historical JAR changed during verification")
    if any(observed[negative] != "-" for *_, negative in pairs):
        raise ValueError("A normal control triggered the original rule")
    excluded = sorted(k for k, v in values.items() if v[3] != observed[k])
    selected = bindings(values, pairs, excluded)
    ext = fixture["detectors"]
    for case, items in selected.items():
        for key, _, _, _, _ in items:
            line, kind, _, result = values[key]
            entry = [line, kind, None, result]
            if ext["inputs"].setdefault(key, entry) != entry:
                raise ValueError("Conflicting pre-existing field input")
        ext["cases"][case]["checks"].extend(items)
    for (case, rule, _, positive, _), times in pairs.items():
        if positive in excluded:
            ext["cases"][case]["gaps"].append([rule, "incomplete", times])
    fixture["recorded_fields"] = dict(schema=1, archive=relative, excluded=excluded,
                                       pairs_sha256=digest(encode(sorted(pairs.items()))))
    return selected


def resolve(fixture):
    proof = fixture.get("recorded_fields")
    if not proof:
        return {}
    if proof["schema"] != 1:
        raise ValueError("Unknown archived field format")
    values, pairs = candidates(archived(fixture, proof["archive"]))
    excluded = proof["excluded"]
    if (digest(encode(sorted(pairs.items()))) != proof["pairs_sha256"]
            or excluded != sorted(set(excluded)) or not set(excluded) <= {p for *_, p, _ in pairs}):
        raise ValueError("Archived field inventory changed")
    selected = bindings(values, pairs, excluded)
    ext = fixture["detectors"]
    used = {key for case in selected.values() for key, *_ in case}
    marked = {key for key, row in ext["inputs"].items() if row[1] in KINDS}
    if marked != used:
        raise ValueError("Changed classifier field set")
    for key in used:
        line, kind, _, result = values[key]
        if ext["inputs"][key] != [line, kind, None, result]:
            raise ValueError("Changed field origin or expectation")
    for case, row in ext["cases"].items():
        if [check for check in row["checks"] if check[0] in used] != selected.get(case, []):
            raise ValueError("Wrong case, control, source or multiplicity for a recorded field")
    if selected.keys() - ext["cases"].keys():
        raise ValueError("Missing recorded field case")
    return {k: values[k] for k in used}


def main():
    from offline_acceptance import read_bound
    from recover_advisory_inputs import save

    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("pack", type=Path)
    cli.add_argument("--archive", type=Path, required=True)
    cli.add_argument("--handoff-jar", type=Path, required=True)
    cli.add_argument("--java", default="java")
    args = cli.parse_args()
    source = args.pack.resolve(strict=True)
    doc = json.loads(read_bound(source, source.stem))
    relative = args.archive.resolve(strict=True).relative_to(project_storage.project_path("history").resolve())
    attach(doc, relative.as_posix(), args.handoff_jar.resolve(strict=True), args.java)
    resolve(doc)
    data = encode(doc)
    dest = source.with_name(digest(data) + ".json")
    project_storage.guard_output(dest, "candidates")
    save(dest, data)
    print(dest)


if __name__ == "__main__":
    main()
