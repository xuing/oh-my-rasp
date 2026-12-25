"""Recheck complete literal inputs from retained event streams without copying values into the index."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re

from cohort_audit import digest, encode, save
from coverage_data import valid_sha
from detector_fields import bindings, intact
import project_storage
import protocol_types


# Rule of an older agent, without its Java version -> emitting hook, original field, isolated classifier, normal control.
SPECS = {
    "script_engine_runtime_execution": ("ScriptEngine.eval", "script", "script-text", "monthlyReport.total"),
    "jdbc_h2_code_execution": ("org.h2.jdbc.JdbcConnection.<init>", "jdbc_url", "jdbc-text", "jdbc:h2:mem:reports"),
    "jndi_remote_lookup": ("InitialContext.lookup", "lookup", "lookup-field", "java:comp/env/reports"),
}
KINDS = frozenset(v[2] for v in SPECS.values()) | {protocol_types.KIND}


def rule_parts(rule):
    match = re.fullmatch(r"java(8|11|17)_(\w+)", rule)
    if match and match[2] in SPECS:
        return match[1], SPECS[match[2]]
    return None


def literal(event):
    selected = rule_parts(event["algorithm"])
    if not selected:
        return None
    line, (hook, field, kind, control) = selected
    if event.get("hook") != hook or event.get("action") != "block":
        return None
    data = event.get("details") or {}
    if field in data:
        # Direct JNDI records are already covered by detector_inputs. Preserve
        # newlines in a JSON string without interpreting them as record boundaries.
        value = data[field]
        if kind == "lookup-field" or not isinstance(value, str) or "operand" in data:
            return None
        if not intact(value.replace("\n", " ") if kind == "script-text" else value, 1200):
            return None
    else:
        # BodyEvidence may record only a substring of the value used by the
        # classifier. Require both the right field and the full UTF-16 length.
        value = data.get("input_value")
        if not intact(data.get("input_field"), 64) or not intact(value, 256):
            return None
        if data.get("operand") != f"{field}, {len(value.encode('utf-16-le')) // 2} chars":
            return None
    if kind == "lookup-field" and data.get("decision_basis") != "url_scheme_selection":
        return None
    return line, kind, value, control


def streams(fixture, *, types=False):
    """Only use a unique, hash-bound stream with the exact original decision multiset."""
    from detector_inputs import detections, grouped
    from offline_acceptance import read_bound

    build = fixture["reference_sha256"]
    if not valid_sha(build):
        raise ValueError("Invalid reference build")
    base = project_storage.project_path("candidates") / ("sha256-" + build) / "checks"
    report = json.loads(read_bound(base / "retained-policy-comparison/comparison.json",
                                   fixture["advisory_report_sha256"]))
    names = {case for case in fixture["cases"] if case.startswith("advisory/")}
    if (report["candidate_sha256"] != build or report["archived_jar_sha256"] != fixture["runner_findings"]["jar_sha256"]
            or {"advisory/" + key for key in report["cohort"]} != names):
        raise ValueError("Different event archive or cohort")
    owners = defaultdict(set)
    expected = defaultdict(Counter)
    shared = set()
    for name, case in report["cohort"].items():
        for item in case["observations"]:
            key = digest(item["source"].encode())
            owners[key].add("advisory/" + name)
            if item["shared"]:
                shared.add(key)
            if type(item["count"]) is not int or item["count"] < 1:
                raise ValueError("Invalid event count")
            expected[key][item["rule"], item["basis"], item["archived_action"]] += item["count"]
    for key, decisions in sorted(expected.items()):
        if key in shared or len(owners[key]) != 1 or not any(
                rule_parts(rule) or (types and rule == protocol_types.RECORDED) for rule, _, _ in decisions):
            continue
        token = fixture["detectors"]["streams"][key]
        if token is None:
            continue
        if not valid_sha(token):
            raise ValueError("Invalid archived event digest")
        path = base / "advisory-observations/objects" / token
        if path.resolve() != path:
            raise ValueError("Redirected event stream")
        events = list(detections(read_bound(path, token)))
        if grouped(events) == decisions:
            yield next(iter(owners[key])), token, events


def recover(fixture, *, types=False):
    inputs = {}
    pairs = Counter()
    for case, source, events in streams(fixture, types=types):
        for event in events:
            sample = literal(event)
            if sample is None and types:
                sample = protocol_types.literal(event)
            if sample is None:
                continue
            line, kind, value, control = sample
            rule = event["algorithm"]
            keys = []
            for text, result in ((value, rule), (control, "-")):
                row = [line, kind, text, result]
                key = digest(encode(row[:3]))
                if inputs.setdefault(key, row) != row:
                    raise ValueError("Conflicting classifier expectations")
                keys.append(key)
            pairs[case, rule, source, *keys] += 1
    return inputs, bindings(inputs, pairs, ())


def resolve(fixture):
    ext = fixture["detectors"]
    marked = {k for k, v in ext["inputs"].items() if v[1] in KINDS}
    if "recorded_operands" not in fixture:
        if marked:
            raise ValueError("Missing event stream verification")
        return {}
    version = fixture["recorded_operands"]["schema"]
    if type(version) is not int or version not in (1, 2):
        raise ValueError("Unrecognized recorded operand version")
    inputs, linked = recover(fixture, types=version == 2)
    if (not inputs or marked != inputs.keys() or fixture["recorded_operands"] !=
            dict(schema=version, bindings=digest(encode(linked))) or not linked.keys() <= ext["cases"].keys()):
        raise ValueError("Different recorded event selection")
    for key, (line, kind, _, expected) in inputs.items():
        if ext["inputs"][key] != [line, kind, None, expected]:
            raise ValueError("Changed classifier identity or input retention")
    records = dict(ext["cases"], unassigned=ext.get("unassigned") or {"checks": []})
    for case, record in records.items():
        if [row for row in record["checks"] if row[0] in marked] != linked.get(case, []):
            raise ValueError("Incorrect event or control attribution")
    return inputs


def attach(fixture, jar, java):
    import detector_replay

    expected = fixture["reference_sha256"]
    if "recorded_operands" in fixture or project_storage.file_digest(jar) != expected:
        raise ValueError("Expected an unextended pack and its reference JAR")
    inputs, linked = recover(fixture, types=True)
    if not inputs:
        raise ValueError("No complete archived operands")
    observed = detector_replay.run(java, jar, inputs)
    if (not all(detector_replay.agrees(row, observed[key]) for key, row in inputs.items())
            or project_storage.file_digest(jar) != expected):
        raise ValueError("The reference agent did not confirm every input and control")
    ext = fixture["detectors"]
    if ext["inputs"].keys() & inputs.keys():
        raise ValueError("Existing input would be overwritten")
    for key, (line, kind, _, result) in inputs.items():
        ext["inputs"][key] = [line, kind, None, result]
    for case, checks in linked.items():
        record = ext["cases"][case]
        for _, rule, source, _, count in checks:
            if source == "archived-event":
                reason = "incomplete" if rule.endswith("_jndi_remote_lookup") else "unsupported"
                gap, = [item for item in record["gaps"] if item[:2] == [rule, reason]]
                if gap[2] < count:
                    raise ValueError("Recorded operands exceed missing evidence")
                gap[2] -= count
                if not gap[2]:
                    record["gaps"].remove(gap)
        record["checks"].extend(checks)
    fixture["recorded_operands"] = dict(schema=2, bindings=digest(encode(linked)))
    resolve(fixture)
    return linked


if __name__ == "__main__":
    from offline_acceptance import read_bound

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pack", type=Path)
    parser.add_argument("--jar", type=Path, required=True, help="The pack's reference JAR")
    parser.add_argument("--java", default="java")
    args = parser.parse_args()
    source = args.pack.resolve(strict=True)
    data = json.loads(read_bound(source, source.stem))
    attach(data, args.jar.resolve(strict=True), args.java)
    body = encode(data)
    dest = source.with_name(digest(body) + ".json")
    project_storage.guard_output(dest, "candidates")
    save(dest, body)
    print(dest)
