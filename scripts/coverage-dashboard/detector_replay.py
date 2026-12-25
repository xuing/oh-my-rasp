"""Hand recorded inputs to the hooks of a packaged agent again, each distinct input once."""
from collections import Counter
from pathlib import Path
import re
import sys

from cohort_audit import digest, encode
from coverage_data import valid_sha
import detector_fields
import detector_operands
from policy_comparison import SCENARIOS
import protocol_types

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "java-agent/scripts/evidence"))
import evidence_probe  # noqa: E402

LOOKUP, SCRIPT = "InitialContext.lookup\0", "javascript\0"
# Kind of a recorded input -> the probe's operation, and what its operand holds in front of the recorded text.
OPERATIONS = {
    "config-field": ("requestParameter", ""),
    "derby-statement": ("beforeSql", ""),
    "entity": ("beforeXmlEntity", ""),
    "expression-field": ("requestParameter", ""),
    "java-source": ("beforeJavaCompilationSource", ""),
    "jdbc-text": ("beforeJdbcConnect", ""),
    "lookup-field": ("jndiRoute", LOOKUP),
    "naming": ("jndiRoute", LOOKUP),
    "path": ("requestPath", ""),
    "process-stack": ("processStack", ""),
    "read": ("beforeFileRead", ""),
    "script-text": ("beforeExpressionEvaluation", SCRIPT),
    "type": ("streamTypeName", ""),
    "upload": ("beforeFileUpload", ""),
    "write": ("beforeFileWrite", ""),
}
KINDS = OPERATIONS.keys() | {protocol_types.KIND}
PRIVATE_KINDS = detector_fields.KINDS | detector_operands.KINDS
SOURCES = {"control", "test-class", "archive-read", "test-resource", "archived-event", "compiler-source"}
GAPS = {"unsupported", "incomplete", "missing", "shared", "mismatch"}
RESULT = re.compile(r"-|[a-zA-Z0-9_]{1,160}")


def validate(inputs):
    for key, (line, kind, value, expected) in inputs.items():
        limit = 1024 * 1024 if kind == "java-source" else 8192
        if (line not in ("8", "11", "17", evidence_probe.PRESENT) or kind not in KINDS
                or not RESULT.fullmatch(expected) or not 0 < len(value) <= limit
                or digest(encode([line, kind, value])) != key):
            raise ValueError("Invalid classifier input")


def run(java, jar, inputs, classes=None):
    """The rule that reports each input, or "-"."""
    validate(inputs)
    if not inputs:
        return {}
    types = {key: row for key, row in inputs.items() if row[1] == protocol_types.KIND}
    observed = protocol_types.run(java, jar, types)
    rows = sorted((key, row) for key, row in inputs.items() if key not in types)
    operands = []
    for _, (_, kind, value, _) in rows:
        operation, before = OPERATIONS[kind]
        operands.append((operation, before + value))
    answers = evidence_probe.replay(java, jar, operands, classes, timeout=30) if operands else []
    for (key, (_, kind, _, _)), (blocked, findings) in zip(rows, answers, strict=True):
        if kind == "type":  # answered by name, without a finding
            observed[key] = "listed" if blocked else "-"
        else:
            observed[key] = findings[0]["algorithm"] if findings else "-"
    return observed


def compile_rule(line):
    return "java_compile_runtime" if line == evidence_probe.PRESENT else f"java{line}_java_compile_runtime_execution"


def agrees(row, observed):
    """Recordings of older agents name rules, and reasons, that have other names now. What counts for them is that the
    agent still reports the input, or still lets it pass."""
    line, _, _, expected = row
    if line == evidence_probe.PRESENT:
        return observed == expected
    return (observed == "-") == (expected == "-")


def select(fixture, rule):
    """Use the same canonical aliases as the policy layer, including control-only cases."""
    aliases = {k.partition("|")[0]: v[SCENARIOS[0]][1] for k, v in fixture["expected"].items()}
    return lambda name: not rule or name == rule or aliases.get(name) == rule


def replay(java, jar, fixture, cases, rule, *, include_unassigned=False, sources=None, classes=None, leave_out=()):
    extension = fixture.get("detectors")
    if extension is None:
        return {}, {}
    if extension["schema"] != 1 or set(extension["cases"]) != set(fixture["cases"]) | set(fixture.get("samples", {})):
        raise ValueError("Different classifier and policy rosters")
    matches = select(fixture, rule)
    inputs, rows = {}, {}
    # Verify the selection even if a damaged pack has lost all of its field rows.
    resolved = {}
    if any(k.startswith("advisory/") for k in cases):
        resolved = detector_fields.resolve(fixture)
        resolved.update(detector_operands.resolve(fixture))
    records = {name: extension["cases"][name] for name in cases}
    if include_unassigned and extension.get("unassigned"):
        records["unassigned"] = extension["unassigned"]
    for name, record in records.items():
        selected = []
        gaps = Counter()
        for label, reason, count in record["gaps"]:
            if reason not in GAPS or type(count) is not int or count <= 0:
                raise ValueError("Invalid classifier gap")
            if matches(label):
                gaps[reason] += count
        for key, label, source, raw, count in record["checks"]:
            if not matches(label):
                continue
            if source not in SOURCES or not valid_sha(raw) or type(count) is not int or count <= 0:
                raise ValueError("Invalid classifier binding")
            if sources is not None and source not in sources or extension["inputs"][key][1] in leave_out:
                continue
            inputs[key] = extension["inputs"][key]
            if inputs[key][1] in PRIVATE_KINDS:
                if key not in resolved:
                    raise ValueError("Missing original field evidence")
                inputs[key] = resolved[key]
            if ((source == "compiler-source" and inputs[key][1] != "java-source")
                    or (inputs[key][1] == "java-source" and source not in ("compiler-source", "control"))):
                raise ValueError("Compiler input has the wrong origin")
            if inputs[key][1] == "java-source":
                line, _, text, expected = inputs[key]
                if (label != compile_rule(line) or expected not in ("-", label)
                        or digest(text.encode()) != raw):
                    raise ValueError("Compiler input is not bound to the reviewed text and rule")
            selected.append((key, label, source, count))
        rows[name] = (selected, gaps)
    observed = run(java, jar, inputs, classes)
    results, details = compare(inputs, rows, observed)
    if "unassigned" in results:
        standalone = results.pop("unassigned")
        details["unassigned"] = dict(standalone, comparisons=sum(standalone["sources"].values()),
                                       differences=len(standalone["changed"]))
    return results, details


def compare(inputs, rows, observed):
    if observed.keys() != inputs.keys():
        raise ValueError("Incomplete classifier output")
    changes = {key: dict(predicate=op, reference=expected, candidate=observed[key])
               for key, (_, op, _, expected) in inputs.items() if not agrees(inputs[key], observed[key])}
    results = {}
    for case, (checks, gaps) in rows.items():
        controls = {inputs[key][3] != "-" for key, _, source, _ in checks
                    if source == "control" and inputs[key][1] == "java-source"}
        results[case] = dict(
            compiler_controls=controls == {True, False},
            gaps=dict(gaps), rules=sorted({row[1] for row in checks}),
            sources=dict(Counter(row[2] for row in checks)),
            failed_sources=dict(Counter(row[2] for row in checks if row[0] in changes)),
            changed=[row[0] for row in checks if row[0] in changes],
            occurrences=sum(row[3] for row in checks if row[2] == "archived-event"))
    return results, dict(driver_sha256=digest(evidence_probe.SOURCE.read_bytes()), distinct_inputs=len(inputs),
                         predicates=dict(Counter(v[1] for v in inputs.values())), changes=changes)
