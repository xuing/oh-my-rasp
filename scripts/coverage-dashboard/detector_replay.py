"""Run deduplicated literal classifier inputs through a packaged universal agent."""
import base64
from collections import Counter, defaultdict
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from cohort_audit import digest, encode
from coverage_data import valid_sha
import detector_fields
import detector_operands
import protocol_types

DRIVER = Path(__file__).with_name("ArchivedClassifiers.java")
MAIN = "io.ohmyrasp.agent.backport.ArchivedClassifiers"
PRIVATE_KINDS = detector_fields.KINDS | detector_operands.KINDS
KINDS = {"upload", "entity", "path", "read", "write", "naming", "type", "process-stack", "java-source"} | PRIVATE_KINDS
SOURCES = {"control", "test-class", "archive-read", "test-resource", "archived-event", "compiler-source"}
GAPS = {"unsupported", "incomplete", "missing", "shared", "mismatch"}
RESULT = re.compile(r"-|[a-zA-Z0-9_]{1,160}")


def parse(lines, expected):
    outputs = {}
    for line in lines:
        key, value = line.split("\t")
        if key not in expected or key in outputs or not RESULT.fullmatch(value):
            raise ValueError("Unexpected or duplicate classifier output")
        outputs[key] = value
    if outputs.keys() != expected.keys():
        raise ValueError("Incomplete classifier output")
    return outputs


def run(java, jar, inputs):
    if not inputs:
        return {}
    executable = shutil.which(java)
    if not executable:
        raise ValueError("Expected a full JDK with java and javac")
    javac = Path(executable).resolve().with_name("javac")
    groups = defaultdict(dict)
    types = {}
    for key, (line, op, value, expected) in inputs.items():
        limit = 1024 * 1024 if op == "java-source" else 8192
        if (line not in ("8", "11", "17") or op not in KINDS or not RESULT.fullmatch(expected)
                or not 0 < len(value) <= limit or digest(encode([line, op, value])) != key):
            raise ValueError("Invalid classifier input")
        if op == protocol_types.KIND:
            types[key] = inputs[key]
        else:
            groups[line][key] = op + "\t" + base64.b64encode(value.encode()).decode()
    observed = protocol_types.run(java, jar, types)
    if not groups:
        return observed
    with tempfile.TemporaryDirectory(prefix="rasp-classifiers-") as directory:
        # Compiling into the original package gives the reader access to package-private
        # classifier functions. Java source-file mode would use a different class loader.
        compiled = subprocess.run([javac, "-proc:none", "-encoding", "UTF-8", "-cp", str(jar),
                                   "-d", directory, str(DRIVER)], capture_output=True, timeout=15)
        if compiled.returncode:
            raise ValueError("Packaged classifier API incompatible with reader: " + compiled.stderr.decode(errors="replace")[-500:])
        for release, rows in sorted(groups.items()):
            command = [executable, "-Xmx256m", "-Dohmyrasp.standalone=true", "-Dohmyrasp.mode=block",
                       "-Dohmyrasp.log=" + str(Path(directory) / "events.jsonl"), "-cp",
                       os.pathsep.join((directory, str(jar))), MAIN, str(jar), release]
            records = "".join(k + "\t" + v + "\n" for k, v in sorted(rows.items()))
            proc = subprocess.run(command, input=records, text=True, capture_output=True, timeout=15)
            if proc.returncode:
                # An exception message can contain an input. Only return the failing engine.
                raise ValueError("Packaged classifier reader failed on Java " + release + " backport")
            observed.update(parse(proc.stdout.splitlines(), rows))
    return observed


def select(fixture, rule):
    """Use the same canonical aliases as the policy layer, including control-only cases."""
    aliases = {k.partition("|")[0]: v["0"][1] for k, v in fixture["expected"].items()}
    return lambda name: not rule or name == rule or aliases.get(name) == rule


def replay(java, jar, fixture, cases, rule, *, include_unassigned=False, sources=None):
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
            if sources is not None and source not in sources:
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
                if (label != f"java{line}_java_compile_runtime_execution" or expected not in ("-", label)
                        or digest(text.encode()) != raw):
                    raise ValueError("Compiler input is not bound to the reviewed text and rule")
            selected.append((key, label, source, count))
        rows[name] = (selected, gaps)
    observed = run(java, jar, inputs)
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
               for key, (_, op, _, expected) in inputs.items() if observed[key] != expected}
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
    return results, dict(driver_sha256=digest(DRIVER.read_bytes()), distinct_inputs=len(inputs),
                         predicates=dict(Counter(v[1] for v in inputs.values())), changes=changes)
