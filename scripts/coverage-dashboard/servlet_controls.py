"""Run tiny paired servlet controls against locally retained, pinned API JARs."""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from urllib.parse import quote_plus

from cohort_audit import digest, encode, evidence
from coverage_data import valid_sha
import junit_inputs

HERE = Path(__file__).resolve().parent

DRIVER = HERE / "ServletControls.java"
FORM = "app/spring-boot"
HEALTH = "app/cxf"
RULE = "report_label"
ENCODING_RULE = "report_encoding"
ENCODING_CONTROL = {"mode": "block", "custom_rules": [
    {"id": ENCODING_RULE, "hook": "request", "action": "block",
     "when": [{"field": "request.param.dummy", "op": "equals", "value": "requires-review"}]}]}
ROUTE_RULE = "report_route"
ROUTE_CONTROL = {"mode": "block", "custom_rules": [
    {"id": ROUTE_RULE, "hook": "request", "action": "block",
     "when": [{"field": "request.uri", "op": "equals", "value": "/reports/approval"}]}]}
DENIED = {"requires-review", "changing", "wrapped-null"}
CONTROL = {"mode": "block", "custom_rules": [
    {"id": RULE, "hook": "request", "action": "block",
     "when": [{"field": "request.param.label", "op": "equals", "value": "requires-review"}]}]}


def api_hashes():
    # The policy-only runtime image has no servlet fixture module.
    path = str(HERE.parents[1] / "java-agent/probes/common")
    if path not in sys.path:
        sys.path.insert(0, path)
    from servlet_fixture import APIS
    return {key: row[1] for key, row in APIS.items()}


def fixtures(pack, store):
    """Bind example paths and the health check to the original measurements."""
    samples = {}
    if FORM in pack["cases"]:
        paths = sorted({key.partition("|")[0] for key in pack["smoke"] if key.endswith("|empty")})
        if paths:
            samples[FORM] = paths
    for row in pack.get("samples", {}).values():
        if (row["application"] == "cxf" and row["paired"] and
                "org.apache.cxf.transport.servlet.ServletControllerTest#testHealthcheck" in row.get("outcome_changes", {})):
            samples[HEALTH] = [base64.b64encode(b"/services").decode()]
    if pack.get("form_arguments"):
        values = pack.pop("form_arguments")
        samples[junit_inputs.FORM] = [base64.b64encode(v.encode()).decode() for v in values]
    if not samples:
        raise ValueError("No servlet control sources in the pack")
    apis = api_hashes()
    for expected in apis.values():
        api_bytes(store, expected)
    return dict(cases=samples, apis=apis)


def api_bytes(store, expected):
    data = evidence.object_path(store, expected).read_bytes()
    if digest(data) != expected:
        raise ValueError("Changed servlet API artifact")
    return data


def rows(samples):
    # Exercise the normal callback again after a policy denial on the same thread.
    for case, uris in samples.items():
        if case not in (HEALTH, FORM) or not uris:
            raise ValueError("Invalid servlet control case")
        for uri in uris:
            path = base64.b64decode(uri, validate=True)
            if not path.startswith(b"/") or len(path) > 2048:
                raise ValueError("Invalid servlet fixture URI")
            yield case, uri, "health" if case == HEALTH else "plain"
        if case == FORM:
            for label in ("single", "error", "retry", "null-first", "requires-review", "plain", "changing", "wrapped-null", "plain"):
                yield case, uris[0], label


def encoding_rows(encoded, row):
    proof = row["historical_application"]["argument_proof"]
    values = [base64.b64decode(v, validate=True).decode() for v in encoded]
    if (not all(valid_sha(proof[k]) for k in ("archive", "baseline", "block"))
            or values != sorted(set(values)) or not values or len(values) != proof["count"]
            or digest(encode(values)) != proof["values_sha256"]
            or not all(v.isalnum() and len("dummy=" + quote_plus(v)) < 1024 for v in values)):
        raise ValueError("Invalid form control arguments")
    return [(junit_inputs.FORM, v, "encoding-value") for v in encoded] + [
        (junit_inputs.FORM, base64.b64encode(b"requires-review").decode(), "encoding-marker")
    ]


def parse(output, size):
    records = {}
    for line in output.splitlines():
        if not line.startswith("CONTROL\t"):
            continue
        _, i, calls, reads, result = line.split("\t")
        if int(i) != len(records) or not re.fullmatch(r"[a-z-]{1,40}|[0-9a-f]{64}", result):
            raise ValueError("Invalid servlet control output")
        records[int(i)] = [int(calls), int(reads), result]
    if len(records) != size:
        raise ValueError("Incomplete servlet control output")
    return records


def invoke(java, jar, work, api, entries, policy=CONTROL):
    control = work / "policy.json"
    control.touch(mode=0o600)
    control.write_text(json.dumps(policy))
    log = work / "events.jsonl"
    args = [java, "-Xmx256m", "-Dohmyrasp.log.sync=true", "-Dohmyrasp.mode=block",
            "-Dohmyrasp.control=" + str(control), "-Dohmyrasp.log=" + str(log)]
    if jar:
        args.append("-javaagent:" + str(jar))
    records = "".join(f"{i}\t{uri}\t{label}\n" for i, (_, uri, label) in enumerate(entries))
    command = [*args, "-cp", os.pathsep.join((str(api.parent), str(api))), DRIVER.stem]
    if jar:
        command.append("check-policy")
    result = subprocess.run(command,
                            input=records, text=True, capture_output=True, timeout=12, cwd=work)
    if jar and result.returncode == 78:
        raise ValueError("Agent rejected the test policy path. Use a private TMPDIR with trusted parent directories.")
    if result.returncode:
        raise ValueError("Servlet fixture failed to launch")
    events = [json.loads(line) for line in log.read_bytes().splitlines()] if log.is_file() else []
    starts = [e for e in events if str(e.get("event", "")).endswith("-agent-start")]
    if len(starts) != int(bool(jar)) or any(e.get("startup_mode") != "block" for e in starts):
        raise ValueError("Unexpected servlet agent startup")
    actions = [[e["algorithm"], e["action"]] for e in events if "action" in e]
    return parse(result.stdout, len(entries)), actions


def compare(entries, baseline, candidate, actions):
    results = {case: dict(comparisons=0, differences=[]) for case, _, _ in entries}
    for i, (case, operand, label) in enumerate(entries):
        reads = 2 if label in {"changing", "null-first", "retry"} else 1
        returned = {"health": "healthy", "error": "same-exception", "changing": "requires-review"}
        expected = [1, reads, "healthy" if label.startswith("route-") else returned.get(label, label)]
        if label.startswith("encoding-"):
            value = base64.b64decode(operand, validate=True).decode()
            # The supported fixture values are alphanumeric; the synthetic marker also has a hyphen.
            expected = [1, 1, digest(("dummy=" + quote_plus(value)).encode())]
        if baseline[i] != expected:
            raise ValueError("Servlet baseline contract failed")
        if label in DENIED or label == "encoding-marker":
            expected = [1, reads, "blocked"]
        elif label == "route-denied":
            expected = [0, 2, "redirected"]
        elif label == "route-allowed":
            expected = [1, 2, "healthy"]
        result = results[case]
        result["comparisons"] += 1
        if candidate[i] != expected:
            result["differences"].append(dict(index=i, label=label, baseline=baseline[i],
                                               expected=expected, candidate=candidate[i]))
    expected_actions = [[RULE, "block"] for _, _, label in entries if label in DENIED]
    expected_actions.extend([ROUTE_RULE, "block"] for _, _, label in entries if label == "route-denied")
    expected_actions.extend([ENCODING_RULE, "block"] for _, _, label in entries if label == "encoding-marker")
    # Each case runs in its own JVM. Never assign a different case's event to this one.
    owner, = results
    results[owner]["comparisons"] += 1
    if actions != expected_actions:
        results[owner]["differences"].append(dict(expected_events=expected_actions, candidate_events=actions))
    return results


def replay(java, jar, fixture, store, cases, rule):
    if not fixture:
        return {}
    rules = {FORM: RULE, HEALTH: ROUTE_RULE, junit_inputs.FORM: ENCODING_RULE}
    selected = {k: v for k, v in fixture["cases"].items() if k in cases and (not rule or rules.get(k) == rule)}
    if not selected:
        return {}
    if fixture["apis"] != api_hashes():
        raise ValueError("Unrecognized servlet APIs")
    java = shutil.which(java)
    if not java:
        raise ValueError("Missing JDK")
    java = Path(java).resolve()
    javac = java.with_name("javac")
    driver = DRIVER.read_bytes()

    def run_namespace(item):
        ns, checksum = item
        comparisons = []
        with tempfile.TemporaryDirectory(prefix="rasp-servlet-") as tmp:
            work = Path(tmp)
            api = work / "api.jar"
            api.write_bytes(api_bytes(store, checksum))
            source = work / DRIVER.name
            source.write_text(driver.decode().replace("import javax.servlet", f"import {ns}.servlet"))
            subprocess.run([javac, "-proc:none", "-cp", str(api), "-d", tmp, str(source)],
                           check=True, timeout=12, capture_output=True)
            for name, uris in selected.items():
                runs = []
                if name == junit_inputs.FORM:
                    runs.append((ns + "-encoding", encoding_rows(uris, cases[name]), ENCODING_CONTROL))
                elif not rule or name == FORM:
                    runs.append((ns, list(rows({name: uris})), CONTROL))
                if name == HEALTH:
                    # Keep the default health check independent of the explicit URI policy.
                    entries = [(name, base64.b64encode(path).decode(), label)
                               for path, label in ((b"/services", "route-denied"),
                                                   (b"/reports/approval", "route-allowed"))]
                    runs.append((ns + "-route", entries, ROUTE_CONTROL))
                for key, entries, policy in runs:
                    folder = work / (name.split("/")[1] + "-" + key)
                    folder.mkdir(mode=0o700)
                    baseline, events = invoke(java, None, folder, api, entries, policy)
                    if events:
                        raise ValueError("Unexpected baseline events")
                    candidate, actions = invoke(java, jar, folder, api, entries, policy)
                    comparisons.append((name, key, compare(entries, baseline, candidate, actions)[name]))
        return comparisons

    # Each API has its own class path and logs. Keep baseline before protected
    # within a pair, and merge completed namespaces in a stable order.
    results = {case: dict(driver_sha256=digest(driver), namespaces={}) for case in selected}
    with ThreadPoolExecutor(max_workers=2) as pool:
        for comparisons in pool.map(run_namespace, sorted(fixture["apis"].items())):
            for name, key, result in comparisons:
                results[name]["namespaces"][key] = result
    return results
