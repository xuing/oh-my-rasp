"""Smoke-test the offline readers on public fixtures. Never publish these as application results."""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import archive_reads
import detector_replay
import package_classifiers
import protocol_types
import junit_inputs
from cohort_audit import encode, evidence
from detector_inputs import Corpus
from compiler_inputs import CONTROLS as COMPILER_CONTROLS
from offline_acceptance import DEADLINE, read_bound, sha
import servlet_controls

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "java-agent/probes/common"))
from servlet_fixture import APIS


def controls(jar, store, apis):
    for path, digest in APIS.values():
        obj = evidence.object_path(store, digest)
        obj.parent.mkdir(parents=True, exist_ok=True)
        obj.write_bytes(read_bound(apis / Path(path).name, digest))
    # Exercise both integration paths with ordinary, fixed values. There is no
    # measured run, and the temporary pack contains no captured application data.
    form, jetty = servlet_controls.FORM, "app/jetty"
    key = "request_default_credential|"
    cases = {name: dict(status="not-run", paired=False, observations=[]) for name in (form, jetty)}
    cases[form]["observations"] = [key]
    corpus = Corpus(cases)
    for rule, kind, text, expected in [
        ("java8_deserialization_gadget_class", "type", "example.MonthlyReport", "-"),
        ("java11_file_sensitive_read", "read", "/reports/monthly.pdf", "-"),
        ("java17_request_path_confusion", "path", "/reports/monthly", "-"),
        ("fileUpload_multipart_html", "upload", "newsletter.html", "fileUpload_multipart_html"),
        ("java17_file_script_write", "write", "/demo/src/main/webapp/report.jsp", "java17_file_script_write"),
        ("java11_xxe_external_entity_protocol", "entity", "catalog relative.xml", "-"),
        ("java8_jndi_remote_lookup", "naming", "java:comp/env/reports", "-"),
        ("java17_command_execution_exploit_primitive", "process-stack", "example.MonthlyReport", "-"),
    ]:
        corpus.add(form, rule, "control", sha(text.encode()), kind, text, expected)
    rule = "java17_java_compile_runtime_execution"
    for text, positive in COMPILER_CONTROLS:
        corpus.add(form, rule, "control", sha(text.encode()), "java-source", text, rule if positive else "-")
    uri = base64.b64encode(b"/reports").decode()
    return dict(schema=1, reference_sha256=sha(jar.read_bytes()), cases=cases, detectors=corpus.document(),
                expected={key: {str(i): [True, "request_default_credential", "LOG"] for i in range(8)}},
                smoke={uri + "|empty": "-"},
                servlet=dict(apis=servlet_controls.api_hashes(), cases={form: [uri]}),
                jetty=dict(path="/demo/src/main/webapp/report.jsp", steps=["write", "dispatch", "write"],
                           expected=[["allow", "source_webroot"]] * 2, expected_events=[["log", "source_webroot"]] * 2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jar", type=Path)
    parser.add_argument("apis", type=Path)
    args = parser.parse_args()
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="offline-reader-check-") as tmp:
        store = Path(tmp)
        fixture = controls(args.jar, store, args.apis)
        jar = args.jar.resolve(strict=True)
        # The public smoke test needs no private archive, only the same literal predicates.
        fields = {}
        for kind, value in (("config-field", "label\tmonthly report"),
                            ("expression-field", "column\treport date"),
                            ("script-text", "monthlyReport.total\n"),
                            ("jdbc-text", "jdbc:h2:mem:reports"),
                            ("lookup-field", "java:comp/env/reports"),
                            ("derby-statement", "select count(*) from reports")):
            row = ["8", kind, value]
            fields[sha(encode(row))] = row + ["-"]
        if detector_replay.run("java", jar, fields) != dict.fromkeys(fields, "-"):
            raise SystemExit("An ordinary report field triggered a recorded-field classifier")
        # Keep the Java 8 reader aligned with the universal reader using public inputs only.
        package_classifiers.compile_reader(jar, store)
        major = package_classifiers.agent_track.java_major()
        command = ["java", "-Dohmyrasp.standalone=true", "-Dohmyrasp.mode=block",
                   "-Dohmyrasp.log=" + str(store / "agent.jsonl"), "-cp", os.pathsep.join((str(store), str(jar))),
                   package_classifiers.MAIN, str(jar), "8", str(major)]
        checked = subprocess.run(command, input=package_classifiers.records(fields),
                                 text=True, capture_output=True, check=True, timeout=10)
        _, answers = package_classifiers.observed(checked.stdout.splitlines(), fields, str(major))
        if answers != dict.fromkeys(fields, "-"):
            raise SystemExit("The packaged reader rejected an ordinary report field")
        types = {}
        for name, result in (("java.lang.String", protocol_types.RULE), ("java.lang.IllegalArgumentException", "-")):
            row = ["11", protocol_types.KIND, name]
            types[sha(encode(row))] = row + [result]
        if detector_replay.run("java", jar, types) != {key: row[3] for key, row in types.items()}:
            raise SystemExit("The protocol type check did not distinguish an exception from a string")
        paths = {name: {sha(b"demo.jar"): "/reports/demo.jar"} for name in set(archive_reads.LINES.values())}
        if any(archive_reads.run("java", jar, paths).values()):
            raise SystemExit("An ordinary archive path triggered the packaged hook")
        # The URI control has its own policy and baseline, independent of the generic health fixture.
        scope = servlet_controls.HEALTH
        route = dict(apis=fixture["servlet"]["apis"], cases={scope: [base64.b64encode(b"/services").decode()]})
        results = servlet_controls.replay("java", jar, route, store, [scope], servlet_controls.ROUTE_RULE)
        runs = results[scope]["namespaces"]
        if (set(runs) != {ns + "-route" for ns in APIS}
                or any(item["comparisons"] != 3 or item["differences"] for item in runs.values())):
            raise SystemExit("A changed servlet URI did not receive the expected admission decision")
        # Use public Unicode text to exercise the same field projection as the local archived test.
        field = junit_inputs.FORM
        tests = encode({"org.keycloak.http.simple.SimpleHttpTest$RequestConsideringEncodingTest"
                        "#requestWithEncodingParam[0: requestWithEncoding(Café)]": "passed"})
        record = {"cases": {field: {"historical_application": {}}}, "application_history_archive_sha256": sha(tests)}
        junit_inputs.attach(record, None, {field: {"baseline/tests.json":tests, "block/tests.json":tests, "java":21}})
        values = [base64.b64encode(v.encode()).decode() for v in record["form_arguments"]]
        form = dict(apis=fixture["servlet"]["apis"], cases={field: values})
        results = servlet_controls.replay("java", jar, form, store, record["cases"], servlet_controls.ENCODING_RULE)
        runs = results[field]["namespaces"]
        if (set(runs) != {ns + "-encoding" for ns in APIS}
                or any(item["comparisons"] != 3 or item["differences"] for item in runs.values())):
            raise SystemExit("The encoded form and its protected control differed")
        data = encode(fixture)
        pack = store / (sha(data) + ".json")
        pack.write_bytes(data)
        check = [sys.executable, "-B", Path(__file__).with_name("offline_acceptance.py"), "check",
                 pack, "--jar", args.jar, "--jvm-store", store, "--gate", "replay"]
        result = subprocess.run([*check, "--all"], stdout=subprocess.PIPE, timeout=DEADLINE + 5)
        if result.returncode:
            sys.stdout.buffer.write(result.stdout)
            raise SystemExit("Packaged reader controls failed")
        report = json.loads(result.stdout)
        if (report["replay_counts"] != {"equal": 2} or report["behavior_counts"] != {"unverified": 2}
                or report["classifiers"]["distinct_inputs"] != 8 + len(COMPILER_CONTROLS)
                or not report["cases"][servlet_controls.FORM].get("compiler_controls")
                or report["distinct_comparisons"] != 8
                or report["layer_counts"]["hook"] != {"equal": 2}):
            raise SystemExit("Incomplete packaged reader coverage")
        shared = store / "shared"
        shared.mkdir()
        shared.chmod(0o770)
        invalid = subprocess.run([*check, "--case", servlet_controls.FORM], capture_output=True,
                                 env=dict(os.environ, TMPDIR=str(shared)), timeout=DEADLINE + 5)
        if invalid.returncode != 3 or b"Agent rejected the test policy path" not in invalid.stderr or invalid.stdout:
            raise SystemExit("An untrusted test policy must stop verification before a verdict")
        print(f"Public policy, classifier and hook reader controls passed in {time.monotonic() - started:.3f}s")


if __name__ == "__main__":
    main()
