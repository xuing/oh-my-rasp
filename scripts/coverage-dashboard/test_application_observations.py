"""Supplemental reports are private inputs, scoped to one candidate, run, app and arm."""

import hashlib
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET
import zipfile

from application_observations import Observations, fixture_matches
import junit_failures
from coverage_data import DashboardData, stamp
from server import ROOT


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ObservationTest(unittest.TestCase):
    def test_socket_timeouts_and_junit_comparison_failures_have_distinct_causes(self):
        for kind, expected in (("java.net.SocketTimeoutException", "timeout"),
                               ("org.junit.ComparisonFailure", "assertion"),
                               ("java.net.SocketException", "other")):
            with self.subTest(kind=kind):
                self.assertEqual(expected, junit_failures.category(ET.Element("failure", type=kind), False))

    def test_fixture_matches_are_bound_to_the_output_suite_and_a_negative_control(self):
        row = dict(action="log", rule="request_default_credential", status="one-output-location",
                   event_line=3, locations=[dict(scope="testsuite", java_name="PrivateTest")])
        report = dict(candidate_sha256=self.sha, run=self.run, events_sha256="e" * 64, rows=[row])
        tree = dict(state="observed", patch_sha256=None, commit="d" * 40)
        proof = dict(candidate_sha256=self.sha, source_run=self.run, event_stream_sha256=report["events_sha256"],
                     output_locations_sha256="b" * 64, source_commit=tree["commit"], events=1,
                     matched_fixture_lines_by_event_line={"3": [12, 19]}, events_with_matching_fixture=1,
                     suite_fixture_sources={"PrivateTest": {"fixture_lines": [12, 19]}}, empty_authorization_matches=0)
        # Several matching inputs from one suite still explain only one event.
        self.assertEqual(1, fixture_matches(proof, report, "b" * 64, tree))
        for change in (dict(source_run="old"), dict(candidate_sha256="a"*64), dict(source_commit="b"*40),
                       dict(empty_authorization_matches=1), dict(matched_fixture_lines_by_event_line={"3": [20]}),
                       dict(matched_fixture_lines_by_event_line={"4": [12]}), dict(output_locations_sha256="c"*64),
                       dict(event_stream_sha256="f"*64), dict(events_with_matching_fixture=2)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                fixture_matches(proof | change, report, "b" * 64, tree)

    def test_stderr_explanation_requires_the_actual_java_notice(self):
        error = ET.Element("failure", type="org.opentest4j.AssertionFailedError",
                           message="expected: <50> but was: <51>")
        self.assertEqual("assertion", junit_failures.category(error, False))
        error.set("message", "expected: <expected> but was: <Picked up JAVA_TOOL_OPTIONS: PRIVATE>")
        self.assertEqual("java-options", junit_failures.category(error, False))
        error.set("message", "expected: <ok> but was: <[1.2s][info][jfr,startup] Started recording 1. ok>")
        self.assertEqual("jfr-output", junit_failures.category(error, False))
        error.set("message", "expected: <[info][jfr,startup] Started recording> but was: <ok>")
        error.text = error.get("message")
        self.assertEqual("assertion", junit_failures.category(error, False))
        error.set("message", "Caused by: java.net.BindException: Address already in use")
        self.assertEqual("address-in-use", junit_failures.category(error, False))

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.archive = Path(temp.name)
        # Sets up the same trusted corpus parser imports as the server entry point.
        self.data = DashboardData(ROOT, self.archive, [], None)
        self.run = "20261211T000000Z-aaaaaaaaaaaa"
        self.runs = self.archive / "jvm-evidence"
        self.root = self.runs / self.run / "demo/block"
        self.sha = write(self.root.parents[1] / "agent.jar", b"ordinary identity")
        self.cand = self.archive / "candidates" / ("sha256-" + self.sha)
        write(self.cand / "ohmyrasp-agent-all.jar", b"ordinary identity")
        self.row = dict(
            run=self.run,
            measurement="demo",
            protectedArm="block",
            candidateMatched=True,
            verdict="recorded-only",
        )
        self.wrong = {**self.row, "run": "20261211T000000Z-bbbbbbbbbbbb"}
        self.attacher = Observations()
        self.ident = dict(app="demo", arm="block", identity=dict(sha256=self.sha))
        self.files = {"summary.json": write(self.root / "summary.json", self.ident)}
        self.events = [
            dict(
                kind="detection",
                algorithm="archive_traversal",
                action="log",
                details={"command": "PRIVATE-DATA-" + str(i)},
            )
            for i in range(4)
        ]
        self.files["events.jsonl"] = write(
            self.root / "events.jsonl",
            ("\n".join(json.dumps(x) for x in self.events) + "\n").encode(),
        )
        suite = ET.Element("testsuite", name="PRIVATE-SUITE", hostname="corpus-block")
        ET.SubElement(suite, "system-err").text = "\n".join(
            json.dumps(self.events[i]) for i in (0, 0, 3)
        )
        case = ET.SubElement(suite, "testcase", classname="PRIVATE-CASE")
        ET.SubElement(case, "system-out").text = "\n".join(
            json.dumps(self.events[i]) for i in (1, 3)
        )
        self.zip = self.root / "junit.zip"
        with zipfile.ZipFile(self.zip, "w") as z:
            z.writestr("PRIVATE-report.xml", ET.tostring(suite))
        self.files["junit.zip"] = hashlib.sha256(self.zip.read_bytes()).hexdigest()
        self.jfr = "jvm/jfr/PRIVATE.jfr"
        self.files[self.jfr] = write(self.root / self.jfr, b"recording fixture")
        self.seal = write(self.root / "files.json", self.files)
        self.manifest = dict(
            agent_sha256=self.sha,
            selected_apps=["demo"],
            selected_arms=["block"],
            phases={"demo/block": dict(files_sha256=self.seal, junit_xml=1)},
        )
        write(self.root.parents[1] / "run.json", self.manifest)
        self.alias = {"archive_traversal": "archive_traversal"}

    def check(self, source):
        self.row.pop("junitOutput", None)
        self.row.pop("processRecordings", None)
        invalid = self.attacher.attach(
            [source],
            self.runs,
            ({self.sha: {"demo": [self.wrong, self.row]}}, {}),
            self.alias,
            stamp,
        )
        self.assertEqual(self.row["verdict"], "recorded-only")
        self.assertNotIn("PRIVATE", json.dumps(self.row))
        self.assertNotIn("junitOutput", self.wrong)
        return invalid

    def test_new_failures_require_a_complete_unique_match_in_both_xml_archives(self):
        run = self.root.parents[1]
        sides = {}

        def record(arm, results, marked=True):
            folder = run / "demo" / arm
            folder.mkdir(exist_ok=True)
            suite = ET.Element("testsuite")
            if marked:
                suite.set("hostname", "corpus-" + arm)
            for name, status in results:
                test = ET.SubElement(suite, "testcase", classname="PrivateTest", name=name)
                if status:
                    ET.SubElement(test, status, type="java.lang.AssertionError")
            with zipfile.ZipFile(folder / "junit.zip", "w") as z:
                z.writestr("private-suite.xml", ET.tostring(suite))
            checksum = hashlib.sha256((folder / "junit.zip").read_bytes()).hexdigest()
            seal = write(folder / "files.json", {"junit.zip": checksum})
            self.manifest["phases"]["demo/" + arm] = dict(files_sha256=seal, junit_xml=1)
            sides[arm] = dict(failed=sum(s == "failure" for _, s in results), tests=len(results))

        def summary():
            return self.data.failure_summary(run, "demo", self.manifest, sides, set())

        record("baseline", [("first", "failure"), ("second", None), ("third", "skipped")])
        record("block", [("third", "failure"), ("first", "failure"), ("second", "failure")])
        self.assertEqual(summary()["previous"], {"passed": 1, "failed": 1, "skipped": 1})
        self.assertNotIn("PrivateTest", json.dumps(summary()))
        record("block", [("third", "failure"), ("first", "failure"), ("second", "failure")], marked=False)
        self.assertNotIn("previous", summary())
        record("block", [("third", "failure"), ("first", "failure"), ("second", "failure")])
        sides["baseline"]["tests"] = 4
        self.assertNotIn("previous", summary())
        sides["baseline"]["tests"] = 3
        for name in ("other", "first", ""):
            record("block", [("first", "failure"), (name, None), ("third", None)])
            self.assertNotIn("previous", summary())
        record("baseline", [("first", "failure"), ("", "skipped")])
        record("block", [("first", "failure"), ("", "skipped")])
        self.assertEqual(summary()["previous"], {"failed": 1})
        record("block", [("first", "failure"), ("", "failure")])
        self.assertNotIn("previous", summary())

        # A skip on another, exactly identified method must not hide a new failure
        # when a previously failing method recovers in the same run.
        for old, new in ((None, "skipped"), ("skipped", None)):
            with self.subTest(before=old, after=new):
                record("baseline", [("first", "failure"), ("second", None), ("third", old)])
                record("block", [("second", "failure"), ("third", new), ("first", None)])
                self.assertEqual({"passed": 1}, summary()["previous"])

        record("baseline", [("first", "failure"), ("second", "skipped"), ("third", None)])
        record("block", [("third", "skipped"), ("second", "failure"), ("first", None)])
        self.assertEqual({"skipped": 1}, summary()["previous"])

    def test_unrelated_display_names_cannot_hide_or_create_failed_transitions(self):
        def pair(before, after):
            def report(rows):
                return junit_failures.Report({}, {("suite.xml", "Test", k): v for k, v in rows.items()})
            return junit_failures.transitions(
                {"baseline": report(before), "block": report(after)},
                {"baseline": len(before), "block": len(after)})

        before = {"A": "failed", "B": "passed", "old": "passed", "x": "skipped"}
        after = {"A": "passed", "B": "failed", "new": "passed", "y": "skipped"}
        self.assertEqual({"passed": 1}, pair(before, after))
        for changed in (dict(after, new="failed"), dict(after, new="skipped"), dict(after, extra="passed")):
            self.assertIsNone(pair(before, changed))
        self.assertIsNone(pair(dict(before, old="failed"), after))

    def test_command_exits_must_match_both_sealed_summaries(self):
        run = self.root.parents[1]
        sides = {}
        watch = set()
        def record(arm, code, label=None):
            folder = run / "demo" / arm
            summary = dict(app="demo", arm=label or arm, exit_code=code, tests=dict(total=4, failed=0))
            digest = write(folder / "summary.json", summary)
            index = write(folder / "files.json", {"summary.json": digest})
            self.manifest["phases"]["demo/" + arm] = dict(files_sha256=index)
            sides[arm] = dict(tests=4, failed=0, exit_code=code)

        def compare():
            return junit_failures.command_exits(run, "demo", self.manifest, sides, watch)

        record("baseline", 1)
        record("block", 0)
        self.assertEqual(compare(), {"baseline": 1, "block": 0})
        self.assertEqual(len(watch), 4)
        sides["block"]["exit_code"] = 1
        self.assertIsNone(compare())
        record("block", 1, "baseline")
        self.assertIsNone(compare())
        record("block", True)
        self.assertIsNone(compare())
        record("block", 1)
        self.assertEqual(compare(), {"baseline": 1, "block": 1})
        (self.root / "summary.json").write_text("{}")
        self.assertIsNone(compare())
        record("block", 0)
        record("baseline", 0)
        self.assertIsNone(compare())

    def test_error_categories_are_bound_to_the_exact_junit_arm_and_failure_count(self):
        suite = ET.Element("testsuite", name="PRIVATE-SUITE", hostname="corpus-block")
        for message in ("Container startup failed for image mcr.microsoft.com/mssql/server",
                        "Mapped port can only be obtained after the container is started",
                        "Mapped port can only be obtained after the container is started"):
            case = ET.SubElement(suite, "testcase", name="PRIVATE-CASE")
            ET.SubElement(case, "failure", type="test.PRIVATE", message="PRIVATE-HOST").text = message
        with zipfile.ZipFile(self.zip, "w") as z:
            z.writestr("PRIVATE-report.xml", ET.tostring(suite))
        self.files["junit.zip"] = hashlib.sha256(self.zip.read_bytes()).hexdigest()
        self.manifest["phases"]["demo/block"]["files_sha256"] = write(self.root / "files.json", self.files)
        watch = set()
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row

        def explain(n):
            result = db.execute("SELECT ? AS failed", (n,)).fetchone()
            return self.data.failure_summary(self.root.parents[1], "demo", self.manifest,
                                             {"baseline": {"failed": 0}, "block": result}, watch)

        self.assertEqual({"block": {"sql-server-startup": 1, "port-before-start": 2}}, explain(3))
        self.assertEqual({self.zip, self.root / "files.json"}, watch)
        self.assertEqual({}, explain(4))
        self.assertNotIn("PRIVATE", json.dumps(explain(3)))
        suite.set("hostname", "corpus-baseline")
        with zipfile.ZipFile(self.zip, "w") as z:
            z.writestr("PRIVATE-report.xml", ET.tostring(suite))
        self.assertEqual({}, explain(3))
        self.files["junit.zip"] = hashlib.sha256(self.zip.read_bytes()).hexdigest()
        self.manifest["phases"]["demo/block"]["files_sha256"] = write(self.root / "files.json", self.files)
        self.assertEqual({}, explain(3))

    def test_log_examples_are_derived_from_the_original_event_and_not_editable_report_fields(self):
        import report_events

        self.alias["request_default_credential"] = "request_default_credential"
        event = dict(kind="detection", algorithm="request_default_credential", hook="request", action="log",
                     details=dict(mechanism="basic", username="PRIVATE-user", uri="PRIVATE-path"))
        self.files["events.jsonl"] = write(self.root / "events.jsonl", (json.dumps(event) + "\n").encode())
        suite = ET.Element("testsuite", name="PrivateTest", hostname="corpus-block")
        ET.SubElement(suite, "system-err").text = "\n".join([json.dumps(event)] * 2)
        with zipfile.ZipFile(self.zip, "w") as z:
            z.writestr("PRIVATE-report.xml", ET.tostring(suite))
        self.files["junit.zip"] = hashlib.sha256(self.zip.read_bytes()).hexdigest()
        self.manifest["phases"]["demo/block"]["files_sha256"] = write(self.root / "files.json", self.files)
        write(self.root.parents[1] / "run.json", self.manifest)
        report = report_events.inspect(self.root.parents[1], "demo", "block")
        report["contexts"] = [dict(operation="PRIVATE-spoof", count=999)]
        source = self.cand / "checks/junit-output-observations/demo.json"
        write(source, report)
        self.assertEqual(0, self.check(source))
        self.assertEqual([dict(rule=event["algorithm"], operation="basic-auth", count=1, located=1, suites=1, tests=0)],
                         self.row["junitOutput"]["contexts"])
        self.assertNotIn("PrivateTest", json.dumps(self.row))
        write(self.root / "events.jsonl", dict(event, action="block"))
        self.assertEqual(1, self.check(source))
        self.assertNotIn("junitOutput", self.row)

    def test_real_junit_matching_private_names_ambiguity_and_hash_invalidation(self):
        import report_events

        report = report_events.inspect(self.root.parents[1], "demo", "block")
        source = self.cand / "checks/junit-output-observations/demo.json"
        write(source, report)
        with patch.object(
            report_events, "inspect", wraps=report_events.inspect
        ) as inspect:
            self.assertEqual(self.check(source), 0)
            view = self.row["junitOutput"]["rules"][0]
            self.assertEqual(
                (view["events"], view["unique"], view["ambiguous"], view["unmatched"]),
                (4, 2, 1, 1),
            )
            self.assertEqual(
                [
                    (x["scope"], x["stream"], x["events"], x["owners"])
                    for x in view["locations"]
                ],
                [("testcase", "system-out", 1, 1), ("testsuite", "system-err", 1, 1)],
            )
            self.assertEqual(self.check(source), 0)
            self.assertEqual(inspect.call_count, 1)
            # A fabricated attribution still names the correct files but disagrees with the raw XML.
            report["rows"][0]["locations"][0]["scope"] = "testcase"
            write(source, report)
            self.assertEqual(self.check(source), 1)
            self.assertNotIn("junitOutput", self.row)
            report["rows"][0]["locations"][0]["scope"] = "testsuite"
            write(source, report)
            self.assertEqual(self.check(source), 0)
            self.zip.write_bytes(b"tampered archive")
            self.assertEqual(self.check(source), 1)
            self.assertNotIn("junitOutput", self.row)
        versions, _ = self.data.inputs()
        source.unlink()
        self.assertNotEqual(versions, self.data.inputs()[0])

    def test_jfr_members_and_hashes_not_control_or_zero_inferred_from_unknown(self):
        from process_events import read_detections

        source = self.cand / "checks/process-start-observations/demo.json"
        doc = dict(
            run=self.run,
            candidate_sha256=self.sha,
            app="demo",
            arm="block",
            phase_manifest_sha256=self.seal,
            measured_agent_verified=True,
            events_file_present=True,
            events_sha256=self.files["events.jsonl"],
            rows=read_detections(self.root / "events.jsonl"),
            recordings_read=1,
            process_starts_read=0,
            recordings=[
                dict(
                    source=self.jfr,
                    sha256=self.files[self.jfr],
                    declares_process_start=False,
                    process_starts=0,
                )
            ],
        )
        write(source, doc)
        self.assertEqual(self.check(source), 0)
        self.assertEqual(
            self.row["processRecordings"],
            dict(events=4, recordings=1, starts=0, declared=0, absent=1, unknown=0),
        )
        for field, value in (
            ("declares_process_start", None),
            ("declares_process_start", True),
        ):
            doc["recordings"][0][field] = value
            write(source, doc)
            self.assertEqual(self.check(source), 0)
            self.assertEqual(self.row["processRecordings"]["absent"], 0)
        doc["recordings"][0]["sha256"] = "f" * 64
        write(source, doc)
        self.assertEqual(self.check(source), 1)
        self.assertNotIn("processRecordings", self.row)
        doc["recordings"][0]["sha256"] = self.files[self.jfr]
        doc["phase_manifest_sha256"] = "f" * 64
        write(source, doc)
        self.assertEqual(self.check(source), 1)
