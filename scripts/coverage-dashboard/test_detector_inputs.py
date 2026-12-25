import unittest
from unittest.mock import patch

import detector_inputs as inputs
import detector_replay as replay
from cohort_audit import digest, encode


class ProjectionTest(unittest.TestCase):
    def setUp(self):
        self.app = "app/demo"
        self.corpus = inputs.Corpus([self.app])
        self.rule = "java17_request_path_confusion"
        self.event = dict(kind="detection", algorithm=self.rule, action="log",
                          details={"uri": "/catalog -> /catalog"})
        self.raw = encode(self.event)
        self.expected = [dict(rule=self.rule, basis=None, archived_action="log", count=1, shared=False)]

    def test_never_pass_a_sanitized_operand_or_a_partial_path_as_a_literal(self):
        for fields in ({"operand": "uri, 21 chars"}, {"uri": "/home"}, {"uri": "/home -> "},
                       {"uri": "/home -> /list -> /show"}, {"uri": "/home -> [redacted]"}):
            self.assertEqual("incomplete", inputs.project(dict(self.event, details=fields)))
        self.assertEqual("unsupported", inputs.project(dict(self.event, algorithm="unrelated")))
        self.assertEqual(("path", "/catalog", digest(b"/catalog")), inputs.project(self.event))

    def test_present_events_give_the_literal_and_the_rule_that_must_report_it_again(self):
        for rule, details, expected in (
            ("writeFile_script", {"path": "/srv/app/report.jsp"}, ("write", "/srv/app/report.jsp", "writeFile_script")),
            ("readFile_unwanted", {"path": "/etc/passwd"}, ("read", "/etc/passwd", "readFile_unwanted")),
            ("deserialization_blacklist", {"class": "org.example.Report"}, ("type", "org.example.Report", "listed")),
            ("request_path_confusion", {"uri": "/a;/b", "decoded": "/a/b"}, ("path", "/a;/b", "request_path_confusion")),
            ("jndi_disable_all", {"name": "ldap://example.test/a"}, ("naming", "ldap://example.test/a", "jndi_disable_all")),
            ("xxe_protocol", {"name": "report", "systemId": "file:/a.dtd"}, ("entity", "report file:/a.dtd", "xxe_protocol")),
            ("fileUpload_multipart_html", {"filename": "a.html"}, ("upload", "a.html", "fileUpload_multipart_html")),
        ):
            event = dict(kind="detection", algorithm=rule, action="log", details=details)
            with self.subTest(rule=rule):
                self.assertEqual(expected, inputs.project(event))
                self.assertEqual("incomplete", inputs.project(dict(event, details={"operand": "text, 12 chars"})))
                self.corpus.events(self.app, [event], "1" * 64)
        self.assertEqual({"21"}, {line for line, *_ in self.corpus.inputs.values()})
        self.assertEqual("incomplete", inputs.project(dict(event, algorithm="xxe_protocol", details={"name": "report"})))
        self.assertEqual("incomplete", inputs.project(dict(event, algorithm="jndi_disable_all", details={"name": "java:comp"})))

    def test_whole_stream_must_match_before_accepting_any_event(self):
        for cause, example in (("missing", None), ("mismatch", b""), ("mismatch", self.raw * 2),
                               ("mismatch", encode(dict(self.event, action="block"))),
                               ("mismatch", encode(dict(self.event, details={"decision_basis": "other"})))):
            self.assertFalse(inputs.advisory_stream(self.corpus, self.app, self.expected, example))
            self.assertFalse(self.corpus.by_case[self.app])
            self.assertIn((self.rule, cause), self.corpus.gaps[self.app])
        self.assertFalse(inputs.advisory_stream(self.corpus, self.app, [dict(self.expected[0], shared=True)], self.raw))
        self.assertIn((self.rule, "shared"), self.corpus.gaps[self.app])

    def test_shared_work_does_not_merge_origins_or_event_counts(self):
        self.assertTrue(inputs.advisory_stream(self.corpus, self.app, self.expected, self.raw))
        self.corpus.events(self.app, [self.event, self.event], "1" * 64)
        document = self.corpus.document()
        self.assertEqual(2, len(document["inputs"]))  # one path and one ordinary control
        bindings = document["cases"][self.app]["checks"]
        positives = [(origin, count) for _, _, src, origin, count in bindings if src == "archived-event"]
        self.assertCountEqual([(digest(self.raw), 1), ("1" * 64, 2)], positives)

    def test_only_passing_test_class_names_supply_derived_controls(self):
        inputs.test_classes(self.corpus, self.app, encode({
            "org.demo.Page#renders": "passed", "org.demo.Page#home": "passed",
            "org.demo.Missing#test": "failed", "string with spaces#test": "passed"}))
        self.assertEqual([["21", "type", "org.demo.Page", "-"]], list(self.corpus.inputs.values()))
        self.assertEqual("test-class", next(iter(self.corpus.by_case[self.app]))[2])

    def test_nonreproducible_historical_path_remains_a_gap(self):
        self.corpus.events(self.app, [self.event], digest(self.raw))
        key, = self.corpus.inputs
        with patch.object(replay, "run", return_value={key: "-"}):
            proof = inputs.qualify_paths(self.corpus, "reference", "java")
        self.assertEqual({key: "-"}, proof["rejected"])
        self.assertFalse(self.corpus.by_case[self.app])
        self.assertEqual(1, self.corpus.gaps[self.app][self.rule, "incomplete"])
        # A new measurement has its own provenance. The reference JAR must never filter it.
        self.corpus.events(self.app, [self.event], "2" * 64)
        self.assertTrue(self.corpus.by_case[self.app])

    def test_process_stack_projection_never_transfers_arguments_or_ambiguous_matches(self):
        for rule, line, expected in (("java17_command_execution_exploit_primitive", "17", "script_evaluation"),
                                     ("script_runtime", "21", "script_runtime")):
            with self.subTest(rule=rule):
                self.corpus = inputs.Corpus([self.app])
                self.check_process_stack(rule, line, expected)

    def check_process_stack(self, rule, line, expected):
        event = dict(algorithm=rule, action="log", details=dict(command="private-report", decision_basis="script_evaluation"))
        raw = encode(event)
        checksum = digest(b"private-report")
        files = {"events.jsonl": digest(raw), "jvm/jfr/a.jfr": "b"*64}
        start = dict(source="jvm/jfr/a.jfr", command_sha256=checksum, stack=["report.Example.open"])
        row = dict(line=1, algorithm=rule, command_sha256=checksum, action="log", start=start, status="ambiguous")
        observation = dict(phase_manifest_sha256="a"*64, events_sha256=digest(raw),
                           arm="block", measured_agent_verified=True, rows=[row])

        def project():
            return inputs.stack_samples(self.corpus, self.app, raw, observation, files, "a"*64)

        self.assertFalse(project())
        self.assertFalse(self.corpus.inputs)
        row["status"] = "unique-temporal-match"
        self.assertEqual({1}, project())
        self.assertEqual([[line, "process-stack", "report.Example", expected]], list(self.corpus.inputs.values()))
        self.assertNotIn(b"private-report", encode(self.corpus.document()))
        start["command_sha256"] = "c"*64
        with self.assertRaisesRegex(ValueError, "disagree"):
            project()
        observation["phase_manifest_sha256"] = "d"*64
        with self.assertRaisesRegex(ValueError, "phase"):
            project()

    def test_conflicting_expectations_are_not_overwritten(self):
        self.corpus.events(self.app, [self.event], digest(self.raw))
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            self.corpus.add(self.app, self.rule, "control", "3" * 64, "path", "/catalog", "-")

    def test_the_agent_answers_with_the_rule_that_reported_an_input(self):
        rows = [["21", "read", "/etc/passwd", "readFile_unwanted"], ["21", "read", "/reports/a.csv", "-"],
                ["17", "type", "org.example.Report", "listed"], ["8", "lookup-field", "ldap://example.test/a", "jndi_remote_lookup"]]
        table = {digest(encode(row[:3])): row for row in rows}
        answers = {"/etc/passwd": (True, [{"algorithm": "readFile_unwanted"}]), "/reports/a.csv": (False, []),
                   "org.example.Report": (True, []), "InitialContext.lookup\0ldap://example.test/a": (True, [{"algorithm": "jndi_disable_all"}])}
        with patch.object(replay.evidence_probe, "replay",
                          side_effect=lambda java, jar, operands, *_, **__: [answers[text] for _, text in operands]):
            observed = replay.run("java", "agent", table)
        self.assertEqual(["readFile_unwanted", "-", "listed", "jndi_disable_all"], [observed[key] for key in table])
        self.assertTrue(all(replay.agrees(row, observed[key]) for key, row in table.items()))
        # A present recording must name the same rule. The rules of the older agents had other names.
        self.assertFalse(replay.agrees(rows[0], "readFile_userinput"))
        self.assertFalse(replay.agrees(rows[3], "-"))

    def test_bad_input_digest_rejected_before_the_agent_starts(self):
        with patch.object(replay.evidence_probe, "replay") as run, self.assertRaisesRegex(ValueError, "Invalid classifier"):
            replay.run("java", "agent", {"x": ["17", "type", "org.demo.Test", "-"]})
        run.assert_not_called()
