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
        self.assertEqual([["17", "type", "org.demo.Page", "-"]], list(self.corpus.inputs.values()))
        self.assertEqual("test-class", next(iter(self.corpus.by_case[self.app]))[2])

    def test_nonreproducible_historical_path_remains_a_gap(self):
        self.corpus.events(self.app, [self.event], digest(self.raw))
        key, = self.corpus.inputs
        with patch.object(replay, "run", return_value={key: "-"}):
            proof = inputs.qualify_paths(self.corpus, "historical", "java")
        self.assertEqual({key: "-"}, proof["rejected"])
        self.assertFalse(self.corpus.by_case[self.app])
        self.assertEqual(1, self.corpus.gaps[self.app][self.rule, "incomplete"])
        # A new measurement has its own provenance and must never be filtered by the old JAR.
        self.corpus.events(self.app, [self.event], "2" * 64)
        self.assertTrue(self.corpus.by_case[self.app])

    def test_process_stack_projection_never_transfers_arguments_or_ambiguous_matches(self):
        rule = "java17_command_execution_exploit_primitive"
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
        self.assertEqual([["17", "process-stack", "report.Example", "script_evaluation"]], list(self.corpus.inputs.values()))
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

    def test_duplicate_missing_and_unsolicited_output_never_pass(self):
        for rows in ([], ["x\t-", "x\t-"], ["y\t-"], ["x\tprivate input"], ["x\t-\t-"]):
            with self.assertRaises(ValueError):
                replay.parse(rows, {"x": 1})
        self.assertEqual({"x": "-"}, replay.parse(["x\t-"], {"x": 1}))

    def test_bad_input_digest_rejected_before_compiler(self):
        with patch.object(replay.shutil, "which", return_value="/bin/java"), \
             patch.object(replay.subprocess, "run") as run, self.assertRaisesRegex(ValueError, "Invalid classifier"):
            replay.run("java", "agent", {"x": ["17", "type", "org.demo.Test", "-"]})
        run.assert_not_called()
