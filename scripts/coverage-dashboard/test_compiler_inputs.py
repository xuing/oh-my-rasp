"""Use invented Java text and a local history. The compiler review never invokes an application."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import compiler_inputs
from cohort_audit import digest, encode
from detector_inputs import Corpus
import detector_replay
import stages

CASE = "app/reports"
RUN = "20261212T080000Z-abcdef123456"
RULE = "java8_java_compile_runtime_execution"
REVISION = "2" * 40


class ReviewedSourceTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.record(b'class Report { String label = "ProcessBuilder.start()"; }')

    def record(self, text, present=False):
        """`present` writes the alert as the agent does now. Its rule id has no Java version."""
        self.text = text
        if present:
            rule = compiler_inputs.RULE
            self.event = dict(algorithm=rule, action="log", kind="detection", hook="java_compile",
                              details=dict(source=self.text.decode(), compiler="javac", requestControlled=False))
        else:
            rule = RULE
            self.event = dict(algorithm=rule, action="log", event="ohmyrasp-detection",
                              hook="JavaCompiler.getTask", details=dict(source="javac " + self.text.decode()))
        observation = json.dumps(self.event).encode()
        phase = self.root / RUN / "reports/block"
        phase.mkdir(parents=True, exist_ok=True)
        saved = {"events.jsonl": observation + b"\n", "source-tree.json": encode(dict(state="observed", commit=REVISION))}
        for k, v in saved.items():
            (phase / k).write_bytes(v)
        files = encode({k: digest(v) for k, v in saved.items()})
        (phase / "files.json").write_bytes(files)
        row = dict(paired=True, run=RUN, phase_sha256={"block": digest(files)}, observations=[rule + "|"])
        corpus = Corpus([CASE])
        corpus.gaps[CASE][rule, "unsupported"] = 2
        self.pack = dict(cases={CASE:row}, reference_sha256="1"*64, detectors=corpus.document(),
                         expected={RULE+"|": {"4": [True, "java_compile_runtime", "LOG"]}})
        self.entry = dict(case=CASE, run=RUN, commit=REVISION, path="Report.java", line=1,
                          event_sha256=digest(observation), source_sha256=digest(self.text), expected=False)
        self.review = dict(schema=1, reference_sha256="1"*64, units=[self.entry])

    def attach(self):
        with patch.object(compiler_inputs, "source_at", return_value=self.text):
            compiler_inputs.attach(self.pack, self.review, self.root, self.root)

    def current(self):
        return compiler_inputs.current_alerts(self.pack, CASE, self.pack["cases"][CASE], self.root, Path.read_bytes)

    def test_only_unique_reviewed_sources_at_the_observed_commit_are_described(self):
        self.attach()
        self.assertEqual(self.current(), dict(run=RUN, unexpected=1))
        # Independent observations of identical bytes do not increase today's count.
        entries = self.pack["compiler_sources"]["review"]["units"]
        entries.append(dict(entries[0], run="history"))
        self.assertEqual(self.current(), dict(run=RUN, unexpected=1))
        entries[1]["path"] = "Other.java"
        self.assertEqual(self.current(), {})
        for entry in entries:
            entry["commit"] = "e" * 40
        self.assertEqual(self.current(), {})

    def test_a_review_of_the_present_alert_works_the_same_way(self):
        self.record(self.text, present=True)
        self.attach()
        self.assertEqual(self.current(), dict(run=RUN, unexpected=1))
        checks = self.pack["detectors"]["cases"][CASE]["checks"]
        self.assertEqual({"java_compile_runtime"}, {rule for _, rule, *_ in checks})
        self.assertEqual({"21"}, {row[0] for row in self.pack["detectors"]["inputs"].values()})

    def test_a_file_reviewed_for_an_older_alert_explains_the_present_one(self):
        self.attach()
        reviewed = {k: self.pack[k] for k in ("detectors", "compiler_sources")}
        self.record(self.text, present=True)
        self.pack.update(reviewed)
        self.assertEqual(self.current(), dict(run=RUN, unexpected=1))

    def test_source_checks_require_both_the_review_and_the_current_recording(self):
        self.record(compiler_inputs.CONTROLS[-1][0].encode())
        self.entry["expected"] = True
        self.attach()
        self.assertEqual(self.current(), dict(run=RUN, expected=1))
        self.entry["expected"] = False
        with self.assertRaisesRegex(ValueError, "Conflicting source review"):
            self.current()
        self.entry["expected"] = True
        (self.root / RUN / "reports/block/events.jsonl").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "Different compiler observation"):
            self.current()

    def test_verified_review_is_specific_to_input_and_observation(self):
        self.attach()
        inputs = self.pack["detectors"]
        self.assertEqual([[RULE, "unsupported", 1]], inputs["cases"][CASE]["gaps"])
        self.assertEqual(1, self.pack["compiler_sources"]["cases"][CASE])
        with patch.object(detector_replay, "run", side_effect=lambda _,jar,rows,*__: {k: v[3] for k,v in rows.items()}):
            for stage, controls, total in [("examples", True, len(compiler_inputs.CONTROLS)), ("recordings", False, 1)]:
                result, meta = detector_replay.replay("java", "file", self.pack, [CASE], "java_compile_runtime",
                                                      sources=stages.classifier_sources(stage))
                self.assertEqual(total, meta["distinct_inputs"])
                self.assertEqual(controls, result[CASE]["compiler_controls"])
                self.assertNotIn(self.text.decode(), str((result, meta)))
        with self.assertRaises(ValueError):
            self.attach()

    def test_wrong_inputs_are_rejected(self):
        for update in (dict(commit="5"*40), dict(source_sha256="b"*64), dict(line=0), dict(event_sha256="6"*64),
                       dict(expected=1), dict(run="other")):
            with self.subTest(update=update), self.assertRaises(ValueError):
                self.review["units"] = [self.entry | update]
                self.attach()
        self.review["units"] = [self.entry, self.entry]
        with self.assertRaises(ValueError):
            self.attach()

    def test_source_truncation_uses_utf16_and_still_requires_the_full_digest(self):
        text = "a" * 1198 + "🙂" + "last line"
        event = self.event | {"details":{"source":"javac " + text[:-9] + "..."}}
        review = self.entry | dict(source_sha256=digest(text.encode()))
        self.assertEqual(text, compiler_inputs.validate_text(text.encode(), event, review)[1])
        with self.assertRaises(ValueError):
            compiler_inputs.validate_text((text + "changed").encode(), event, review)
        with self.assertRaises(ValueError):
            compiler_inputs.validate_text(text.encode(), self.event, review)
        # The present agent keeps the first 300 units and does not trim them.
        kept = " " + "a" * 297 + "🙂"
        self.assertEqual("javac " + kept + "...", compiler_inputs.logged_source(compiler_inputs.RULE, kept + "last line"))
        halved = "a" * 299 + "🙂"
        self.assertNotIn("🙂", compiler_inputs.logged_source(compiler_inputs.RULE, halved))

    def test_only_a_java_blob_from_the_recorded_project_is_accepted(self):
        for path in ("../Example.java", "/scratch/Example.java", "HEAD:file.java", "some.txt"):
            with self.assertRaises(ValueError):
                compiler_inputs.source_at(self.root, "report", REVISION, path)

    def test_missing_history_never_substitutes_a_new_event(self):
        self.review["units"] = [self.entry | dict(run="history")]
        self.pack["application_history_archive_sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "historical application"):
            self.attach()
