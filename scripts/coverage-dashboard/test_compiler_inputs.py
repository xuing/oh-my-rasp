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
        self.text = b'class Report { String label = "ProcessBuilder.start()"; }'
        self.event = dict(algorithm=RULE, action="log", event="ohmyrasp-detection",
                          hook="JavaCompiler.getTask", details=dict(source="javac " + self.text.decode()))
        observation = json.dumps(self.event).encode()
        phase = self.root / RUN / "reports/block"
        phase.mkdir(parents=True)
        saved = {"events.jsonl": observation + b"\n", "source-tree.json": encode(dict(state="observed", commit=REVISION))}
        for k, v in saved.items():
            (phase / k).write_bytes(v)
        files = encode({k: digest(v) for k, v in saved.items()})
        (phase / "files.json").write_bytes(files)
        row = dict(paired=True, run=RUN, phase_sha256={"block": digest(files)}, observations=[RULE + "|"])
        corpus = Corpus([CASE])
        corpus.gaps[CASE][RULE, "unsupported"] = 2
        self.pack = dict(cases={CASE:row}, reference_sha256="1"*64, detectors=corpus.document(),
                         expected={RULE+"|": {"0": [True, "java_compile_runtime", "LOG"]}})
        self.entry = dict(case=CASE, run=RUN, commit=REVISION, path="Report.java", line=1,
                          event_sha256=digest(observation), source_sha256=digest(self.text), expected=False)
        self.review = dict(schema=1, reference_sha256="1"*64, units=[self.entry])

    def attach(self):
        with patch.object(compiler_inputs, "source_at", return_value=self.text):
            compiler_inputs.attach(self.pack, self.review, self.root, self.root)

    def test_verified_review_is_specific_to_input_and_observation(self):
        self.attach()
        inputs = self.pack["detectors"]
        self.assertEqual([[RULE, "unsupported", 1]], inputs["cases"][CASE]["gaps"])
        self.assertEqual(1, self.pack["compiler_sources"]["cases"][CASE])
        with patch.object(detector_replay, "run", side_effect=lambda _,jar,rows: {k: v[3] for k,v in rows.items()}):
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

    def test_only_a_java_blob_from_the_recorded_project_is_accepted(self):
        for path in ("../Example.java", "/scratch/Example.java", "HEAD:file.java", "some.txt"):
            with self.assertRaises(ValueError):
                compiler_inputs.source_at(self.root, "report", REVISION, path)

    def test_missing_history_never_substitutes_a_new_event(self):
        self.review["units"] = [self.entry | dict(run="history")]
        self.pack["application_history_archive_sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "historical application"):
            self.attach()
