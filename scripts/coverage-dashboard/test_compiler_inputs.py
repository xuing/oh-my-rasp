"""Use invented Java text and a local history. Nothing is compiled."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import compiler_inputs
from cohort_audit import digest, encode

CASE = "app/reports"
RUN = "20261212T080000Z-abcdef123456"
OLDER = "java8_java_compile_runtime_execution"
REVISION = "2" * 40
TEXT = b'class Report { String label = "ProcessBuilder.start()"; }'


class ReviewedSourceTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.review(OLDER)
        self.record(OLDER)

    def record(self, rule):
        """One alert, written as an older agent or as the agent that has no Java version in its rule id."""
        if rule == compiler_inputs.RULE:
            event = dict(algorithm=rule, action="log", kind="detection", hook="java_compile",
                         details=dict(source=TEXT.decode(), compiler="javac", requestControlled=False))
        else:
            event = dict(algorithm=rule, action="log", event="ohmyrasp-detection", hook="JavaCompiler.getTask",
                         details=dict(source="javac " + TEXT.decode()))
        phase = self.root / RUN / "reports/block"
        phase.mkdir(parents=True, exist_ok=True)
        saved = {"events.jsonl": json.dumps(event).encode() + b"\n",
                 "source-tree.json": encode(dict(state="observed", commit=REVISION))}
        for name, data in saved.items():
            (phase / name).write_bytes(data)
        files = encode({name: digest(data) for name, data in saved.items()})
        (phase / "files.json").write_bytes(files)
        self.row = dict(run=RUN, phase_sha256={"block": digest(files)})

    def review(self, rule, expected=False):
        self.unit = dict(case=CASE, commit=REVISION, path="Report.java", source_sha256=digest(TEXT), expected=expected)
        line = "21" if rule == compiler_inputs.RULE else "8"
        self.pack = dict(
            reference_sha256="1" * 64,
            compiler_sources=dict(review=dict(reference_sha256="1" * 64, units=[self.unit])),
            detectors=dict(inputs={"key": [line, "java-source", TEXT.decode(), rule if expected else "-"]},
                           cases={CASE: dict(checks=[["key", rule, "compiler-source", digest(TEXT), 1]])}))

    def current(self):
        return compiler_inputs.current_alerts(self.pack, CASE, self.row, self.root, Path.read_bytes)

    def test_only_unique_reviewed_sources_at_the_observed_commit_are_described(self):
        self.assertEqual(self.current(), dict(run=RUN, unexpected=1))
        # Another review of identical bytes does not increase the count.
        units = self.pack["compiler_sources"]["review"]["units"]
        units.append(dict(self.unit))
        self.assertEqual(self.current(), dict(run=RUN, unexpected=1))
        units[1]["path"] = "Other.java"
        self.assertEqual(self.current(), {})
        for unit in units:
            unit["commit"] = "e" * 40
        self.assertEqual(self.current(), {})

    def test_a_review_explains_alerts_of_the_same_and_of_later_agents(self):
        self.record(compiler_inputs.RULE)
        self.assertEqual(self.current(), dict(run=RUN, unexpected=1))
        self.review(compiler_inputs.RULE)
        self.assertEqual(self.current(), dict(run=RUN, unexpected=1))

    def test_both_the_review_and_the_recording_are_checked(self):
        self.review(OLDER, expected=True)
        self.assertEqual(self.current(), dict(run=RUN, expected=1))
        self.unit["expected"] = False
        with self.assertRaisesRegex(ValueError, "Conflicting source review"):
            self.current()
        self.unit["expected"] = True
        (self.root / RUN / "reports/block/events.jsonl").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "Different compiler observation"):
            self.current()

    def test_source_truncation_uses_utf16(self):
        text = "a" * 1198 + "🙂"
        self.assertEqual("javac " + text + "...", compiler_inputs.logged_source(OLDER, text + "last line"))
        # Later agents keep the first 300 units and do not trim them.
        kept = " " + "a" * 297 + "🙂"
        self.assertEqual("javac " + kept + "...", compiler_inputs.logged_source(compiler_inputs.RULE, kept + "last line"))
        self.assertNotIn("🙂", compiler_inputs.logged_source(compiler_inputs.RULE, "a" * 299 + "🙂"))


if __name__ == "__main__":
    unittest.main()
