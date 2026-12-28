"""A split workload must preserve every occurrence, including skipped and repeated tests."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "acceptance" / "corpus"))
import suite_parts as parts  # noqa: E402


class PartsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.agent = self.root / "candidate.jar"
        self.agent.write_bytes(b"candidate")
        self.output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.app = dict(name="shop", ref="f" * 40, test="mvn test", image="maven", java=17, min_tests=1)
        self.base = self.report(0, ["shop.A", "shop.B"], {"shop.A#x": "passed", "shop.B#y": "skipped"})
        self.first = self.report(1, ["shop.A"], {"shop.A#x": "passed"})
        self.last = self.report(2, ["shop.B"], {"shop.B#y": "skipped"})

    def report(self, index, selected, cases):
        folder = self.root / str(index)
        folder.mkdir()
        data = dict(app="shop", ref=self.app["ref"], java=17, image="maven", command="mvn test",
                    arm="block" if index else "baseline", seconds=12, container_limits={}, container_end_limits={},
                    image_id="one", selected_classes=selected if index else None, exit_code=0, timed_out=False,
                    test_fork_crashed=False, gradle_worker_exits=[], agent_changed=False, agent={"starts": {}},
                    tests=dict(total=len(cases), passed=list(cases.values()).count("passed"), failed=0,
                               skipped=list(cases.values()).count("skipped"), repeated_cases={},
                               unmarked_report_files=0, foreign_report_files=0, unreadable_report_files=0))
        if index:
            data.update(part=f"{index}/2", detections=[], identity={"sha256": hashlib.sha256(self.agent.read_bytes()).hexdigest()},
                        agent=dict(starts={"java21": 1}, startup_modes={"block": 1}, startup_versions={"17.0.3": 1},
                                   start_failed=0, malformed_event_lines=0))
            event = dict(kind="lifecycle", event="ohmyrasp-java21-agent-start", startup_mode="block", java_version="17.0.3")
            (folder / "events.jsonl").write_text(json.dumps(event) + "\n")
        (folder / "summary.json").write_text(json.dumps(data))
        (folder / "tests.json").write_text(json.dumps(cases))
        (folder / "classes.tsv").write_text("".join(f"{name}\t1\t1\t0\n" for name in selected))
        return folder

    def check(self):
        parts.check(self.base, [self.last, self.first], self.agent)

    def test_choose_the_heaviest_first_and_spread_zero_times(self):
        weights = dict(a=6, b=3, c=2, d=1)
        self.assertEqual([["a"], ["b", "c", "d"]], parts.divide(weights, 2))
        self.assertEqual([["a", "c"], ["b", "d"]], parts.divide(dict(d=0, a=0, c=0, b=0), 2))
        for n in (0, 5):
            with self.assertRaises(ValueError):
                parts.divide(weights, n)
        for spec in ("1/0", "0/1", "-1/2", "2/1", "1/2/3"):
            with self.assertRaises(ValueError):
                parts.fraction(spec)

    def test_two_disjoint_parts_match_in_any_order(self):
        self.assertEqual(["shop.B"], parts.select(self.base, self.app, "2/2"))
        self.check()
        self.assertIn("2 matching test occurrences", self.output.getvalue())

    def test_an_implicit_child_may_run_with_its_parent_but_must_run_once(self):
        first, last = (p / "classes.tsv" for p in (self.first, self.last))
        first.write_text(first.read_text() + last.read_text())
        with self.assertRaisesRegex(ValueError, "extra or repeated"):
            self.check()
        # Swap the reporting owners while the requested selectors remain unchanged.
        first.write_text("shop.B\t1\t1\t0\n")
        last.write_text("shop.A\t1\t1\t0\n")
        self.check()
        self.assertIn("reported by a different part", self.output.getvalue())

    def test_different_workload_or_failed_run_cannot_be_a_reference(self):
        for change in (dict(ref="other"), dict(min_tests=5), dict(test="mvn verify"), dict(junit_platform_ids=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                parts.select(self.base, self.app | change, "1/2")
        file = self.base / "summary.json"
        original = json.loads(file.read_text())
        for change in (dict(exit_code=1), dict(seconds=float("nan")), dict(timed_out=True), dict(test_fork_crashed=True), dict(selected_classes=["shop.A"]),
                       dict(command=["a", "b"], test_step_exits=[0, None]), dict(gradle_worker_exits=[{"exit_code": 1}])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                file.write_text(json.dumps(original | change))
                parts.reference(self.base)
        del original["selected_classes"]
        file.write_text(json.dumps(original))
        with self.assertRaises(ValueError):
            parts.reference(self.base)

    def test_do_not_feed_ambiguous_class_names_to_build_tools(self):
        file = self.base / "classes.tsv"
        for line in ("bad'Class\t1", "X#method\t2", "A\t-1", "A\tnan", "A\tinf", "A\t1\t1\t0\nA\t1"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                file.write_text(line + "\t1\t0\n")
                parts.class_times(file)

    def test_a_missing_or_duplicate_part_is_an_error(self):
        for runs in ([self.first], [self.first, self.first]):
            with self.assertRaisesRegex(ValueError, "part"):
                parts.check(self.base, runs, self.agent)

    def test_wrong_agent_or_corrupt_evidence_fails(self):
        file = self.first / "summary.json"
        original = json.loads(file.read_text())
        for change in (dict(agent_changed=True), dict(identity={"sha256": "other"}), dict(image_id="two"),
                       dict(agent=original["agent"] | {"startup_modes": {"monitor": 1}}),
                       dict(agent=original["agent"] | {"startup_modes": {"block": 2}}),
                       dict(agent=original["agent"] | {"starts": {"java17": 1}}),
                       dict(java_launches=2), dict(jvm_capture="jfr"), dict(source_tree={"state": "unknown"}),
                       dict(selected_classes=["shop.B"]), dict(ref="other"), dict(detections=[{"count": 1}])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                file.write_text(json.dumps(original | change))
                self.check()
        file.write_text(json.dumps(original))
        (self.first / "events.jsonl").write_text("")
        with self.assertRaisesRegex(ValueError, "runtime evidence"):
            self.check()

    def test_separate_input_receipts_must_exist_and_match(self):
        app = self.app | {"prepared_fixture": "samples"}
        with self.assertRaisesRegex(ValueError, "fixture"):
            parts.select(self.base, app, "1/2")
        for folder in (self.base, self.first, self.last):
            file = folder / "summary.json"
            file.write_text(json.dumps(json.loads(file.read_text()) | {"prepared_fixture": "samples"}))
            (folder / "initial-fixture.json").write_text(json.dumps({"path": "samples", "sha256": "a" * 64}))
        self.assertEqual(parts.select(self.base, app, "1/2"), ["shop.A"])
        self.check()
        receipt = self.last / "initial-fixture.json"
        receipt.write_text(json.dumps({"path": "samples", "sha256": "b" * 64}))
        with self.assertRaisesRegex(ValueError, "workload"):
            self.check()
        receipt.unlink()
        with self.assertRaisesRegex(ValueError, "fixture"):
            self.check()

    def test_equal_totals_cannot_hide_a_different_case(self):
        (self.first / "tests.json").write_text(json.dumps({"shop.A#other": "passed"}))
        with self.assertRaisesRegex(ValueError, "1 missing, 1 extra"):
            self.check()

    def test_repeated_ids_keep_their_multiplicity_and_report(self):
        tests = dict(total=3, passed=2, skipped=1, failed=0, repeated_cases={
            "shop.A#x": {"module/a.xml": {"passed": 2}, "module/b.xml": {"skipped": 1}}})
        counts = parts.outcomes(self.first, tests)
        self.assertEqual(2, counts["shop.A#x", "passed", "module/a.xml"])
        self.assertEqual(1, counts["shop.A#x", "skipped", "module/b.xml"])
        with self.assertRaisesRegex(ValueError, "occurrences"):
            parts.outcomes(self.first, tests | {"repeated_cases": {}})
