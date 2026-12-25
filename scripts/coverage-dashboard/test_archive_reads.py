import copy
import json
import unittest
from unittest.mock import patch

import acceptance_diff
import acceptance_layers as layers
import archive_reads as reads
from detector_inputs import Corpus

BLOCKED = True, [{"algorithm": reads.RULE, "action": "block"}]
QUIET = False, []


class ArchiveHookTest(unittest.TestCase):
    def setUp(self):
        self.name = "app/demo"
        self.manifest = "a" * 64
        self.source = "b" * 64
        self.row = {"paired": True, "phase_sha256": {"baseline": self.manifest}}
        self.profile = {
            "java": 11,
            "baseline_sha256": self.manifest,
            "classpath_sha256": self.source,
            "paths": 1,
        }
        self.path = "/app/lib/private-report.jar"
        corpus = Corpus([self.name])
        corpus.add(self.name, "file_sensitive_read", "archive-read", self.source, "read", self.path, "-")
        self.data = corpus.document()
        (self.key,) = self.data["inputs"]

    def test_only_sealed_open_archives_reach_the_hook(self):
        self.assertEqual(
            {self.key: self.path}, reads.selected_paths(self.data, self.name, self.profile, self.row)
        )
        for key, other in (("baseline_sha256", "1" * 64), ("classpath_sha256", "1" * 64), ("paths", 2)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                reads.selected_paths(self.data, self.name, {**self.profile, key: other}, self.row)
        with self.assertRaises(ValueError):
            reads.selected_paths(self.data, self.name, self.profile, dict(self.row, paired=False))
        for value in ("/app/../other.jar", "relative.jar", "/app/lib/report.txt"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                corpus = Corpus([self.name])
                corpus.add(self.name, "file_sensitive_read", "archive-read", self.source, "read", value, "-")
                reads.selected_paths(corpus.document(), self.name, self.profile, self.row)
        self.data["inputs"][self.key][2] = "/app/renamed.jar"
        with self.assertRaises(ValueError):
            reads.selected_paths(self.data, self.name, self.profile, self.row)

    def test_both_names_of_the_rule_select_the_paths(self):
        pack = {"archive_reads": {self.name: self.profile}, "detectors": self.data, "expected": {}}
        for rule in ("readFile_unwanted", "file_sensitive_read", "java11_file_sensitive_read"):
            self.assertEqual({self.name}, layers.for_rule(pack, rule))
        self.assertEqual(set(), layers.for_rule(pack, "report_label"))
        self.assertEqual({"readFile_unwanted", "java11_file_sensitive_read"}, reads.receipt_rules(11))

    def test_deduplication_preserves_the_workload(self):
        profiles = {self.name: self.profile, "app/other": dict(self.profile, java=21)}
        cases = dict.fromkeys(profiles, self.row)
        self.data["cases"] = dict.fromkeys(cases, self.data["cases"][self.name])
        pack = {"archive_reads": profiles, "detectors": self.data}
        changed = {self.key: {"action": "block", "events": 1}}
        with patch.object(reads, "run", return_value=changed) as run:
            result = reads.replay("java", "jar", pack, cases, None)
        self.assertEqual({self.key: self.path}, run.call_args.args[2])
        for name, java in ((self.name, 11), ("app/other", 21)):
            self.assertEqual((changed, java), (result[name]["differences"], result[name]["source_java"]))
        self.assertNotIn(self.path, json.dumps(result))
        with patch.object(reads, "run") as run:
            self.assertFalse(reads.replay("java", "jar", pack, cases, "report_label"))
            run.assert_not_called()

    def run_with(self, *answers):
        with patch.object(reads.evidence_probe, "replay", return_value=list(answers)) as probe:
            result = reads.run("java", "jar", {"item": self.path})
        self.assertEqual([reads.CONTROL, self.path, reads.CONTROL], [path for _, path in probe.call_args.args[2]])
        return result

    def test_a_protected_file_must_be_blocked_before_and_after_the_paths(self):
        self.assertEqual({}, self.run_with(BLOCKED, QUIET, BLOCKED))
        other = True, [{"algorithm": "command_common", "action": "block"}]
        logged = False, [{"algorithm": reads.RULE, "action": "log"}]
        for wrong in (QUIET, other, logged, (True, []), (True, BLOCKED[1] * 2)):
            for answers in ((wrong, QUIET, BLOCKED), (BLOCKED, QUIET, wrong)):
                with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "protected file"):
                    self.run_with(*answers)
        for answers in ((BLOCKED, BLOCKED), (BLOCKED, QUIET, QUIET, BLOCKED)):
            with self.subTest(answers=answers), self.assertRaises(ValueError):
                self.run_with(*answers)

    def test_new_log_or_block_fails_without_changing_the_policy_or_behavior_claim(self):
        for action in ("log", "block"):
            observed = "block" if action == "block" else "allow"
            finding = {"algorithm": reads.RULE, "action": action, "details": {"path": "private"}}
            failures = self.run_with(BLOCKED, (action == "block", [finding]), BLOCKED)
            self.assertEqual({"item": {"action": observed, "events": 1}}, failures)
            row = {
                "comparisons": 0,
                "rules": [],
                "changed_pairs": [],
                "behavior": "unverified",
                "replay_status": "no-input",
                "archive_read_hook": {
                    "rule": reads.RULE,
                    "comparisons": 1,
                    "differences": failures,
                },
            }
            results = {"app/demo": row}
            layers.combine(results, {}, {}, {})
            self.assertEqual(1, layers.gate(results, "hook"))
            self.assertEqual("unverified", row["behavior"])
            self.assertEqual("no-input", row["layers"]["policy"]["status"])
            self.assertEqual("changed", row["replay_status"])
            before = copy.deepcopy(row)
            before["archive_read_hook"]["differences"] = {}
            self.assertNotEqual(
                acceptance_diff.signature({}, before, "hook"), acceptance_diff.signature({}, row, "hook")
            )

    def test_negative_hook_agreement_is_not_a_policy_or_application_result(self):
        row = {
            "comparisons": 0,
            "rules": [],
            "changed_pairs": [],
            "behavior": "unverified",
            "replay_status": "no-input",
            "archive_read_hook": {"rule": "readFile_unwanted", "comparisons": 1, "differences": {}},
        }
        layers.combine({self.name: row}, {}, {}, {})
        self.assertEqual("equal", row["replay_status"])
        self.assertEqual("no-input", row["layers"]["policy"]["status"])
        self.assertEqual("unverified", row["behavior"])
