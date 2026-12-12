import copy
import json
import unittest
from unittest.mock import patch

import acceptance_diff
import acceptance_layers as layers
import archive_reads as reads
from cohort_audit import encode
from detector_inputs import Corpus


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
        self.event = encode({"algorithm": "java11_file_sensitive_read", "action": "block"})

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

    def test_canonical_and_line_rule_selection(self):
        pack = {"archive_reads": {self.name: self.profile}, "detectors": self.data, "expected": {}}
        self.assertEqual({self.name}, layers.for_rule(pack, "java11_file_sensitive_read"))
        self.assertEqual(set(), layers.for_rule(pack, "java17_file_sensitive_read"))
        self.assertTrue(reads.matches(self.profile, "file_sensitive_read"))
        for version in (21, 25):
            primary = dict(self.profile, java=version)
            self.assertTrue(reads.matches(primary, "readFile_unwanted"))
            self.assertFalse(reads.matches(primary, "file_sensitive_read"))

    def test_deduplication_preserves_workload_and_engine_identity(self):
        profiles = {
            self.name: self.profile,
            "app/other": self.profile,
            "app/primary": dict(self.profile, java=21),
        }
        cases = dict.fromkeys(profiles, self.row)
        self.data["cases"] = dict.fromkeys(cases, self.data["cases"][self.name])
        pack = {"archive_reads": profiles, "detectors": self.data}
        changed = {self.key: {"action": "block", "events": 1}}
        with patch.object(reads, "run", return_value={"11": changed, "primary": {}}) as run:
            result = reads.replay("java", "jar", pack, cases, None)
        self.assertEqual({"11": {self.key: self.path}, "primary": {self.key: self.path}}, run.call_args.args[2])
        self.assertEqual(changed, result[self.name]["differences"])
        self.assertEqual(changed, result["app/other"]["differences"])
        self.assertFalse(result["app/primary"]["differences"])
        self.assertNotIn(self.path, json.dumps(result))
        with patch.object(reads, "run") as run:
            self.assertFalse(reads.replay("java", "jar", pack, cases, "report_label"))
            run.assert_not_called()

    def test_native_reader_binds_line_and_startup_mode(self):
        startup = encode({"event": "ohmyrasp-java11-agent-start", "startup_mode": "block"})
        n = len(self.event)
        log = startup + self.event * 2
        rows = f"before\tblock\t{len(startup) + n}\nitem\tallow\t{len(startup) + n}\nafter\tblock\t{len(log)}\n"
        self.assertFalse(reads.parse("11", ["item"], rows, log, attached=True))
        with self.assertRaisesRegex(ValueError, "startup"):
            reads.parse("11", ["item"], rows, log.replace(b"java11", b"java17"), attached=True)
        with self.assertRaisesRegex(ValueError, "startup"):
            reads.parse("11", ["item"], rows, log.replace(b"block", b"other"), attached=True)

    def test_missing_control_duplicate_row_or_unassigned_log_is_an_error(self):
        n = len(self.event)
        rows = f"before\tblock\t{n}\nitem\tallow\t{n}\nafter\tblock\t{2 * n}\n"
        self.assertFalse(reads.parse("11", ["item"], rows, self.event * 2))
        for bad in (
            rows.replace("block", "allow", 1),
            rows.replace("item", "other"),
            rows + rows,
            rows.split("after")[0],
            rows.replace(f"allow\t{n}", "allow\t0"),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                reads.parse("11", ["item"], bad, self.event * 2)
        with self.assertRaises(ValueError):
            reads.parse("11", ["item"], rows, self.event * 3)
        with self.assertRaises(ValueError):
            reads.parse("8", ["item"], rows, self.event * 2)
        with self.assertRaises(ValueError):
            reads.parse("primary", ["item"], rows, self.event * 2)

    def test_new_log_or_block_fails_without_changing_the_policy_or_behavior_claim(self):
        n = len(self.event)
        for action in ("log", "block"):
            detection = encode({"algorithm": "java11_file_sensitive_read", "action": action, "path": "private"})
            observed = "block" if action == "block" else "allow"
            output = f"before\tblock\t{n}\nitem\t{observed}\t{n + len(detection)}\nafter\tblock\t{2 * n + len(detection)}"
            failures = reads.parse("11", ["item"], output, self.event + detection + self.event)
            self.assertEqual({"item": {"action": observed, "events": 1}}, failures)
            row = {
                "comparisons": 0,
                "rules": [],
                "changed_pairs": [],
                "behavior": "unverified",
                "replay_status": "no-input",
                "archive_read_hook": {
                    "rule": "java11_file_sensitive_read",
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
