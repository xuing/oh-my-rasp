from collections import Counter
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from gradle_identities import TASK, attach, comparison, leaves, writer_libraries


def arm(*records):
    return Counter(("task", "Example", name, (), display, outcome) for name, display, outcome in records)


def views(records):
    result = Counter()
    for (task, cls, name, ancestors, display, outcome), count in records.items():
        result[task, cls, display, outcome] += count
    return result


class GradleIdentityTest(unittest.TestCase):
    def compare(self, before, after):
        records = {"baseline": before, "block": after}
        return comparison({k: views(v) for k, v in records.items()}, records)

    def test_unique_passing_display_can_change_with_the_same_native_iteration(self):
        a = arm(("reports()[1]", "first", "SUCCESS"))
        b = arm(("reports()[1]", "second", "SUCCESS"))
        row = self.compare(a, b)
        self.assertEqual("different-display-labels", row["status"])
        self.assertEqual(1, row["matching_native_occurrences"])
        self.assertEqual("reports()[1]", row["changed_labels"][0]["native_name"])

    def test_identical_xml_does_not_hide_changed_native_identity_or_execution(self):
        a = arm(("first", "report", "SUCCESS"))
        b = arm(("other", "report", "SUCCESS"))
        self.assertEqual("different-native-outcomes", self.compare(a, b)["status"])
        self.assertEqual("different-native-outcomes", self.compare(a, arm(("first", "report", "FAILURE")))["status"])

    def test_changed_parent_factory_cannot_match_even_if_the_leaf_and_xml_are_identical(self):
        a = Counter({("task", "Example", "one", (("Example", "factoryA", "SUCCESS"),), "report", "SUCCESS"): 1})
        b = Counter({("task", "Example", "one", (("Example", "factoryB", "SUCCESS"),), "report", "SUCCESS"): 1})
        self.assertEqual("different-native-outcomes", self.compare(a, b)["status"])

    def test_failed_parent_prevents_a_passing_leaf_from_certifying_display_changes(self):
        def record(display):
            return Counter({("task", "Example", "one", (("Example", "factory", "FAILURE"),), display, "SUCCESS"): 1})
        result = self.compare(record("old"), record("new"))
        self.assertEqual("failed-native-container", result["status"])
        self.assertEqual({"baseline": 1, "block": 1}, result["leaves_with_nonpassing_ancestors"])

    def test_ambiguous_duplicate_and_nonpassing_labels_stay_unresolved(self):
        a = arm(("first", "shared", "SUCCESS"), ("second", "shared", "SUCCESS"))
        b = arm(("first", "first display", "SUCCESS"), ("second", "shared", "SUCCESS"))
        self.assertEqual("ambiguous-or-nonpassing-display", self.compare(a, b)["status"])
        for verdict in ("SKIPPED", "FAILURE"):
            self.assertEqual("ambiguous-or-nonpassing-display",
                             self.compare(arm(("one", "a", verdict)), arm(("one", "b", verdict)))["status"])
        a = arm(("one", "a", "SUCCESS"), ("one", "b", "SUCCESS"))
        b = arm(("one", "a", "SUCCESS"), ("one", "c", "SUCCESS"))
        self.assertEqual("ambiguous-or-nonpassing-display", self.compare(a, b)["status"])

    def test_writer_evidence_uses_hashed_libraries_and_distinguishes_cached_tasks(self):
        record = {"sha256": "c"*64}
        inventory = {"entries": {"/gradle/lib/gradle-daemon-main-9.1.jar": record,
                                 "/other/gradle-daemon-main-8.1.jar": {"status": "unresolved"}},
                     "open_archives": {"/gradle/lib/plugins/gradle-testing-base-9.1.jar": record}}
        self.assertEqual((["9.1"], ["c"*64]), writer_libraries(inventory))
        self.assertIsNone(TASK.fullmatch("> Task :test\n")[2])
        self.assertEqual("FROM-CACHE", TASK.fullmatch("> Task :test FROM-CACHE\n")[2])
        self.assertIsNone(TASK.fullmatch("test stdout: > Task :test"))

    def test_missing_xml_occurrence_cannot_be_reconciled(self):
        x = arm(("first", "report", "SUCCESS"))
        result = comparison({"baseline": Counter(), "block": views(x)}, {"baseline": x, "block": x})
        self.assertEqual(("unlinked-xml", "baseline"), (result["status"], result["arm"]))

    def test_attachment_requires_the_measured_pair_and_its_exact_phase_hashes(self):
        phases = {"baseline": "a"*64, "block": "b"*64}
        sample = dict(paired=True, run="original", tests=1, phase_sha256=phases)
        pack = dict(schema=1, reference_sha256="c"*64, cases={"app/example": sample})
        raw = json.dumps(pack).encode()
        proof = dict(app="example", run="other", candidate_sha256="c"*64,
                     arms={a: {"phase_sha256": h} for a, h in phases.items()}, occurrences={"block": 1})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / (hashlib.sha256(raw).hexdigest() + ".json")
            path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "original run"):
                attach(path, proof)
            proof["run"] = "original"
            proof["arms"]["block"]["phase_sha256"] = "d"*64
            with self.assertRaisesRegex(ValueError, "does not bind"):
                attach(path, proof)
            proof["arms"]["block"]["phase_sha256"] = phases["block"]
            saved = attach(path, dict(proof, seconds=1.2))
            self.assertEqual(saved, attach(saved, dict(proof, seconds=3.4)))

    def test_reader_preserves_parents_but_does_not_compare_allocated_node_ids(self):
        text = ("STORE\t/stores/0\n19\tnull\tSUCCESS\t-\tcm9vdA==\tcm9vdA==\n"
                "27\t19\tSUCCESS\tQw==\tZmFjdG9yeQ==\tZmFjdG9yeQ==\n"
                "43\t27\tSUCCESS\tQw==\tYQ==\tYQ==\n")
        row = leaves(text, {"/stores/0": ("baseline", "task")})["baseline"]
        expected = ("task", "C", "a", (("", "root", "SUCCESS"), ("C", "factory", "SUCCESS")), "a", "SUCCESS")
        self.assertEqual({expected: 1}, row)

    def test_disconnected_native_subtree_cannot_disappear_from_the_counts(self):
        raw = "STORE\t/stores/0\n1\tnull\tSUCCESS\tQw==\tYQ==\tYQ==\n2\t3\tSUCCESS\tQw==\tYg==\tYg==\n"
        with self.assertRaisesRegex(ValueError, "Disconnected"):
            leaves(raw, {"/stores/0": ("baseline", "task")})
