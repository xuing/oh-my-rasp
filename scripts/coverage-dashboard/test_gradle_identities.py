from collections import Counter
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from gradle_identities import attach, comparison, leaves


def arm(*records):
    return Counter(("task", "Example", name, display, outcome) for name, display, outcome in records)


def views(records):
    result = Counter()
    for (task, cls, name, display, outcome), count in records.items():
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

    def test_disconnected_native_subtree_cannot_disappear_from_the_counts(self):
        raw = "STORE\t/stores/0\n1\tnull\tSUCCESS\tQw==\tYQ==\tYQ==\n2\t3\tSUCCESS\tQw==\tYg==\tYg==\n"
        with self.assertRaisesRegex(ValueError, "Disconnected"):
            leaves(raw, {"/stores/0": ("baseline", "task")})
