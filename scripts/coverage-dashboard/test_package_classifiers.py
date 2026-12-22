"""Public fixtures for selection, redaction and the backport/JDK compatibility matrix."""
from copy import deepcopy
import json
import tomllib
import unittest
from unittest.mock import patch

from cohort_audit import digest, encode
import package_classifiers as checks


class PackagedClassifierTests(unittest.TestCase):
    def setUp(self):
        self.case = "advisory/report"
        self.rows = []
        inputs = {}
        for name, expected in (("/reports/quarterly.csv", "-"), ("/reports/quarterly", "fixture")):
            row = ["8", "read", name]
            key = digest(encode(row))
            inputs[key] = row + [expected]
            self.rows.append([key, "report_rule", "control" if expected == "-" else "archived-event", "b"*64, 1])
        self.pack = dict(schema=1, cases={self.case: {}, "advisory/setup": {}, "app/service": {}},
                         detectors=dict(schema=1, inputs=inputs,
                                        cases={self.case: {"checks": self.rows},
                                               "advisory/setup": {"checks": []},
                                               "app/service": {"checks": deepcopy(self.rows)}},
                                        unassigned={"checks": deepcopy(self.rows)}))

    def test_excludes_unassigned_and_missing_records(self):
        selected, groups = checks.select(self.pack)
        self.assertEqual({self.case}, set(selected))
        self.assertEqual(2, len(groups["8"]))
        self.assertNotIn("quarterly", json.dumps(selected))
        self.assertNotIn("quarterly", checks.records(groups["8"]))

    def test_set_rejects_missing_controls_and_different_labels(self):
        self.rows[0][1] = "other"
        with self.assertRaises(ValueError):
            checks.select(self.pack)
        self.rows.pop(0)
        with self.assertRaises(ValueError):
            checks.select(self.pack)

    def test_input_identity_and_source_roles(self):
        for column, value in [(2, "archived-event"), (3, "unbound"), (4, 0), (4, True)]:
            with self.subTest(column=column, value=value):
                change = deepcopy(self.pack)
                change["detectors"]["cases"][self.case]["checks"][0][column] = value
                with self.assertRaises(ValueError):
                    checks.select(change)
        self.pack["detectors"]["inputs"][self.rows[0][0]][2] += "changed"
        with self.assertRaises(ValueError):
            checks.select(self.pack)

    def test_require_private_source_even_if_text_is_present(self):
        row = ["8", "script-text", "report.total"]
        key = digest(encode(row))
        self.pack["detectors"]["inputs"][key] = row + ["-"]
        self.rows[0][0] = key
        with patch.object(checks.detector_operands, "resolve", return_value={}):
            with self.assertRaisesRegex(ValueError, "provenance"):
                checks.select(self.pack)

    def test_missing_duplicate_or_foreign_output(self):
        header = "runtime\t1.8.0_test"
        self.assertEqual({"a": "-"}, checks.observed([header, "a\t-"], {"a": None}, "8")[1])
        for output in ([header], [header, "b\t-"], [header, "a\t-", "a\t-"], ["runtime\t11.0.1", "a\t-"]):
            with self.subTest(output=output), self.assertRaises(ValueError):
                checks.observed(output, {"a": None}, "8")

    def test_java17_on_java21_uses_only_the_line_jar(self):
        registry = tomllib.loads(checks.LINES.read_text())
        packages = checks.package_tracks(registry["line"], "ohmyrasp-agent-all.jar")
        jobs = checks.jobs(registry, {"8", "11", "17"}, packages)
        self.assertEqual(7, len(jobs))
        self.assertEqual([("17", "21", "ohmyrasp-agent-java17.jar")], [j for j in jobs if j[1] == "21"])
        with self.assertRaises(ValueError):
            checks.jobs(registry, {"8"}, {})
        with self.assertRaises(ValueError):
            checks.jobs(registry, {"25"}, packages)
