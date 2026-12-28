"""Tests for the offline mutation report comparison."""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from compare_mutations import compare, read_reports


class CompareMutationsTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.reference = self.report("reference", "one\npart\ttest()\t\ntwo\t\t\n")
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def report(self, name, content):
        path = self.work / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_share_order_and_first_evidence_may_change(self):
        first = self.report("first", "two\t\t\n")
        second = self.report("second", "one\npart\t\ta line\n")
        self.assertTrue(compare(self.reference, [first, second]))
        self.assertEqual({"one\npart", "two"}, read_reports([first, second]).keys())

    def test_equal_counts_cannot_hide_a_changed_outcome_or_a_missing_mutation(self):
        self.assertFalse(compare(self.reference, [self.report("swapped", "one\npart\t\t\ntwo\ttest()\t\n")]))
        self.assertFalse(compare(self.reference, [self.report("wrong", "one\npart\ttest()\t\nthree\t\t\n")]))
        self.assertFalse(compare(self.reference, [self.report("missing", "two\t\t\n")]))

    def test_repeated_empty_or_partial_reports_are_errors(self):
        with self.assertRaises(ValueError):
            read_reports([self.reference, self.reference])
        for content in ("", "name", "name\t\t", "name\ttest\n", "name\t\t\nnext\n", "name\t\t\t\n"):
            with self.subTest(content=content), self.assertRaises(ValueError):
                read_reports([self.report("partial", content)])
