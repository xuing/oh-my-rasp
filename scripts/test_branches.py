"""Tests for scripts/branches.py. Run: python3 -m unittest discover -s scripts -p 'test_branches.py'"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import branches  # noqa: E402


def pull(head, commit, state="closed"):
    return {"head": head, "commit": commit, "state": state}


class BranchesTest(unittest.TestCase):
    def test_the_branches_of_2026_12_29(self):
        """Some of the 27 that stood there, and the one that a workflow merged and left on the next day."""
        there = {"main": "a", "integrate/shield": "ca28aae4", "fix/address-fields": "08372d18", "dependabot/go_modules/api/go-compatible-d27de65359": "166c98c8",
                 "fix/docker-did-not-start": "1a646e50", "feat/decision-accuracy": "10fd06df"}
        pulls = [pull("integrate/shield", "ca28aae4"), pull("fix/address-fields", "08372d18"), pull("dependabot/go_modules/api/go-compatible-d27de65359", "166c98c8"), pull("fix/docker-did-not-start", "1a646e50", "open")]
        self.assertEqual((["dependabot/go_modules/api/go-compatible-d27de65359", "fix/address-fields", "integrate/shield"], ["feat/decision-accuracy"]), branches.judge(there, pulls, "main"))

    def test_what_was_pushed_after_the_merge_is_not_over(self):
        self.assertEqual(([], ["a"]), branches.judge({"a": "new"}, [pull("a", "old")], "main"))

    def test_a_second_pull_request_keeps_the_branch(self):
        self.assertEqual(([], []), branches.judge({"a": "1"}, [pull("a", "1"), pull("a", "1", "open")], "main"))

    def test_the_default_branch_stays_whatever_came_from_it(self):
        self.assertEqual(([], []), branches.judge({"main": "1"}, [pull("main", "1")], "main"))


if __name__ == "__main__":
    unittest.main()
