import importlib.util
import os
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("merger", Path(__file__).with_name("merge-dependabot.py"))
merger = importlib.util.module_from_spec(spec)
with patch.dict(os.environ, GH_REPO="example/test"):
    spec.loader.exec_module(merger)


class MergeTest(unittest.TestCase):
    def setUp(self):
        self.pr = {"number": 7, "user": {"id": 49699333, "login": "dependabot[bot]"}, "draft": False,
                   "head": {"repo": {"full_name": merger.REPO}, "ref": "dependabot/gradle/library", "sha": "head"}}
        self.check = {"__typename": "CheckRun", "name": merger.CHECK, "conclusion": "SUCCESS"}
        self.state = {"baseRefName": "main", "headRefOid": "head", "isDraft": False, "mergeStateStatus": "CLEAN", "reviewDecision": "", "statusCheckRollup": [self.check]}
        self.rule = {"type": "required_status_checks", "parameters": {"strict_required_status_checks_policy": True,
                     "required_status_checks": [{"context": merger.CHECK, "integration_id": merger.ACTIONS_APP}]}}
        self.behind = 0

    def reconcile(self):
        def read_api(path, *args):
            return {"rules/branches/main": [self.rule], "git/ref/heads/main": {"object": {"sha": "base"}},
                    "compare/base...head": {"behind_by": self.behind}, "pulls/7/merge": {"merged": True, "sha": "result"}}[path]
        def cli(*args):
            if args[0] == "api": return merger.json.dumps([[self.pr]])
            if args[0] == "pr": return merger.json.dumps(self.state)
            return ""
        self.api = Mock(side_effect=read_api)
        self.gh = Mock(side_effect=cli)
        with patch.object(merger, "api", self.api), patch.object(merger, "gh", self.gh), patch.object(merger, "rebase") as self.rebase:
            merger.main()

    def test_merges_exact_sha_and_dispatches_main(self):
        self.reconcile()
        self.api.assert_called_with("pulls/7/merge", "-X", "PUT", "-f", "sha=head", "-f", "merge_method=merge")
        self.gh.assert_called_with("workflow", "run", "pr-compatibility.yml", "--repo", merger.REPO, "--ref", "main")

    def test_missing_required_rule_fails_closed(self):
        self.rule["parameters"]["strict_required_status_checks_policy"] = False
        with self.assertRaises(SystemExit):
            self.reconcile()

    def test_stale_head_rebases_without_merging(self):
        self.behind = 1
        self.reconcile()
        self.rebase.assert_called_once_with(7, "base")
        self.assertFalse(any(c.args[0].endswith("/merge") for c in self.api.call_args_list))

    def test_no_merge_for_missing_failed_or_running_checks(self):
        for checks in ([], [dict(self.check, conclusion="FAILURE")], [self.check, {"__typename": "CheckRun", "conclusion": ""}]):
            self.state["statusCheckRollup"] = checks
            self.reconcile()
            self.assertFalse(any(c.args[0].endswith("/merge") for c in self.api.call_args_list))

    def test_fork_and_changed_head_are_ignored(self):
        self.pr["head"]["repo"]["full_name"] = "another/repo"
        self.reconcile()
        self.assertFalse(any(c.args[0].endswith("/merge") for c in self.api.call_args_list))
        self.pr["head"]["repo"]["full_name"] = merger.REPO
        self.state["headRefOid"] = "new"
        self.reconcile()
        self.assertFalse(any(c.args[0].endswith("/merge") for c in self.api.call_args_list))
