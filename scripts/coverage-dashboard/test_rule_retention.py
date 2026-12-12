"""A source case, a CI suite pass and a final-decision check have different scopes."""

import hashlib
import io
import json
import tarfile
from pathlib import Path
import subprocess
import tempfile
import unittest

from coverage_data import stamp
from handoff_outcomes import Handoff
from rule_retention import CASES, inventory, load, sha


def put(path, value):
    data = value if isinstance(value, bytes) else json.dumps(value).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha(data)


class RetentionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        project = Path(tmp.name)
        repo = project / "repo"
        repo.mkdir()
        self.archive = project / "evidence"
        self.src = repo / CASES / "safe.toml"
        old = b'[[case]]\nname="SECRET-missing"\nkind="ordinary"\n'
        current = b'[[case]]\nname="SECRET-restored"\nkind="ordinary"\n'

        def git(*args):
            return (
                subprocess.check_output(
                    [
                        "git",
                        "-C",
                        str(repo),
                        "-c",
                        "user.name=fixture",
                        "-c",
                        "user.email=fixture@localhost",
                        *args,
                    ],
                    stderr=subprocess.DEVNULL,
                )
                .decode()
                .strip()
            )

        git("init", "-q")
        put(self.src, b"")
        jar = "ohmyrasp-agent-all.jar"
        put(
            repo / "java-agent/probes/lines.toml",
            f'[[line]]\nid="sample"\njar="{jar}"\nno_universal=true\n'.encode(),
        )
        src_hash = {}
        for f, k in (
            (".github/workflows/agent.yml", "workflow_sha256"),
            ("java-agent/probes/rule-cases/probe.toml", "probe_registry_sha256"),
            ("java-agent/probes/rule-cases/check.py", "probe_checker_sha256"),
        ):
            src_hash[k] = put(repo / f, b"# inert")
        git("add", ".")
        git("commit", "-qm", "base")
        base = git("rev-parse", "HEAD")
        put(self.src, old + current)
        patch = git("diff", "--", str(CASES)).encode() + b"\n"
        mem = io.BytesIO()
        with tarfile.open(fileobj=mem, mode="w"):
            pass
        put(self.src, current)
        git("add", ".")
        git("commit", "-qm", "restore")
        head = git("rev-parse", "HEAD")
        self.agent = sha(b"ordinary jar")
        candidate = self.archive / "candidates" / ("sha256-" + self.agent)
        put(candidate / jar, b"ordinary jar")
        put(candidate / "build.json", {"package_sha256": {jar: self.agent}})
        self.dir = candidate / "checks/handoff-rule-cases"
        orig = inventory({"safe.toml": old + current})
        missing = ["safe/SECRET-missing"]
        history = project / "history/2026-12-07_08-devin-handoff"
        cat = dict(
            reference_revision=base,
            head=head,
            clean_definitions=0,
            handoff_definitions=2,
            candidate_definitions=1,
            patch_sha256=put(history / "worktree-1208-0046.diff", patch),
            untracked_archive_sha256=put(
                history / "worktree-untracked-1208-0046.tar.zst", mem.getvalue()
            ),
            handoff_inventory={k: {"definition_sha256": v} for k, v in orig.items()},
            clean_to_handoff=dict(
                identical=0, changed={}, missing=[], added=sorted(orig)
            ),
            handoff_to_candidate=dict(
                identical=1, changed={}, missing=missing, added=[]
            ),
        )
        catsha = put(self.dir / ("catalogue-" + head[:12] + ".json"), cat)
        proof = {
            "run": 122,
            "ci_commit": head,
            "packages": {
                jar: {"local": self.agent, "hosted": self.agent, "identical": True}
            },
        }
        self.proof_path = candidate / "checks/ci-distribution/verified-packages.json"
        ci = dict(
            ci_run=122,
            ci_commit=head,
            artifact_proof_sha256=put(self.proof_path, proof),
            **src_hash,
            definitions_at_ci_commit=1,
            identical_to_handoff=1,
            missing_from_ci_checkout=missing,
            runtime_receipts={
                "sample": {
                    "hosted_log_sha256": "a" * 64,
                    "packages": [
                        dict(package=jar, sha256=self.agent, suite_outcome="success")
                    ],
                }
            },
        )
        put(self.dir / "hosted-rule-cases-122.json", ci)
        pack = {
            "cases": {missing[0]: {"observations": ["opaque"]}},
            "reference_sha256": "e" * 64,
        }
        raw = json.dumps(pack).encode()
        digest = put(self.dir / "decision-only" / (sha(raw) + ".json"), raw)
        self.policy = self.dir / "decision-only/verification.json"
        decision = dict(
            source_catalogue_sha256=catsha,
            reference_pack_sha256=digest,
            declarations={missing[0]: ["opaque"]},
            native=dict(
                pack_sha256=digest,
                candidate_sha256=self.agent,
                reference_sha256="e" * 64,
                cases=1,
                affected_cases=[],
                cases_with_unknown_rules=[],
                cases_without_inputs=[],
                results=[
                    {
                        "package": jar,
                        "line": "sample",
                        "sha256": self.agent,
                        "changes": {},
                        "comparisons": 1,
                    }
                ],
            ),
        )
        put(self.policy, decision)
        self.reader = Handoff(
            lambda folder, archive, track: load(
                folder, archive, track, repo, {"safe": "safe"}
            )
        )

    def view(self):
        return self.reader.collect([self.dir], self.archive, stamp)

    def test_ci_and_policy_success_do_not_restore_missing_source(self):
        views, bad = self.view()
        self.assertEqual(bad, 0)
        self.assertEqual(
            views[self.agent]["rules"]["safe"],
            dict(total=2, identical=1, missing=1, restored=1, decisionOnly=1),
        )
        self.assertNotIn("SECRET", json.dumps(views))
        self.assertNotIn(str(self.dir), json.dumps(views))
        put(self.policy, {"source_catalogue_sha256": "a" * 64})
        self.assertEqual(
            self.view()[0][self.agent]["rules"]["safe"],
            dict(total=2, identical=1, missing=1, restored=1),
        )
        put(self.src, b"# source changed")
        self.assertEqual(self.view(), ({}, 1))

    def test_hosted_artifacts_must_bind_selected_jar(self):
        self.assertEqual(self.view()[1], 0)
        put(self.proof_path, {"packages": {}})
        self.assertEqual(self.view(), ({}, 1))
