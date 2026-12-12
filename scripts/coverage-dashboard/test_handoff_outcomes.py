"""Historical test IDs stay private and require matching original and current evidence."""

import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from coverage_data import stamp
from handoff_outcomes import Handoff


def put(path, value):
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


class HandoffTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.archive = self.root / "evidence"
        jar = b"candidate"
        self.sha = hashlib.sha256(jar).hexdigest()
        candidate = self.archive / "candidates" / ("sha256-" + self.sha)
        put(candidate / "ohmyrasp-agent-all.jar", jar)
        checks = candidate / "checks"
        self.case = (
            "org.apache.cxf.transport.servlet.ServletControllerTest#PRIVATE_PARAMETER"
        )
        statuses = {"baseline": "passed", "block": "failed"}
        suite = {}
        self.local = (
            self.root
            / "operations/cxf-servlet-controller/runs"
            / ("sha256-" + self.sha)
            / "sample"
        )
        curr = {}
        tarpath = (
            self.root
            / "history/2026-12-07_08-devin-handoff/corpus-logs-1208-0046.tar.zst"
        )
        tarpath.parent.mkdir(parents=True)
        with tarfile.open(tarpath, "w") as archive:
            for arm, outcome in statuses.items():
                data = json.dumps(
                    {self.case: outcome, "PRIVATE_OTHER": "passed"}
                ).encode()
                entry = tarfile.TarInfo(f"logs/corpus/cxf/{arm}/tests.json")
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
                suite[arm] = {"statuses_sha256": hashlib.sha256(data).hexdigest()}
                curr[arm] = {
                    "starts": int(arm == "block"),
                    "finished": ["PRIVATE_PARAMETER", "PRIVATE_CONTROL"],
                    "failed": ["PRIVATE_PARAMETER"] if arm == "block" else [],
                    "sha256": {
                        arm + ".log": put(self.local / (arm + ".log"), b"PRIVATE_LOG")
                    },
                }
        roster = "a" * 64
        ledger = {
            "candidate_sha256": self.sha,
            "cohort_source_sha256": roster,
            "applications": {"cxf": {"verdict": "not-run"}},
        }
        self.ledger = checks / "application-set.json"
        ledger_sha = put(self.ledger, ledger)
        history = {
            "candidate_sha256": self.sha,
            "ledger_sha256": ledger_sha,
            "original_cohort_sha256": roster,
            "handoff_archive_sha256": hashlib.sha256(tarpath.read_bytes()).hexdigest(),
            "applications": {
                "cxf": {"handoff": suite, "handoff_passed_to_failed": {self.case: {}}}
            },
        }
        self.path = checks / "historical-application-outcomes/handoff-failed-tests.json"
        source = put(self.path.with_name("handoff-applications.json"), history)
        local = self.local / "report.json"
        report_sha = put(local, {"candidate_sha256": self.sha, "arms": curr})
        self.record = {
            "candidate_sha256": self.sha,
            "handoff_comparison_sha256": source,
            "cxf": {"report": str(local.relative_to(self.root)), "sha256": report_sha},
            "cases": [
                {
                    "app": "cxf",
                    "case": self.case,
                    "scope": "upstream-test-class",
                    "current": "still-different",
                    "candidate_outcomes": ["passed", "failed"],
                    "evidence": report_sha,
                }
            ],
            "counts": [
                {
                    "scope": "upstream-test-class",
                    "status": "still-different",
                    "cases": 1,
                }
            ],
        }
        put(self.path, self.record)
        self.reader = Handoff()

    def collect(self):
        return self.reader.collect([self.path], self.archive, stamp)

    def test_class_fixture_and_historical_ledger_are_distinct(self):
        first, invalid = self.collect()
        self.assertEqual(invalid, 0)
        self.assertEqual(
            first[self.sha]["cxf"],
            {"total": 1, "localDifferent": 1, "localClassCases": 2},
        )
        self.assertNotIn("PRIVATE", json.dumps(first))
        self.assertNotIn(str(self.root), json.dumps(first))
        self.assertEqual(self.collect(), (first, 0))
        raw = self.ledger.read_bytes()
        put(
            self.ledger.parent
            / "cohort-history"
            / ("application-set-" + hashlib.sha256(raw).hexdigest() + ".json"),
            raw,
        )
        put(self.ledger, {"current": "new version"})
        self.assertEqual(self.collect(), (first, 0))
        put(self.local / "block.log", b"changed")
        self.assertEqual(self.collect(), ({}, 1))

    def test_conflicting_claim_or_wrong_candidate_is_not_projected(self):
        self.record["cases"][0]["candidate_outcomes"] = ["passed", "passed"]
        put(self.path, self.record)
        self.assertEqual(self.collect(), ({}, 1))
        self.record["candidate_sha256"] = "f" * 64
        put(self.path, self.record)
        self.assertEqual(self.collect(), ({}, 1))

    def test_shared_jetty_inputs_cannot_substitute_another_builds_result(self):
        original = "a" * 64
        owner = hashlib.sha256(b"fixture owner").hexdigest()
        base = self.archive / "candidates" / ("sha256-" + owner)
        put(base / "ohmyrasp-agent-all.jar", b"fixture owner")
        folder = base / "checks/jetty-fixture-writes/forced-servlet"
        pack = hashlib.sha256(b"inputs").hexdigest()
        put(folder / (pack + ".json"), b"inputs")
        case = "org.eclipse.jetty.ee10.webapp.ForcedServletTest#privateFixture"
        previous = {}
        history = self.path.with_name("handoff-applications.json")
        doc = json.loads(history.read_bytes())
        tarpath = self.root / "history/2026-12-07_08-devin-handoff/corpus-logs-1208-0046.tar.zst"
        with tarfile.open(tarpath, "w") as archive:
            for arm, outcome in (("baseline", "passed"), ("block", "failed")):
                body = json.dumps({case: outcome}).encode()
                item = tarfile.TarInfo(f"logs/corpus/jetty/{arm}/tests.json")
                item.size = len(body)
                archive.addfile(item, io.BytesIO(body))
                previous[arm] = {"statuses_sha256": hashlib.sha256(body).hexdigest()}
        previous["block"]["agent_sha256"] = original
        doc.update(applications={"jetty": {"handoff": previous, "handoff_passed_to_failed": {case: {}}}},
                   handoff_archive_sha256=hashlib.sha256(tarpath.read_bytes()).hexdigest())
        ledger = json.loads(self.ledger.read_bytes())
        ledger["applications"] = {"jetty": {"verdict": "not-run"}}
        doc["ledger_sha256"] = put(self.ledger, ledger)
        source = put(history, doc)
        records = {}
        for agent in (original, self.sha, owner):
            path = folder / "runs" / agent / "trial" / "report.json"
            arms = {}
            for arm in ("baseline", "block"):
                success = agent != original or arm == "baseline"
                arms[arm] = dict(starts=int(arm == "block"), outcomes={
                    "privateFixture": "SUCCESSFUL" if success else "FAILED"},
                    sha256={arm + ".log": put(path.with_name(arm + ".log"), b"measure")})
            receipt = dict(candidate_sha256=agent, arms=arms, pack_sha256=pack, image="same")
            records[agent] = dict(report=str(path.relative_to(self.root)), sha256=put(path, receipt))
        trial = dict(app="jetty", case=case, current="both-pass", scope="upstream-test-class",
                     candidate_outcomes=["SUCCESSFUL", "SUCCESSFUL"], evidence=records[self.sha]["sha256"])
        claim = dict(handoff_comparison_sha256=source, candidate_sha256=self.sha, jetty_input_pack_sha256=pack,
                     jetty_fixture_owner_sha256=owner, jetty_controls=records, cases=[trial],
                     counts=[dict(scope="upstream-test-class", status="both-pass", cases=1)])
        put(self.path, claim)
        self.assertEqual(self.collect(), ({self.sha: {
            "jetty": {"total": 1, "localPass": 1, "localClassCases": 1}}}, 0))
        put(self.path, dict(claim, jetty_fixture_owner_sha256="../../invalid"))
        self.assertEqual(self.collect(), ({}, 1))
        put(self.path, dict(claim, jetty_controls=records | {self.sha: records[owner]}))
        self.assertEqual(self.collect(), ({}, 1))
        put(self.path, claim)
        put(base / "ohmyrasp-agent-all.jar", b"wrong")
        self.assertEqual(self.collect(), ({}, 1))
