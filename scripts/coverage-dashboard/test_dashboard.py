"""Evidence boundaries and atomic refresh for the local dashboard."""

import hashlib
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from coverage_data import DashboardData, case_evidence, scenario_catalogue, script_id
from server import ROOT, Snapshots, ThreadingHTTPServer, handler

CANDIDATE = "1" * 64
OTHER = "2" * 64
RUN = "20261211T012345Z-abcdef123456"


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_shared_rows_and_unbound_history(self):
        directory = self.root / "java-agent/acceptance/vulhub/sample"
        directory.mkdir(parents=True)
        (directory / "java11.sh").write_text("# CVE-2020-1000 CVE-2020-2000\n# alias_a rule_b\n")
        (directory / "java7-legacy.sh").write_text("# CVE-2020-1000\n")
        targets, groups, scripts = scenario_catalogue(self.root, {"alias_a": "rule_a", "rule_b": "rule_b"})
        group = targets["CVE-2020-2000"]["groups"][0]
        self.assertEqual(groups[group]["ids"], ["CVE-2020-1000", "CVE-2020-2000"])
        self.assertEqual(groups[group]["rules"], ["rule_a", "rule_b"])
        self.assertNotIn("rules", targets["CVE-2020-1000"])
        path = self.root / "summary.json"
        write(
            path,
            {
                "meta": {"run_id": "20261211T012345Z", "git_head": CANDIDATE},
                "results": [
                    {
                        "script": "sample/java11.sh",
                        "status": "passed",
                        "fingerprint": CANDIDATE,
                        "log_file": "/private/SECRET",
                        "error": "SECRET",
                    },
                    {
                        "script": "sample/java11.sh",
                        "agent_sha256": OTHER,
                        "status": "failed",
                    },
                ],
            },
        )
        inventory = {
            "scripts": {
                "vulhub/sample/java11.sh": {
                    "retained_event_files": ["internal/SECRET"]
                },
                "vulhub/sample/java7-legacy.sh": {
                    "retained_event_files": ["internal/SECRET"]
                },
            },
            "historical_logs": {
                "internal/SECRET": {
                    "decisions": [
                        {
                            "algorithm": "alias_a",
                            "action": "block",
                            "count": 2,
                            "payload": "SECRET",
                        }
                    ]
                }
            },
        }
        cases, errors = case_evidence(
            scripts, [path, path], inventory, {"alias_a": "rule_a"}
        )
        self.assertEqual(errors, 0)
        case = cases[script_id("sample/java11.sh")]
        self.assertNotIn(CANDIDATE, case["receipts"])
        self.assertEqual(case["receipts"]["historical"]["counts"], {"passed": 1})
        self.assertEqual(case["receipts"][OTHER]["last"], ["failed"])
        self.assertTrue(case["observations"][0]["shared"])
        self.assertTrue(cases[script_id("sample/java7-legacy.sh")]["boundary"])
        self.assertNotIn("SECRET", json.dumps(cases))

    def test_completed_pair_in_incomplete_batch_tracks_report_provenance_and_history(
        self,
    ):
        archive = self.root / "archive"
        base = archive / "jvm-evidence"
        audit = archive / "candidate/checks/application-set.json"
        older = "20261210T012345Z-abcdef123456"
        workload = (ROOT / "java-agent/acceptance/corpus/apps.toml").read_bytes()
        sha = lambda data: hashlib.sha256(data).hexdigest()
        pair = ("openmrs/baseline", "openmrs/block")
        for run_id in (older, RUN):
            run = base / run_id
            run.mkdir(parents=True)
            (run / "apps.toml").write_bytes(workload)
            phases = {}
            for name in pair:
                arm = run / name
                write(
                    arm / "summary.json",
                    {
                        "tests": {"total": 5, "failed": 0},
                        "agent": {
                            "starts": {"java8": 1} if name.endswith("block") else {}
                        },
                        "detections": [],
                    },
                )
                files = {"summary.json": sha((arm / "summary.json").read_bytes())}
                if name.endswith("block"):
                    (arm / "events.jsonl").write_bytes(b"")
                    files["events.jsonl"] = sha(b"")
                write(arm / "files.json", files)
                phases[name] = {
                    "summary_present": True,
                    "files_sha256": sha((arm / "files.json").read_bytes()),
                }
            manifest = {
                "agent_sha256": CANDIDATE,
                "apps_sha256": sha(workload),
                "selected_apps": ["openmrs", "dropwizard"],
                "selected_arms": ["baseline", "block"],
                "state": "complete" if run_id == older else "collecting",
                "phases": phases,
            }
            write(run / "run.json", manifest)
        write(
            audit,
            {
                "candidate_sha256": CANDIDATE,
                "applications": {
                    "openmrs": {
                        "run": RUN,
                        "verdict": "incomplete",
                        "raw_junit_both": True,
                    },
                    "dropwizard": {"run": RUN, "verdict": "incomplete"},
                },
            },
        )
        source = DashboardData(ROOT, archive, [], None)
        source.corpus.compare = lambda *_: {
            "agent_sha256": CANDIDATE,
            "verdict": "different-outcomes",
        }
        store = Snapshots(source, self.root / "page.html")

        def rows():
            store.refresh()
            return json.loads(store.snapshot[1])["builds"][CANDIDATE]

        data = rows()
        first, previous = data["openmrs"]
        self.assertEqual(
            (first["state"], first["verdict"], first["source"], first["offline"]),
            ("collecting", "different-outcomes", "comparison", None),
        )
        self.assertEqual((previous["run"], previous["state"]), (older, "complete"))
        self.assertEqual(
            (data["dropwizard"][0]["baseline"], data["dropwizard"][0]["verdict"]),
            (None, "incomplete"),
        )

        # The run-named report arrives separately, while the aggregate still says incomplete.
        report = {
            "agent_sha256": CANDIDATE,
            "missing_phases": ["dropwizard/block"],
            "comparisons": [
                {
                    "app": "openmrs",
                    "arm": "block",
                    "agent_sha256": CANDIDATE,
                    "tests": 5,
                    "baseline_tests": 5,
                    "detections": 0,
                    "blocked": 0,
                    "lines": {"java8": 1},
                    "verdict": "different-outcomes",
                }
            ],
            "recomputed_from": {
                name: {
                    "tests": "JUnit XML",
                    "events": "raw" if name.endswith("block") else "saved summary",
                    "agreement": {
                        "test_statuses_match": True,
                        "test_counts_match": True,
                        "detection_groups_match": True,
                        "jvm_starts_match": True,
                    },
                }
                for name in pair
            },
        }
        detail = audit.parent / (RUN + "-offline.json")
        report["agent_sha256"] = OTHER
        write(detail, report)
        self.assertIsNone(rows()["openmrs"][0]["offline"])
        report["agent_sha256"] = CANDIDATE
        write(detail, report)
        manifest["state"] = "interrupted"
        write(base / RUN / "run.json", manifest)
        data = rows()
        first = data["openmrs"][0]
        self.assertEqual(
            (first["state"], first["verdict"], first["source"], first["ledgerVerdict"]),
            ("interrupted", "different-outcomes", "offline", "incomplete"),
        )
        self.assertTrue(
            first["offline"]["baseline"]["xmlMatched"]
            and first["offline"]["block"]["eventsMatched"]
        )
        self.assertIsNone(data["openmrs"][1]["offline"])
        self.assertIsNone(data["dropwizard"][0]["offline"])
        report["recomputed_from"][pair[1]]["tests"] = "saved statuses"
        write(detail, report)
        self.assertFalse(rows()["openmrs"][0]["offline"]["block"]["xml"])
        report["recomputed_from"][pair[0]]["agreement"]["test_counts_match"] = False
        write(detail, report)
        self.assertEqual(rows()["openmrs"][0]["verdict"], "parser-disagreement")
        report["comparisons"][0]["tests"] = 6
        write(detail, report)
        first = rows()["openmrs"][0]
        self.assertEqual(
            (first["source"], first["verdict"], first["offline"]),
            ("conflict", "parser-disagreement", None),
        )

        # A stale report with identical totals cannot certify a newly sealed phase.
        report["comparisons"][0]["tests"] = 5
        doc = json.loads(audit.read_bytes())
        binding = {
            "run": RUN,
            "workload_sha256": sha(workload),
            "phase_sha256": {k: v["files_sha256"] for k, v in phases.items()},
        }
        doc["offline_review"] = {
            "rows": {"openmrs": binding},
            "receipts": {RUN: report},
        }
        write(audit, doc)
        self.assertFalse(rows()["openmrs"][0]["cohortReviewPending"])
        binding["phase_sha256"][pair[1]] = "a" * 64
        write(audit, doc)
        stale = rows()["openmrs"][0]
        self.assertTrue(stale["cohortReviewPending"])
        self.assertIsNone(stale["offline"])
        del doc["offline_review"]["rows"]["openmrs"]
        write(audit, doc)
        self.assertTrue(rows()["openmrs"][0]["cohortReviewPending"])

    def test_live_manifest_snapshot_refresh_and_http(self):
        archive = self.root / "archive"
        run = archive / "jvm-evidence" / RUN
        run.mkdir(parents=True)
        apps = (ROOT / "java-agent/acceptance/corpus/apps.toml").read_bytes()
        (run / "apps.toml").write_bytes(apps)
        meta = {
            "agent_sha256": CANDIDATE,
            "apps_sha256": hashlib.sha256(apps).hexdigest(),
            "selected_apps": ["mybatis-3"],
            "selected_arms": ["baseline", "block"],
            "historical": False,
            "state": "collecting",
            "phases": {},
            "secret": "SECRET",
        }
        write(run / "run.json", meta)
        write(
            archive / "fix-demo/corpus-progress.json",
            {"applications": [{"app": "mybatis-3"}]},
        )
        destination = archive / "portable/index.html"
        feed = destination.with_name("coverage.json")
        store = Snapshots(DashboardData(ROOT, archive, [], None), destination, json_snapshot=feed)
        store.refresh()
        old = store.snapshot
        self.assertEqual(
            json.loads(old[1])["builds"][CANDIDATE]["mybatis-3"][0]["state"],
            "collecting",
        )
        self.assertNotIn(b"SECRET", old[1])
        self.assertEqual(feed.read_bytes(), old[1])
        self.assertIn(b"constlive=false", destination.read_bytes().replace(b" ", b""))
        self.assertIn(b"constlive=true", old[0].replace(b" ", b""))
        store.refresh()
        self.assertIs(store.snapshot, old)
        feed.unlink()
        store.refresh()
        self.assertEqual(feed.read_bytes(), store.snapshot[1])
        summary = {
            "tests": {"total": 2, "failed": 0},
            "exit_code": 0,
            "agent": {"starts": {}},
            "detections": [],
        }
        phase = run / "mybatis-3/baseline"
        write(phase / "summary.json", summary)
        write(
            phase / "files.json",
            {
                "summary.json": hashlib.sha256(
                    (phase / "summary.json").read_bytes()
                ).hexdigest()
            },
        )
        meta["phases"]["mybatis-3/baseline"] = {
            "summary_present": True,
            "files_sha256": hashlib.sha256(
                (phase / "files.json").read_bytes()
            ).hexdigest(),
        }
        meta["state"] = "interrupted"
        write(run / "run.json", meta)
        store.refresh()
        row = json.loads(store.snapshot[1])["builds"][CANDIDATE]["mybatis-3"][0]
        self.assertEqual(
            (row["state"], row["baseline"], row["protected"]), ("interrupted", 2, None)
        )
        self.assertNotEqual(store.snapshot[2], old[2])
        self.assertEqual(feed.read_bytes(), store.snapshot[1])
        with ThreadingHTTPServer(("127.0.0.1", 0), handler(store)) as srv:
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{srv.server_port}"
                with urlopen(url + "/api/coverage.json") as response:
                    self.assertEqual(response.read(), store.snapshot[1])
                with self.assertRaises(HTTPError) as unchanged:
                    urlopen(
                        Request(
                            url + "/api/coverage.json",
                            headers={"If-None-Match": store.snapshot[2]},
                        )
                    )
                self.assertEqual(unchanged.exception.code, 304)
                unchanged.exception.close()
                for req, code in [
                    (Request(url + "/run.json"), 404),
                    (Request(url, headers={"Host": "untrusted.invalid"}), 403),
                ]:
                    with self.assertRaises(HTTPError) as failure:
                        urlopen(req)
                    self.assertEqual(failure.exception.code, code)
                    failure.exception.close()
            finally:
                srv.shutdown()
                thread.join()
        original = destination.read_bytes()
        original_feed = feed.read_bytes()
        (phase / "summary.json").write_text("{}")
        meta["state"] = "collecting"
        write(run / "run.json", meta)
        with self.assertRaises(ValueError):
            store.refresh()
        self.assertEqual(destination.read_bytes(), original)
        self.assertEqual(feed.read_bytes(), original_feed)

    def test_exported_json_cannot_replace_another_dashboard_output_or_follow_links(self):
        file = self.root / "report.json"
        target = self.root / "other.json"
        target.write_bytes(b"unrelated")
        file.symlink_to(target)
        for destination, feed in [(self.root / "index.html", file), (target, target),
                                  (self.root / "index.html", self.root / "progress.sqlite3")]:
            with self.assertRaises(ValueError):
                Snapshots(None, destination, json_snapshot=feed)
        self.assertEqual(b"unrelated", target.read_bytes())


if __name__ == "__main__":
    unittest.main()
