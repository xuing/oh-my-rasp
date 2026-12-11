"""Evidence boundaries and atomic refresh for the local dashboard."""

import hashlib
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from coverage_data import DashboardData, case_evidence, ledger, script_id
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
        page = self.root / "docs/development/vulhub-coverage.md"
        page.parent.mkdir(parents=True)
        page.write_text("""## Source Path Coverage Matrix
- [x] `sample/CVE-2020-1000/README.md`
## Covered Targets
### Sample
- [x] CVE-2020-1000 / CVE-2020-2000 (`alias_a`, `rule_b`, `acceptance/vulhub/sample/java11.sh`)
- [x] CVE-2020-1000 (`acceptance/vulhub/sample/java7-legacy.sh`)
""")
        targets, groups, scripts = ledger(
            self.root, {"alias_a": "rule_a", "rule_b": "rule_b"}, {}
        )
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
        store = Snapshots(DashboardData(ROOT, archive, [], None), destination)
        store.refresh()
        old = store.snapshot
        self.assertEqual(
            json.loads(old[1])["builds"][CANDIDATE]["mybatis-3"][0]["state"],
            "collecting",
        )
        self.assertNotIn(b"SECRET", old[1])
        self.assertIn(b"constlive=false", destination.read_bytes().replace(b" ", b""))
        self.assertIn(b"constlive=true", old[0].replace(b" ", b""))
        store.refresh()
        self.assertIs(store.snapshot, old)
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
        (phase / "summary.json").write_text("{}")
        meta["state"] = "collecting"
        write(run / "run.json", meta)
        with self.assertRaises(ValueError):
            store.refresh()
        self.assertEqual(destination.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
