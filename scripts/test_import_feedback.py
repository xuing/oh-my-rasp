"""Unit tests for scripts/import_feedback.py."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import import_feedback  # noqa: E402


class ImportFeedbackTest(unittest.TestCase):
    def test_imports_and_deduplicates_go_api_and_daemon_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "feedback"

            go_export = {
                "event_id": "evt_101",
                "kind": "benign",
                "hook": "sql",
                "algorithm": "java8_sql_statement_injection",
                "rule_family": "sql_statement_injection",
                "case_name": "fp-cte-query",
                "sanitized_case": {
                    "schema_version": 1,
                    "source": "control_plane",
                    "kind": "benign",
                    "event_id": "evt_101",
                    "case_name": "fp-cte-query",
                    "hook": "sql",
                    "algorithm": "java8_sql_statement_injection",
                    "rule_family": "sql_statement_injection",
                    "message": "Matched WITH cte query with Bearer <REDACTED>",
                    "attributes": {"query": "WITH recent AS (SELECT 1) SELECT * FROM recent"},
                },
                "redacted_fields": ["message"],
                "toml_preview": "[[case]]\nname = \"fp-cte-query\"\n",
            }
            go_file = root / "go_export.json"
            go_file.write_text(json.dumps(go_export), encoding="utf-8")

            res1 = import_feedback.import_feedback(go_file, target)
            self.assertTrue(res1["ok"])
            self.assertEqual(res1["imported"], 1)
            self.assertEqual(res1["deduplicated"], 0)
            self.assertTrue(Path(res1["written_paths"][0]).is_file())

            # Second import deduplicates cleanly.
            res2 = import_feedback.import_feedback(go_file, target)
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["imported"], 0)
            self.assertEqual(res2["deduplicated"], 1)

            # Daemon export envelope (`{"cases": [...]}`) imports cleanly.
            daemon_file = root / "daemon_export.json"
            daemon_file.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "count": 1,
                        "cases": [
                            {
                                "schema_version": 1,
                                "source": "daemon",
                                "kind": "attack",
                                "event_id": "daemon-seq-9",
                                "case_name": "daemon-attack-seq-9",
                                "hook": "command",
                                "algorithm": "command_semantic_decision",
                                "rule_family": "command_semantic_decision",
                                "message": "Suspicious curl pipeline",
                                "attributes": {"details": {"decision_probability": "0.910"}},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            res3 = import_feedback.import_feedback(daemon_file, target)
            self.assertTrue(res3["ok"])
            self.assertEqual(res3["imported"], 1)

    def test_rejects_unredacted_secrets_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "feedback"
            bad = root / "leaky.json"
            bad.write_text(
                json.dumps(
                    {
                        "cases": [
                            {
                                "kind": "benign",
                                "hook": "request",
                                "rule_family": "request_scanner",
                                "message": "Authorization: Bearer super_secret_token_999",
                                "attributes": {"url": "https://admin:hunter2@db.internal/app"},
                            },
                            {
                                "kind": "attack",
                                "hook": "request",
                                "rule_family": "request_scanner",
                                "message": "JWT eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkifQ.real_sig_12345",
                                "attributes": {},
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            res = import_feedback.import_feedback(bad, target)
            self.assertFalse(res["ok"])
            self.assertEqual(res["imported"], 0)
            self.assertEqual(len(res["rejected"]), 2)
            self.assertEqual(res["rejected"][0]["reason"], "unredacted_secret")


if __name__ == "__main__":
    unittest.main()
