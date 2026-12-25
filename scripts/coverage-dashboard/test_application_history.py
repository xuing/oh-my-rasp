import contextlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import application_history as history
import offline_acceptance as replay


class ApplicationHistoryTest(unittest.TestCase):
    def setUp(self):
        self.recipe = dict(ref="a" * 40, java=17, image="test", test="current test command")
        self.events = [
            dict(event="ohmyrasp-java17-agent-start", startup_mode="block"),
            dict(event="ohmyrasp-detection", algorithm="rule", hook="example", action="log",
                 details={"decision_basis": "basis", "private_input": "omit me"}),
            dict(kind="detection", algorithm="rule", hook="example", action="block", details={"decision_basis": "basis"}),
        ]
        self.summary = dict(app="example", arm="block", ref=self.recipe["ref"], java=17, image="earlier",
                            command="earlier command", identity={"sha256": "d"*64}, agent={"startup_modes": {"block": 1}},
                            detections=[dict(action=action, hook="example", algorithms=["rule"],
                                             decision_basis="basis", count=1) for action in ("log", "block")])

    def read(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            events = b"".join(json.dumps(e).encode() + b"\n" for e in self.events)
            for name, data in (("events.jsonl", events), ("summary.json", json.dumps(self.summary).encode())):
                member = tarfile.TarInfo("logs/corpus/example/block/" + name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        buffer.seek(0)
        with tarfile.open(fileobj=buffer, mode="r|") as archive:
            return history.read_archive(archive, {"example": self.recipe})

    def test_only_abstract_findings_are_carried_and_actual_actions_are_preserved(self):
        row = self.read()["app/example"]
        self.assertEqual({"rule|basis": {"log": 1, "block": 1}}, row["findings"])
        self.assertFalse(row["same_image_tag"])
        self.assertFalse(row["same_test_command"])
        self.assertNotIn("omit me", json.dumps(row))

    def test_same_action_counts_with_a_different_rule_are_rejected(self):
        self.events[1]["algorithm"] = "other"
        with self.assertRaisesRegex(ValueError, "finding group"):
            self.read()

    def test_reference_and_historical_inputs_remain_distinct_for_a_new_jar(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            jar = folder / "agent.jar"
            jar.write_bytes(b"reference")
            table = {"rule|basis": {i: [True, "rule", "LOG"] for i in replay.policy_comparison.SCENARIOS}}
            pack = dict(schema=1, reference_sha256=replay.sha(jar.read_bytes()), expected={}, smoke={},
                        cases={"app/example": dict(observations=[], status="not-run", paired=False)})
            with patch.object(history, "policy_table", return_value=table):
                for _ in range(2):
                    history.attach(pack, self.read(), "a"*64, "java", jar)
            jar.write_bytes(b"candidate")
            raw = json.dumps(pack).encode()
            path = folder / (replay.sha(raw) + ".json")
            path.write_bytes(raw)
            args = SimpleNamespace(pack=path, jar=jar, java="java", case=None, rule="rule", gate="replay")
            with patch.object(replay, "policy_table", return_value=table), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(0, replay.check(args))
            case = json.loads(out.getvalue())["cases"]["app/example"]
            self.assertEqual(("equal", "unverified"), (case["replay_status"], case["behavior"]))
            self.assertEqual([], case["reference_observations"])
            self.assertEqual({"log": 1, "block": 1}, case["historical_application"]["findings"]["rule|basis"])
