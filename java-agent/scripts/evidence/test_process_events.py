import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "acceptance" / "corpus"))
from process_events import correlate, command_digest, read_detections, read_recording


class ProcessCorrelationTest(unittest.TestCase):
    def event(self, time, action="log", command="report"):
        return {"timestamp_ms": time, "action": action, "command_sha256": command}

    def start(self, time, command="report"):
        return {"timestamp_ms": time, "command_sha256": command, "jvm_pid": 7, "child_pid": 123}

    def test_empty_process_stream_reports_its_recorded_metadata(self):
        empty = SimpleNamespace(stdout=b'{"recording":{"events":[]}}')
        for response, expected in [
                (SimpleNamespace(returncode=0, stdout=b'@Name("jdk.JVMInformation")\n'), False),
                (SimpleNamespace(returncode=0, stdout=b'@Name("jdk.ProcessStart")\n'), True),
                (SimpleNamespace(returncode=0, stdout=b''), None),
                (SimpleNamespace(returncode=1, stdout=b''), None)]:
            with self.subTest(expected=expected), patch("process_events.subprocess.run", side_effect=[empty, response]):
                starts, info = read_recording("jfr", Path("input.jfr"), "input.jfr")
                self.assertEqual(starts, [])
                self.assertIs(info["declares_process_start"], expected)

    def test_malformed_agent_stream_cannot_certify_a_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_text("{}\n{broken\n")
            with self.assertRaisesRegex(ValueError, "line 2"):
                read_detections(path)

    def test_recording_result_excludes_raw_arguments_and_uses_the_parent_jvm_identity(self):
        raw = {"recording": {"events": [
            {"type": "jdk.JVMInformation", "values": {"pid": 4, "jvmStartTime": "start", "jvmVersion": "version",
                                                      "javaArguments": "private argument"}},
            {"type": "jdk.ProcessStart", "values": {"pid": 8, "command": "private command", "directory": "/private/path",
                                                   "startTime": "2026-01-02T03:04:05Z",
                                                   "stackTrace": {"frames": [{"method": {"type": {"name": "pkg/Reports"},
                                                                                        "name": "format"}}]}}}]}}
        proc = subprocess.CompletedProcess([], 0, stdout=json.dumps(raw).encode())
        with patch("process_events.subprocess.run", return_value=proc):
            starts, recording = read_recording("jfr", Path("input.jfr"), "jvm/jfr/input.jfr")
        self.assertNotIn("private", json.dumps([starts, recording]))
        self.assertEqual(starts[0]["command_sha256"], command_digest("private command"))
        self.assertEqual((recording["jvm_pid"], starts[0]["child_pid"], starts[0]["stack"]), (4, 8, ["pkg.Reports.format"]))

    def test_what_monitor_mode_lets_through_is_compared_too(self):
        rows = correlate([self.event(100, "monitor"), self.event(300, "block")], [self.start(101), self.start(301)], 20)
        self.assertEqual([r["status"] for r in rows], ["unique-temporal-match", "not-compared"])

    def test_start_requires_one_match_in_both_directions(self):
        events = [self.event(100), self.event(300), self.event(301)]
        rows = correlate(events, [self.start(101), self.start(305)], 20)
        self.assertEqual([r["status"] for r in rows], ["unique-temporal-match", "ambiguous", "ambiguous"])
        self.assertEqual(rows[0]["delay_ms"], 1)
        self.assertNotIn("start", rows[1])
        untimed = correlate([self.event(100), self.event(None)], [self.start(101)], 20)
        self.assertEqual(untimed[0]["status"], "ambiguous")
        self.assertEqual(correlate([self.event(100)], [self.start(102), self.start(110)], 20)[0]["status"], "ambiguous")

    def test_block_preceding_or_different_command_and_missing_time(self):
        events = [self.event(100, "block"), self.event(None), self.event(100, command="other"), self.event(140)]
        rows = correlate(events, [self.start(108), self.start(115)], 20)
        self.assertEqual([r["status"] for r in rows],
                         ["not-compared", "timestamp-unavailable", "no-matching-observation", "no-matching-observation"])
        self.assertTrue(all("start" not in r for r in rows))
