"""acceptance/lib/events.sh passes on a block by a rule the script names, and on nothing else."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

HELPER = Path(__file__).resolve().parents[2] / "acceptance" / "lib" / "events.sh"
START = {"kind": "lifecycle", "event": "ohmyrasp-java21-agent-start", "java_version": "1.8.0"}


def event(algorithm, action="block", **details):
    return {"kind": "detection", "hook": "request", "algorithm": algorithm, "action": action, "confidence": 95,
            "message": "a finding", "details": details}


def run(events, command, *arguments, **environment):
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory, "events.jsonl")
        log.write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events))
        return subprocess.run(
            ["bash", "-euc", 'source "$0"; "$@"; echo reached', str(HELPER), command, str(log), *arguments],
            capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "OHMYRASP_BLOCK_WAIT": "0", **environment})


def expect_block(events, *rules, **environment):
    return run(events, "ohmyrasp_expect_block", "CVE-1", *rules, **environment)


class ExpectBlock(unittest.TestCase):
    def test_a_block_by_a_named_rule_passes_and_is_named(self):
        passed = expect_block([START, event("command_common")], "request_x", "command_common")
        self.assertEqual((passed.returncode, passed.stdout), (0, "CVE-1: blocked by command_common\nreached\n"),
                         passed.stderr)

    def test_the_rule_that_blocked_first_is_named(self):
        passed = expect_block([event("command_common"), event("request_x")], "request_x", "command_common")
        self.assertIn("blocked by command_common\n", passed.stdout)

    def test_everything_else_fails_and_prints_the_log(self):
        for name, events in {
            "no event": [START],
            "a block by another rule": [event("request_default_credential")],
            "a rule whose id only starts like the named one": [event("request_x_name")],
            "the named rule, logged and not blocked": [event("request_x", "log")],
            "the words of a block inside a logged value": [event("request_x", "log", value='"action":"block"')],
        }.items():
            with self.subTest(name):
                failed = expect_block(events, "request_x")
                self.assertEqual((failed.returncode, failed.stdout), (1, ""))
                self.assertIn("CVE-1: no block event of request_x", failed.stderr)
                self.assertIn(json.dumps(events[0], separators=(",", ":")), failed.stderr)

    def test_the_text_of_one_request_must_be_in_the_same_event(self):
        events = [event("request_x", uri="/admin/%0atest"), event("request_y", uri="/admin/%0dtest")]
        self.assertEqual(expect_block(events, "request_x", OHMYRASP_EVENT_TEXT="/admin/%0atest").returncode, 0)
        self.assertEqual(expect_block(events, "request_x", OHMYRASP_EVENT_TEXT="/admin/%0dtest").returncode, 1)


class AgentStarted(unittest.TestCase):
    def test_every_process_writes_its_own_start_event(self):
        for events, processes, started in (([START], (), True), ([], (), False), ([event("request_x")], (), False),
                                           ([START], ("2",), False), ([START, START], ("2",), True)):
            with self.subTest(events=len(events), processes=processes):
                self.assertEqual(run(events, "ohmyrasp_agent_started", *processes).returncode, 0 if started else 1)


if __name__ == "__main__":
    unittest.main()
