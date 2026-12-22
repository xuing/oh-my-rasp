"""acceptance/lib/events.sh passes on a block by a rule the script names, and on nothing else."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

HELPER = Path(__file__).resolve().parents[2] / "acceptance" / "lib" / "events.sh"
START = {"event": "ohmyrasp-java8-agent-start"}


def event(algorithm, action="block", **details):
    return {"event": "ohmyrasp-detection", "hook": "HttpServlet.service", "algorithm": algorithm,
            "action": action, "details": details}


def expect_block(events, *rules):
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory, "events.jsonl")
        log.write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events))
        return subprocess.run(
            ["bash", "-euc", 'source "$0"; ohmyrasp_expect_block "$@"; echo reached', str(HELPER), str(log), "CVE-1", *rules],
            capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "OHMYRASP_BLOCK_WAIT": "0"})


class ExpectBlock(unittest.TestCase):
    def test_a_block_by_a_named_rule_passes_and_is_named(self):
        run = expect_block([START, event("java8_command")], "java8_request_x", "java8_command")
        self.assertEqual((run.returncode, run.stdout), (0, "CVE-1: blocked by java8_command\nreached\n"), run.stderr)

    def test_the_rule_that_blocked_first_is_named(self):
        run = expect_block([event("java8_command"), event("java8_request_x")], "java8_request_x", "java8_command")
        self.assertIn("blocked by java8_command\n", run.stdout)

    def test_everything_else_fails_and_prints_the_log(self):
        for name, events in {
            "no event": [START],
            "a block by another rule": [event("java8_request_default_credential")],
            "a rule whose id only starts like the named one": [event("java8_request_x_name")],
            "the named rule, logged and not blocked": [event("java8_request_x", "log")],
            "the words of a block inside a logged value": [event("java8_request_x", "log", value='"action":"block"')],
        }.items():
            with self.subTest(name):
                run = expect_block(events, "java8_request_x")
                self.assertEqual((run.returncode, run.stdout), (1, ""))
                self.assertIn("CVE-1: no block event of java8_request_x", run.stderr)
                self.assertIn(events[0]["event"], run.stderr)


if __name__ == "__main__":
    unittest.main()
