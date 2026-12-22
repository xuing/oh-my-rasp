"""acceptance/lib/attack-tools.sh hands out a tool only when it has the checksum written for it."""
import subprocess
import tempfile
import unittest
from pathlib import Path

HELPER = Path(__file__).resolve().parents[2] / "acceptance" / "lib" / "attack-tools.sh"


class AttackTool(unittest.TestCase):
    def run_tool(self, directory, tool, name="tool.jar"):
        """Run the helper with a curl that writes something else than the release."""
        curl = Path(directory, "curl")
        curl.write_text('#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\necho other > "$2"\n')
        curl.chmod(0o755)
        file = Path(directory, name)
        run = subprocess.run(["bash", "-euc", 'source "$0"; ohmyrasp_attack_tool "$@"; echo reached', str(HELPER), tool, str(file)],
                             capture_output=True, text=True, env={"PATH": f"{directory}:/usr/bin:/bin"})
        return run, file

    def test_a_file_with_another_checksum_is_refused_and_removed(self):
        for tool in ("ysoserial", "apereo-cas-attack", "coldfusionpwn"):
            with tempfile.TemporaryDirectory() as directory:
                run, file = self.run_tool(directory, tool)
                self.assertEqual((run.returncode, run.stdout), (1, ""), run.stderr)
                self.assertIn("does not have the checksum", run.stderr)
                self.assertEqual(sorted(p.name for p in file.parent.iterdir()), ["curl"])

    def test_a_file_that_is_there_is_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "tool.jar").write_text("mine")
            run, file = self.run_tool(directory, "ysoserial")
            self.assertEqual((run.returncode, file.read_text()), (0, "mine"), run.stderr)

    def test_an_unknown_tool_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.run_tool(directory, "nmap")[0].returncode, 2)


if __name__ == "__main__":
    unittest.main()
