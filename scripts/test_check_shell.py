"""Tests for scripts/check-shell.py. Run: python3 -m unittest discover -s scripts -p 'test_check_shell.py'"""
import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("check_shell", Path(__file__).resolve().parent / "check-shell.py")
check_shell = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_shell)


class CheckShellTest(unittest.TestCase):
    def test_a_reader_that_leaves_early_is_found(self):
        for statement in (
            # The three that failed in CI: 2ed21ebb (2026-12-22), twice, and 36a633b4 (2026-12-30).
            """gateway="$(docker exec "$name" ip route | awk '/default/ {print $3; exit}')\"""",
            """docker logs "$name" 2>&1 | grep -q "started"; then""",
            """tr '\\000' '\\n' < "$file" | grep -Fq 'USER=cfuser'""",
            "docker ps \\\n  | grep -q .", "cat a |\n  grep -m1 b", "x=$(sort a | head -n 1)", 'echo "$(sort a | head -1)"',
            "cat a | sed -n '/x/{p;q}'", "cat a | sed 5q", "cat a |& grep --quiet b", "cat a | egrep -iq b"):
            with self.subTest(statement=statement):
                self.assertEqual(1, len(check_shell.problems(statement)))

    def test_whatever_reads_to_the_end_may_stay(self):
        for statement in (
            "grep -q a file || grep -q b file", "cat a | grep b", "cat a | grep -c b", "cat a | awk '{n++} END {exit n == 0}'", "grep -q b <(cat a)",
            "# cat a | grep -q b", "x=1 # cat a | head", """echo 'cat a | head'""", 'grep -E "a|head" file', "cat a | sed 's/q/x/'", "head -n 1 file", "cat a | sort | uniq -c",
            # The other shell has no pipefail.
            """docker exec c sh -c 'nc x | grep -q y'""", """docker exec "$c" sh -lc "find '$d' | grep -q ." """):
            with self.subTest(statement=statement):
                self.assertEqual([], check_shell.problems(statement))

    def test_whoever_starts_a_listener_waits_for_it(self):
        """2026-12-30: the attack on h2database/42392 came first, and was refused by a port on which nobody listened yet."""
        starts = "start_listener() {\n  python3 -u - \"$1\" <<'PY' &\nsock.listen(1)\nPY\n%s}\n"
        self.assertTrue(check_shell.races(starts % ""))
        self.assertFalse(check_shell.races(starts % '  ohmyrasp_listening "$1"\n'))
        self.assertFalse(check_shell.races("docker run -d image \\\n    python -c 's.listen(5)'\n"))

    def test_only_what_may_run_with_pipefail_counts(self):
        with tempfile.TemporaryDirectory() as work:
            for name, text, expected in (
                ("a.sh", "set -euo pipefail\ncat a | head\n", 1), ("b.sh", "set -eu\ncat a | head\n", 0), ("library.sh", "f() {\n  cat a | head\n}\n", 1),
                ("w.yml", "    steps:\n      - run: |\n          set -euo pipefail\n          cat a | head\n      - run: |\n          cat a | head\n", 1)):
                path = Path(work) / name
                path.write_text(text)
                self.assertEqual(expected, sum(len(check_shell.problems(part)) for _, part in check_shell.parts(path)), name)


if __name__ == "__main__":
    unittest.main()
