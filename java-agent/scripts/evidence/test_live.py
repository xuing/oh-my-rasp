"""What the live check reads from a run on GitHub, and how it cuts the shares."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "acceptance"))
import live  # noqa: E402

LOG = """applications (1)\tRun\t2026-12-25T09:00:00.0Z | application | chosen classes | tests | wrongly blocked | seconds: ready + tests |
applications (1)\tRun\t2026-12-25T09:00:00.1Z | shop | 7 | 70 | none | 21 + 80 |
applications (1)\tRun\t2026-12-25T09:00:00.2Z | long 1/2 | 5 | 50 | log sql_syntax x1: {'query': 'a | b'} | 30 + 400, and 55 for what failed |
applications (1)\tRun\t2026-12-25T09:00:00.3Z | half 1/2 | 5 | 50 | none | 30 + 400 |
applications (2)\tRun\t2026-12-25T09:00:00.4Z | long 2/2 | 5 | 50 | none | 35 + 410 |
applications (2)\tRun\t2026-12-25T09:00:00.5Z | half 2/2 | 5 | 50 | timed out | 30 + 900 |
applications (2)\tRun\t2026-12-25T09:00:00.6Z | gone |  |  | did not run (run.py exit 1) | 12 + 0 |
complete-suites (1)\tRun\t2026-12-25T09:00:00.7Z | application | classes | tests | what the choice says | to look at | seconds: ready + tests |
complete-suites (1)\tRun\t2026-12-25T09:00:00.8Z | shop | 20 | 200 | all | nothing | 25 + 300 |
"""


class LiveTest(unittest.TestCase):
    def test_a_run_gives_the_seconds_of_what_ran_to_its_end(self):
        self.assertEqual({("shop", 1): [(21, 80)], ("long", 1): [(30, 400), (35, 410)], ("shop", 2): [(25, 300)]}, live.table_seconds(LOG))

    def test_a_long_application_is_cut_and_every_part_starts_again(self):
        seconds = {"long": [40, live.LONGEST + 100, 5000], "short": [40, 100, 5000]}
        with mock.patch.object(live, "measured", lambda: seconds), mock.patch.object(live, "CHOSEN", mock.MagicMock()):
            units = live.units(["long", "short", "new"], complete=False)
            self.assertEqual({"long 1/2", "long 2/2", "short", "new"}, set(units))
            self.assertEqual(40 + live.START + (live.LONGEST + 100 - live.START) / 2, units["long 1/2"])
            self.assertEqual({"long": 5040, "short": 5040}, live.units(["long", "short"], complete=True))
            self.assertEqual(sorted(units), sorted(sum(live.shares(["long", "short", "new"], 3), [])))


if __name__ == "__main__":
    unittest.main()
