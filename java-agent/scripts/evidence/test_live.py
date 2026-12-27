"""What the live check reads from a run on GitHub, how it cuts the shares, and what it runs again."""
import json
import re
import sys
import tempfile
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
applications (2)\tRun\t2026-12-25T09:00:00.6Z | empty | 0 | 0 | no test ran | 12 + 14 |
complete-suites (1)\tRun\t2026-12-25T09:00:00.7Z | application | classes | tests | what the choice says | to look at | seconds: ready + tests |
complete-suites (1)\tRun\t2026-12-25T09:00:00.8Z | shop | 20 | 200 | all | nothing | 25 + 300 |
"""


class LiveTest(unittest.TestCase):
    def test_an_application_without_its_libraries_is_not_a_finding(self):
        for said, total, expected in (("Received status code 429 from server: Too Many Requests", 0, True),
                                      ("Failed to collect dependencies at org.apache.maven.surefire", 0, True),
                                      ("Cannot access central in offline mode and the artifact a:b has not been downloaded from it before", 0, True),
                                      ("Received status code 429 from server", 12, False), ("There were failing tests", 0, False)):
            with self.subTest(said=said, total=total), tempfile.TemporaryDirectory() as work:
                (Path(work) / "summary.json").write_text(json.dumps({"tests": {"total": total}}))
                (Path(work) / "tests.console.log").write_text(said)
                self.assertEqual(expected, live.is_without_libraries(Path(work)))

    def test_an_application_that_runs_once_more_finds_what_it_needs(self):
        with tempfile.TemporaryDirectory() as work:
            home = Path(work) / "cache" / "home" / "shop"
            home.mkdir(parents=True)
            (home / "tea.jar.lastUpdated").touch()
            found = []

            def runs(name, command, arm):
                self.assertNotIn("--purge", command)
                found.append([file.name for file in home.iterdir()])
                block = Path(work) / "results" / name / "block"
                block.mkdir(parents=True, exist_ok=True)
                (block / "tests.console.log").write_text("status code: 429")
                return 1

            options = mock.Mock(skip_prepare=True, purge=True, agent=Path(work) / "agent.jar")
            with mock.patch.multiple(live, run_anew=runs, RESULTS=Path(work) / "results"), mock.patch.object(live.time, "sleep"), mock.patch.object(live.run, "CACHE", Path(work) / "cache"):
                rows = live.one_by_one(live.application, ["shop"], options)
            self.assertEqual([["tea.jar.lastUpdated"], []], found)
            self.assertFalse(home.exists())
            self.assertEqual(["did not run (run.py exit 1)"], rows[0]["problems"])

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

    def test_each_build_tool_is_told_the_chosen_classes_and_not_what_the_command_names(self):
        chosen = ["org.shop.CartTest", "org.shop.PayTest"]
        with tempfile.TemporaryDirectory() as cache, mock.patch.object(live.run, "CACHE", Path(cache)):
            app = {"name": "shop", "test": ["mvn -pl a test -Dtest='*Http*Test,!*#waits,!org.shop.CartTest#huge' -DforkCount=1", "ant -Dtest.name=org/**/Test*.java test"]}
            with live.run.only_classes(app, chosen, {"HOME": "/work/home"}) as (steps, env):
                script = next(Path(cache).rglob("ohmyrasp-chosen.gradle"))
                self.assertIn("def chosen = ['org.shop.CartTest', 'org.shop.PayTest']", script.read_text())
            self.assertEqual(["mvn -pl a test -DforkCount=1", "ant test"], steps)
            self.assertIn("-Dtest=org.shop.CartTest,org.shop.PayTest,!*#waits,!org.shop.CartTest#huge ", env["MAVEN_OPTS"])
            self.assertEqual("-Dtest.name=org/shop/CartTest.java,org/shop/PayTest.java", env["ANT_ARGS"])
            self.assertFalse(script.exists())

    def test_a_prepared_application_asks_no_repository(self):
        """Every command of apps.toml that calls Maven is told so, once for each call."""
        calls = 0
        for app in live.run.load_apps().values():
            for step in [app["test"]] if isinstance(app["test"], str) else app["test"]:
                told = live.run.offline(step)
                calls += told.count(" -o ")
                self.assertEqual(len(re.findall(r"\bmvnw? ", step)), told.count(" -o "), app["name"])
                self.assertEqual(step, told.replace(" -o ", " "))
        self.assertGreater(calls, 30)

    def test_only_what_failed_for_no_known_reason_runs_again(self):
        tests = {"org.shop.CartTest#adds": "failed", "org.shop.CartTest$Empty#adds()": "failed",  # the class may fail
                 "org.shop.PayTest#huge(String, long)[4]": "failed", "org.shop.PayTest#hugeRefund": "failed",  # one method may
                 "org.shop.ShipTest#huge": "failed", "org.shop.OpenTest#opens": "passed"}
        classes = {"org.shop.CartTest": 2, "org.shop.PayTest": 2, "org.shop.ShipTest": 1, "org.shop.OpenTest": 0, "org.shop.DeadTest": 1}
        with tempfile.TemporaryDirectory() as folder:
            block = Path(folder) / "shop" / "block"
            block.mkdir(parents=True)
            (block / "tests.json").write_text(json.dumps(tests))
            (block / "classes.tsv").write_text("".join(f"{name}\t1.0\t3\t{failed}\n" for name, failed in classes.items()))
            expected = Path(folder) / "expected.toml"
            with mock.patch.object(live.run, "RESULTS", Path(folder)), mock.patch.object(live.run, "EXPECTED", expected):
                expected.write_text('expected = [{app = "shop", tests = ["org.shop.CartTest", "org.shop.PayTest#huge"]}]')
                # PayTest for hugeRefund, and DeadTest, which failed without naming a test.
                self.assertEqual(["org.shop.PayTest", "org.shop.ShipTest", "org.shop.DeadTest"], live.run.failed_classes("shop", "block"))
                expected.write_text('expected = [{app = "shop", tests = ["org.shop.CartTest", "org.shop.PayTest#huge", "org.shop.PayTest#hugeRefund"]}]')
                self.assertEqual(["org.shop.ShipTest", "org.shop.DeadTest"], live.run.failed_classes("shop", "block"))

    def test_the_agent_answers_for_what_it_says_and_for_what_only_fails_with_it(self):
        def event(rule, details):
            return json.dumps({"kind": "detection", "action": "log", "algorithm": rule, "details": details}, separators=(",", ":")) + "\n"
        with tempfile.TemporaryDirectory() as folder:
            expected = Path(folder) / "expected.toml"
            for arm, tests in {"record": {"T#a": "failed", "T#b": "failed", "T#c": "failed", "T#d": "passed"},
                               "baseline": {"T#a": "failed", "T#b": "passed", "T#c": "passed"}, "again": {"T#b": "failed", "T#c": "passed"}}.items():
                (Path(folder) / "shop" / arm).mkdir(parents=True)
                (Path(folder) / "shop" / arm / "tests.json").write_text(json.dumps(tests))
            record = Path(folder) / "shop" / "record"
            (record / "events.jsonl").write_text(event("connect_inside", {"url": "http://localhost:1/"}) + event("read_private", {"path": "/etc/passwd"}))
            expected.write_text('[[expected]]\napp = "shop"\nrule = "connect_inside"\ndetails = "localhost"\nwhy = "It asks itself."\n'
                                '[[expected]]\napp = "shop"\nrule = "deploy"\ndetails = "x"\ntests = ["U"]\nwhy = "It deploys."\n')
            with mock.patch.object(live, "RESULTS", Path(folder)), mock.patch.object(live.run, "EXPECTED", expected):
                self.assertEqual((["1 tests fail only with the agent: T#b"], 2), live.broken("shop", "record"))
                self.assertEqual(['log read_private x1: {"path": "/etc/passwd"}'], live.said("shop", record, {"T"}))
                self.assertEqual("the agent no longer says deploy here: It deploys.", live.said("shop", record, {"T", "U"})[1])


if __name__ == "__main__":
    unittest.main()
