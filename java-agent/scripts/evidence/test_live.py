"""What the live check reads from a run on GitHub, how it cuts the shares, and what it runs again."""
import json
import re
import subprocess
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
    def test_spring_boot_selection_keeps_the_required_vintage_smoke_test(self):
        # This subproject's afterSuite fails when its only class is filtered out.
        name = "spring-boot"
        app = live.run.load_apps()[name]
        for unit in live.units([name], False):
            selected = live.run.chosen_classes(app, unit.partition(" ")[2] or "1/1")
            if selected is not None:
                self.assertIn("smoketest.SampleJUnitVintageApplicationTests", selected)

    def test_kafka_preparation_names_parameters_and_signals_only_inside_future_get(self):
        prepare = live.run.load_apps()["kafka"]["prepare"].split("./gradlew", 1)[0]
        with tempfile.TemporaryDirectory() as work:
            package = Path(work) / "connect/runtime/src/test/java/org/apache/kafka/connect"
            scanner = package / "runtime/isolation/PluginScannerTest.java"
            reader = package / "storage/OffsetStorageReaderTest.java"
            for source in (reader, scanner):
                source.parent.mkdir(parents=True)
            scanner.write_text("""static Stream<PluginScanner> parameters() {
    return Stream.of(new ReflectionScanner(), new ServiceLoaderScanner());
}
""")
            reader.write_text("""doAnswer(invocation -> {
    otherTask.countDown();
}).when(otherFuture).get();
CountDownLatch latchTask1 = new CountDownLatch(1);
doAnswer(invocation -> {
    waitForClose();
}).when(hangingFuture).get();
latchTask1.countDown();
return hangingFuture;
""")
            subprocess.run(["bash", "-c", prepare], cwd=work, check=True)
            once = scanner.read_text(), reader.read_text()
            self.assertIn("Named.of(scanner.getClass().getName(), scanner)", once[0])
            self.assertIn("new ReflectionScanner(), new ServiceLoaderScanner()", once[0])
            self.assertEqual(once[1].count("latchTask1.countDown();"), 1)
            self.assertLess(once[1].index("otherFuture"), once[1].index("latchTask1.countDown();"))
            self.assertLess(once[1].index("latchTask1.countDown();"), once[1].index("waitForClose();"))
            subprocess.run(["bash", "-c", prepare], cwd=work, check=True)
            self.assertEqual((scanner.read_text(), reader.read_text()), once)

    def test_partial_output_is_not_a_completed_suite_or_a_new_timing(self):
        # The second PDFBox recording wrote only 66 of 203 classes. All reported tests passed.
        for arm in ("block", "record"):
            with self.subTest(arm=arm), tempfile.TemporaryDirectory() as work:
                folder = Path(work) / "shop" / arm
                folder.mkdir(parents=True)
                (folder / "classes.tsv").write_text("ShopTest\t70\t1075\t0\n")
                (folder / "tests.json").write_text("{}")
                summary = {"tests": {"total": 1075, "failed": 0}, "agent": {"starts": {"java21": 3},
                           "startup_modes": {"block" if arm == "block" else "monitor": 3}},
                           "timed_out": False, "exit_code": 1, "seconds": 74}
                (folder / "summary.json").write_text(json.dumps(summary))
                options = mock.Mock(skip_prepare=True, agent=Path(work) / "agent.jar")
                with mock.patch.multiple(live, RESULTS=Path(work), run_anew=mock.Mock(return_value=0),
                                         said=mock.Mock(return_value=[]), broken=mock.Mock(return_value=([], 0))), \
                        mock.patch.object(live.subprocess, "run") as choose:
                    choose.return_value = mock.Mock(stdout="shop: chosen", stderr="")
                    if arm == "record":
                        row = live.complete_suite("shop", options)
                        table = live.complete_table([row])
                    else:
                        row = live.application("shop", options)
                        table = live.applications_table([row])
                    self.assertIn("incomplete run", str(row["problems"]))
                    choose.assert_not_called()
                    self.assertEqual({}, live.table_seconds("\n".join(table)))


    def test_weekly_selection_preserves_full_workloads_and_survives_a_failed_selector(self):
        with tempfile.TemporaryDirectory() as work, mock.patch.object(live, "CHOSEN", Path(work)), \
                mock.patch.object(live, "HERE", Path(work) / "acceptance"), \
                mock.patch.object(live.subprocess, "run") as choose:
            folder = Path(work)
            target = folder / "shop.txt"
            row = {"problems": []}
            live.update_selection("shop", folder, row)
            self.assertIn("no operation recordings", row["problems"][0])
            (folder / "operations-1.jsonl.gz").touch()
            row = {"problems": []}
            live.update_selection("shop", folder, row)
            choose.assert_not_called()
            self.assertIn("complete workload", row["choice"])
            self.assertFalse(target.exists())
            target.write_text("Original\n")

            def select(command, **kwargs):
                self.assertFalse(Path(command[-2].removeprefix("-Precording=")).is_absolute())
                path = Path(command[-1].removeprefix("-Pchosen="))
                self.assertFalse(path.is_absolute())
                candidate = kwargs["cwd"] / path
                self.assertEqual(candidate.read_text(), "Original\n")
                candidate.write_text("Updated\n")
                return mock.Mock(stdout="shop: new selection", stderr="", returncode=exit_code)

            choose.side_effect = select
            for exit_code, wanted in ((1, "Original"), (0, "Updated")):
                row = {"problems": []}
                live.update_selection("shop", folder, row)
                self.assertEqual(bool(row["problems"]), bool(exit_code))
                self.assertEqual(target.read_text(), wanted + "\n")

    def test_reports_must_be_complete_before_the_selection_is_replaced(self):
        good = {"exit_code": 0, "timed_out": False, "tests": {"total": 5, "failed": 0},
                "agent": {"starts": {"java21": 1}, "startup_modes": {"block": 1}}}
        self.assertEqual(live.incomplete_run(good, "block"), [])
        # Test failures are attributed by broken(), not classified as build failures.
        self.assertEqual(live.incomplete_run(dict(good, exit_code=1, tests={"total": 5, "failed": 1}), "block"), [])
        for change in [{"timed_out": True}, {"agent_changed": True}, {"test_fork_crashed": True},
                       {"command": ["first", "second"], "test_step_exits": [0, None]},
                       {"gradle_worker_exits": [{"exit_code": 137}]}, {"agent": {"starts": {}}},
                       {"tests": {"total": 5, "foreign_report_files": 1}}, {"tests": {"total": 0}}]:
            with self.subTest(change=change):
                self.assertTrue(live.incomplete_run(good | change, "block"))
        self.assertTrue(live.incomplete_run(good, "record"))
        with mock.patch.object(live.run, "chosen_classes", return_value=["shop.A", "shop.B"]):
            self.assertEqual(live.missing_classes("shop", {"shop.A", "Enhanced:B"}), [])
            self.assertIn("shop.B", live.missing_classes("shop", {"shop.A"})[0])

    def test_full_block_mode_uses_the_whole_duration_and_no_class_selector(self):
        seconds = {"shop": [15, 20, 1200]}
        with tempfile.TemporaryDirectory() as work, \
                mock.patch.object(live, "measured", return_value=seconds), \
                mock.patch.object(live, "RESULTS", Path(work)), \
                mock.patch.object(live, "is_without_libraries", return_value=False), \
                mock.patch.object(live, "run_anew", return_value=1) as execute:
            options = mock.Mock(skip_prepare=True, agent=Path(work) / "candidate.jar")
            live.application("shop", options, all_classes=True)
            command = execute.call_args.args[1]
            self.assertEqual("block", command[command.index("--arm") + 1])
            self.assertNotIn("--chosen", command)
            self.assertNotIn("--part", command)
            self.assertEqual("2122", command[command.index("--limit") + 1])
            with self.assertRaises(ValueError):
                live.application("shop 1/2", options, all_classes=True)
            with mock.patch.object(live, "CHOSEN", Path(work)):
                self.assertEqual({"shop": 1215}, live.units(["shop"], False))
            self.assertIn("classes | tests", live.applications_table([], all_classes=True)[0])
            self.assertNotIn("chosen", live.applications_table([], all_classes=True)[0])

    def test_invalid_parts_never_fall_back_to_all_or_the_last_class(self):
        with tempfile.TemporaryDirectory() as work, mock.patch.object(live.run, "CHOSEN", Path(work)):
            app = {"name": "shop"}
            self.assertIsNone(live.run.chosen_classes(app))
            with self.assertRaises(ValueError):
                live.run.chosen_classes(app, "1/2")
            (Path(work) / "shop.txt").write_text("A\nB\n")
            self.assertEqual(["A"], live.run.chosen_classes(app, "1/2"))
            for invalid in ("0/2", "3/2", "1/3"):
                with self.assertRaises(ValueError):
                    live.run.chosen_classes(app, invalid)
            with self.assertRaises(ValueError):
                live.share_of("0/2", ["shop"])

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

    def test_splitting_counts_another_start_and_requires_a_shorter_schedule(self):
        times = {"first": [40, 50, 1000], "second": [40, 50, 1000]}
        weights = {"A": 55, "B": 45}
        with mock.patch.object(live, "measured", return_value=times):
            one = live.balanced(["first"], 2, {"first": weights})
            self.assertEqual(1040 + 40 + live.START, sum(one.values()))
            self.assertLess(max(one.values()), 1040)
            self.assertEqual({"first": 1040}, live.balanced(["first"], 1, {"first": weights}))
            self.assertEqual({"first": 1040, "second": 1040},
                             live.balanced(list(times), 4, {"first": weights}))
            both = live.balanced(list(times), 4, {"first": weights, "second": weights})
            self.assertEqual(set(both), {"first 1/2", "first 2/2", "second 1/2", "second 2/2"})
            self.assertLess(max(both.values()), 1040)

    def test_a_third_worker_can_help_but_a_single_long_class_limits_the_gain(self):
        with mock.patch.object(live, "measured", return_value={"app": [20, 45, 1530]}):
            weights = {"app": {"A": 600, "B": 410, "C": 250, "D": 240}}
            plan = live.balanced(["app"], 8, weights)
            self.assertEqual(set(plan), {"app 1/3", "app 2/3", "app 3/3"})
            self.assertEqual(max(plan.values()), 650)
            self.assertEqual(len(live.balanced(["app"], 2, weights)), 2)

    def test_an_extra_part_needs_its_own_worker(self):
        times = {"a": [0, 0, 930], "b": [0, 0, 300], "c": [0, 0, 400]}
        with mock.patch.object(live, "measured", return_value=times):
            plan = live.balanced(list(times), 3, {"a": {str(i): 100 for i in range(9)}})
        self.assertEqual(set(plan), {"a 1/2", "a 2/2", "b", "c"})
        units = {"b": 400, "a 1/3": 330, "a 2/3": 330, "a 3/3": 330}
        self.assertTrue(all(sum(x.startswith("a ") for x in row) == 1 for row in live.place(units, 3)))
        self.assertCountEqual(live.place(units, 1)[0], units)

    def test_no_split_when_startup_dominates_or_one_class_already_fills_the_slot(self):
        times = {"short": [11, 39, 51], "long": [10, 200, 800]}
        with mock.patch.object(live, "measured", return_value=times):
            self.assertEqual({"short": 62}, live.balanced(["short"], 2, {"short": {"A": 18, "B": 20}}))
            self.assertEqual({"long": 810}, live.balanced(["long"], 2, {"long": {"A": 780, "B": 500}}))
            parts = live.balanced(["long"], 2, {"long": {"A": 780, "B": 500}}, {"long": 1000})
            self.assertEqual(820, parts["long 1/2"])

    def test_an_unverified_part_does_not_update_a_full_workload_timing(self):
        rows = [dict(name="shop 1/2", tests=3, classes=2, problems=[], needs_comparison=True, seconds="12 + 50"),
                dict(name="shop 2/2", tests=4, classes=2, problems=[], needs_comparison=True, seconds="12 + 52")]
        table = live.applications_table(rows, all_classes=True)
        self.assertIn("verify all parts together", table[2])
        self.assertEqual(live.table_seconds("\n".join(table)), {})

    def test_a_full_part_has_its_own_results_and_uses_the_baseline_only_for_selection(self):
        with tempfile.TemporaryDirectory() as work, mock.patch.object(live, "RESULTS", Path(work)), \
                mock.patch.object(live, "is_without_libraries", return_value=False), \
                mock.patch.object(live, "run_anew", return_value=1) as execute:
            options = mock.Mock(skip_prepare=True, agent=Path(work) / "candidate.jar")
            live.application("shop 2/2", options, all_classes=True, baseline=Path(work) / "baseline", estimate=300)
            result, command, arm = execute.call_args.args
            self.assertEqual(result, "parts/2-of-2/shop")
            self.assertEqual(arm, "block")
            self.assertEqual(command[command.index("--split-from") + 1], str(Path(work) / "baseline"))
            self.assertEqual(command[command.index("--part") + 1], "2/2")
            self.assertNotIn("--chosen", command)
            self.assertNotIn("--recheck", command)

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
