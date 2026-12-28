"""A candidate report must distinguish missing, stale and incomplete measurements."""
import contextlib
import importlib.util
import io
import json
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


path = Path(__file__).resolve().parents[2] / "acceptance" / "corpus" / "run.py"
sys.path.insert(0, str(path.parent))
spec = importlib.util.spec_from_file_location("corpus", path)
corpus = importlib.util.module_from_spec(spec)
spec.loader.exec_module(corpus)


class CandidateReportTest(unittest.TestCase):
    def setUp(self):
        self.app = {"name": "reports", "min_tests": 1, "java": 17, "image": "jdk", "ref": "ref", "test": "test"}
        self.base = dict(image="jdk", image_id="sha256:shared", ref="ref", command="test", timed_out=False, seconds=1, exit_code=0,
                         tests={"total": 1, "passed": 1, "foreign_report_files": 0})
        self.cases = {"baseline": {"Report#list": "passed"}, "block": {"Report#list": "passed"}}
        self.arm = dict(self.base, identity={"sha256": "candidate"}, detections=[],
                        agent={"starts": {"java17": 1}, "startup_versions": {"17.0.12": 1}, "startup_modes": {"block": 1},
                               "start_failed": 0, "malformed_event_lines": 0})

    def report(self, expected, *, require_full=False):
        def sample(name, arm):
            saved = self.base if arm == "baseline" else self.arm if arm == "block" else None
            return (saved, self.cases[arm]) if saved is not None else None

        output = io.StringIO()
        with patch.object(corpus, "load_arm", sample), contextlib.redirect_stdout(output):
            success = corpus.print_report({"reports": self.app}, True, expected, require_full=require_full)
        return success, json.loads(output.getvalue())[0]["verdict"]

    def test_candidate_identity_and_absent_measurement(self):
        self.assertEqual(self.report("candidate"), (True, "clean"))
        self.assertEqual(self.report("other"), (False, "different-agent"))
        self.arm = None
        self.assertEqual(self.report("candidate"), (False, "not-run"))

    def full_receipts(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(corpus, "RESULTS", Path(tmp)))
        folder = Path(tmp) / "reports"
        for arm, data in (("baseline", self.base), ("block", self.arm)):
            data.update(app="reports", arm=arm, java=17, selected_classes=None)
            data["tests"].update(failed=0, skipped=0, repeated_cases={}, unmarked_report_files=0)
            (folder / arm).mkdir(parents=True)
            (folder / arm / "classes.tsv").write_text("Report\t1.0\t1\t0\n")
        self.base["agent"] = {"starts": {}}
        event = dict(event="ohmyrasp-java17-agent-start", kind="lifecycle", startup_mode="block", java_version="17.0.12")
        (folder / "block" / "events.jsonl").write_text(json.dumps(event) + "\n")
        (folder / "block" / "test.console.log").write_text("Tests complete\n")
        return folder

    def test_full_comparison_requires_two_unfiltered_receipts(self):
        self.assertEqual(self.report("candidate", require_full=True), (False, "unknown-test-scope"))
        self.arm["selected_classes"] = self.base["selected_classes"] = ["Report"]
        self.assertEqual(self.report("candidate"), (True, "clean"))
        self.assertEqual(self.report("candidate", require_full=True), (False, "filtered-tests"))
        self.arm["selected_classes"] = None
        self.assertEqual(self.report("candidate", require_full=True), (False, "filtered-tests"))
        self.full_receipts()
        self.assertEqual(self.report("candidate", require_full=True), (True, "clean"))
        self.arm["tests"]["unmarked_report_files"] = 1
        self.assertEqual(self.report("candidate", require_full=True), (False, "unmarked-reports"))

    def test_full_pair_requires_a_real_baseline_and_all_occurrences(self):
        self.full_receipts()
        self.base["agent"]["starts"] = {"java17": 1}
        self.assertEqual(self.report("candidate", require_full=True), (False, "invalid-full-evidence"))
        self.base["agent"]["starts"] = {}
        for cases in self.cases.values():
            cases.clear()
        self.assertEqual(self.report("candidate", require_full=True), (False, "invalid-full-evidence"))

    def test_even_a_skipped_suite_without_a_marker_needs_review(self):
        folder = self.full_receipts()
        file = folder / "TEST-Disabled.xml"
        file.write_text('<testsuite name="Disabled"><properties/><testcase name="conditional">'
                        '<skipped message="Disabled on this JRE"/></testcase></testsuite>')
        reports = {}
        totals, cases, counts = corpus.parse_reports([file], "block", folder, unmarked_reports=reports)
        self.assertEqual(reports, {"TEST-Disabled.xml": {"total": 1, "skipped": 1}})
        self.assertEqual(counts["unmarked_report_files"], 1)
        self.assertEqual(totals["passed"], 0)
        self.assertEqual(list(cases.values()), ["skipped"])
        self.arm["unmarked_reports"] = reports
        self.arm["tests"] = self.arm["tests"] | counts
        self.assertEqual(self.report("candidate", require_full=True), (False, "unmarked-reports"))

    def test_full_pair_needs_original_class_and_runtime_evidence(self):
        block = self.full_receipts() / "block"
        for path, suffix in ((block / "events.jsonl", '{"diagnostic":"hook_failure"}\n'),
                             (block / "test.console.log", "[OHMYRASP] These classes are not watched, because they could not be changed: [shop.Widget]\n"),
                             (block / "classes.tsv", "Different\t0\t0\t0\n")):
            saved = path.read_text()
            with self.subTest(file=path.name):
                path.write_text(saved + suffix)
                self.assertEqual(self.report("candidate", require_full=True), (False, "invalid-full-evidence"))
                path.unlink()
                self.assertEqual(self.report("candidate", require_full=True), (False, "invalid-full-evidence"))
                path.write_text(saved)
        self.assertEqual(self.report("candidate", require_full=True), (True, "clean"))

    def test_crashed_surefire_fork_invalidates_matching_partial_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "test.console.log"
            self.assertIsNone(corpus.scan_console(log)[1])
            log.write_text("Example message: The forked VM terminated without properly saying goodbye.\n")
            self.assertFalse(corpus.scan_console(log)[1])
            log.write_text("org.apache.maven.surefire.booter.SurefireBooterForkException: ExecutionException "
                           "The forked VM terminated without properly saying goodbye. VM crash or System.exit called?\n")
            self.base["test_fork_crashed"] = corpus.scan_console(log)[1]
            self.assertEqual(self.report("candidate"), (False, "test-fork-crashed"))

    def test_gradle_executor_exit_invalidates_matching_reports_even_if_wrapper_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "test.console.log"
            log.write_text("   > Process 'Gradle Test Executor 3' finished with non-zero exit value 42\n"
                           "* What went wrong:\nExecution failed for task ':connect:runtime:test'.\n"
                           "> Test process encountered an unexpected problem.\n"
                           "   > Process 'Gradle Test Executor 4' finished with non-zero exit value 137 (SIGKILL)\n")
            exits = []
            _, surefire_crash = corpus.scan_console(log, worker_exits=exits)
            self.assertFalse(surefire_crash)
            self.assertEqual([{"task": ":connect:runtime:test", "executor": 4, "exit_code": 137}], exits)
            self.base["gradle_worker_exits"] = exits
            self.assertEqual(self.report("candidate"), (False, "test-fork-crashed"))

    def test_platform_ids_cannot_hide_a_missing_native_or_xml_case(self):
        self.app["junit_platform_ids"] = True
        listener = {"platform-listener.jar": "listener", "platform-init.gradle": "init"}
        for sample in (self.base, self.arm):
            sample["platform_listener"] = listener
            sample["platform_ids"] = {"state": "observed", "identities_sha256": "ids", "xml_identities_sha256": "bound",
                                      "linked_xml_cases": 1, "xml_occurrences": 1}
        self.cases["block"] = {"Report#renamed": "passed"}
        self.assertEqual(self.report("candidate"), (False, "matched-tests-different-labels"))
        self.arm["platform_ids"]["xml_identities_sha256"] = "other-xml"
        self.assertEqual(self.report("candidate"), (False, "uncompared-tests"))
        self.cases["block"] = self.cases["baseline"]
        self.arm["platform_ids"]["identities_sha256"] = "other-id"
        self.assertEqual(self.report("candidate"), (False, "platform-identities-different"))
        self.arm["platform_ids"] = {"state":"missing"}
        self.assertEqual(self.report("candidate"), (False, "platform-identities-incomplete"))

    def test_archived_source_evidence_must_match_on_both_arms(self):
        observed = {"state": "observed", "commit": self.app["ref"], "patch_sha256": None}
        self.arm["source_tree"] = observed
        self.assertEqual(self.report("candidate"), (False, "source-tree-unobserved"))
        self.base["source_tree"] = observed
        self.assertEqual(self.report("candidate"), (True, "clean"))
        self.base["source_tree"] = self.arm["source_tree"] = dict(observed, commit="another")
        self.assertEqual(self.report("candidate"), (False, "different-source-tree"))

    def test_quiet_jfr_settings_must_agree_between_arms(self):
        self.base["quiet_jfr_startup"] = True
        self.assertEqual(self.report("candidate"), (False, "different-jvm-capture"))

    def test_argument_file_preserves_child_protection_and_recording(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            flags = corpus.arm_environment("block")["JAVA_TOOL_OPTIONS"]
            options = flags + " -XX:StartFlightRecording=name=corpus,settings=/collector.jfc"
            path = corpus.java_arguments(root, options)
            self.assertEqual(options.split() + ["-Xshare:off", "-Dohmyrasp.banner=false"],
                             path.read_text().splitlines())
            with self.assertRaises(ValueError):
                corpus.java_arguments(root, flags + " @unexpected-file")
            self.assertEqual(0, corpus.java_launches(root))
            for lines, count in [("31\n32\n", 2), ("31\n31\n", 0), ("31\nprivate\n", 0), ("", 0)]:
                (root / "java-launches.txt").write_text(lines)
                self.assertEqual(count, corpus.java_launches(root))

    def test_each_child_needs_a_startup_event_and_the_original_checks_still_apply(self):
        self.arm["java_launches"] = 1
        self.assertEqual(self.report("candidate"), (False, "unverified-java-launches"))
        self.base["java_launches"] = 1
        self.assertEqual(self.report("candidate"), (True, "clean"))
        self.arm["java_launches"] = 3
        self.assertEqual(self.report("candidate"), (False, "unverified-java-launches"))
        self.arm["agent"]["starts"] = {"java17": 3}
        self.arm["agent"]["startup_modes"] = {"monitor": 3}
        self.assertEqual(self.report("candidate"), (False, "wrong-mode"))

    def test_same_failing_methods_cannot_mask_different_assertion_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "report.xml"
            def digest(message):
                path.write_text('<testsuite><testcase classname="Report" name="list">'
                                '<failure type="AssertionError" message="' + message + '"/>'
                                '</testcase></testsuite>')
                messages = []
                corpus.parse_reports([path], "block", root, failure_messages=messages)
                self.assertEqual(1, len(messages))
                return corpus.failure_digest(messages)
            self.base["failure_messages_sha256"] = self.arm["failure_messages_sha256"] = digest("expected 50, got 51")
            for cases in self.cases.values():
                cases["Report#list"] = "failed"
            self.assertEqual(self.report("candidate"), (False, "shared-failures"))
            self.arm["failure_messages_sha256"] = digest("expected 50, got 53")
            self.assertEqual(self.report("candidate"), (False, "different-failure-messages"))
            self.assertEqual(corpus.failure_digest(["1"*64, "2"*64]), corpus.failure_digest(["2"*64, "1"*64]))
            self.assertNotEqual(corpus.failure_digest(["1"*64]), corpus.failure_digest(["1"*64, "1"*64]))

    def test_multi_command_workloads_run_remaining_steps_and_keep_earlier_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt = root / "steps with spaces.tsv"
            steps = ["exit 3", "printf 'ran\\n' > marker", "exit 7", "true"]
            command = corpus.test_command(steps, receipt)
            result = subprocess.run(["bash", "-c", command], cwd=root)
            self.assertEqual(result.returncode, 7)
            self.assertEqual((root / "marker").read_text(), "ran\n")
            self.assertEqual(corpus.step_exits(receipt, 4), [3, 0, 7, 0])
            receipt.write_text("1\t0\n")
            self.assertEqual(corpus.step_exits(receipt, 2), [0, None])
            receipt.write_text("2\t0\n")
            with self.assertRaisesRegex(ValueError, "Invalid test command receipt"):
                corpus.step_exits(receipt, 2)

    def test_successful_outer_exit_cannot_certify_missing_or_failed_test_steps(self):
        self.app["test"] = ["one", "two"]
        for side in (self.arm, self.base):
            side["command"] = self.app["test"]
            side["test_step_exits"] = [0, 0]
        self.assertEqual(self.report("candidate"), (True, "clean"))
        for statuses in ([1, 0], [0, None], None):
            self.arm["test_step_exits"] = statuses
            self.assertEqual(self.report("candidate"), (False, "incomplete-test-steps"))

    def test_different_source_and_failed_commands(self):
        self.base["ref"] = "older"
        self.assertEqual(self.report("candidate"), (False, "different-fixture"))
        self.base["ref"] = "ref"
        self.arm["exit_code"] = 1
        self.assertEqual(self.report("candidate"), (False, "command-failed"))

    def test_equal_class_totals_do_not_prove_the_same_tests_ran(self):
        self.cases["block"] = {"Report#replacement": "passed"}
        self.assertEqual(self.report("candidate"), (False, "uncompared-tests"))

    def test_unreadable_xml_cannot_certify_a_clean_run(self):
        self.base["tests"]["unreadable_report_files"] = 1
        self.assertEqual(self.report("candidate"), (False, "unreadable-reports"))

    def test_image_tags_alone_do_not_match_when_image_ids_differ(self):
        self.base["image_id"] = "sha256:baseline"
        self.arm["image_id"] = "sha256:updated"
        self.assertEqual(self.report("candidate"), (False, "different-image"))

    def test_missing_image_identity_cannot_certify_a_clean_run(self):
        del self.base["image_id"]
        self.assertEqual(self.report("candidate"), (False, "missing-image-identity"))
        del self.arm["image_id"]
        self.assertEqual(self.report("candidate"), (False, "missing-image-identity"))
        self.base["image_manifest"] = "linux-amd64"
        self.assertEqual(self.report("candidate"), (False, "missing-image-identity"))
        self.arm["image_manifest"] = "linux-amd64"
        self.assertEqual(self.report("candidate"), (True, "clean"))

    def test_different_indices_with_the_same_selected_runtime_are_comparable(self):
        self.base.update(image_id="index-before", image_manifest="linux-amd64")
        self.arm.update(image_id="index-after", image_manifest="linux-amd64")
        self.assertEqual(self.report("candidate"), (True, "clean"))
        self.arm["image_manifest"] = "linux-arm64"
        self.assertEqual(self.report("candidate"), (False, "different-image"))

    def test_receipts_must_include_the_requested_jdk_even_if_the_agent_started_on_another(self):
        self.app["java"] = 25
        self.arm["agent"].update(starts={"java21": 1}, startup_versions={"21.0.9": 1})
        self.assertEqual(self.report("candidate"), (False, "target-runtime-not-observed"))
        self.arm["agent"]["startup_versions"]["25-ea"] = 1
        self.assertEqual(self.report("candidate"), (True, "clean"))
        del self.arm["agent"]["startup_versions"]
        self.assertEqual(self.report("candidate"), (False, "missing-runtime-evidence"))

    def test_older_summary_recovers_jdk8_startup_from_archived_event(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(corpus, "RESULTS", Path(tmp)):
            out = Path(tmp) / "reports" / "block"
            out.mkdir(parents=True)
            (out / "summary.json").write_text(json.dumps({"agent": {}}))
            (out / "tests.json").write_text("{}")
            event = {"event": "ohmyrasp-java8-agent-start", "java_version": "1.8.0_472", "startup_mode": "block"}
            (out / "events.jsonl").write_text(json.dumps(event) + "\n")
            sampled, _ = corpus.load_arm("reports", "block")
            self.app["java"] = 8
            self.arm["agent"].update(sampled["agent"])
            self.assertEqual(self.report("candidate"), (True, "clean"))

    def test_testcontainers_api_uses_the_default_within_the_engine_range(self):
        for minimum, maximum, expected in [("1.24", "1.52", "1.32"), ("1.44", "1.52", "1.44"),
                                           ("1.20", "1.31", "1.31")]:
            with self.subTest(minimum=minimum, maximum=maximum):
                server = json.dumps({"MinAPIVersion": minimum, "ApiVersion": maximum})
                with patch.object(corpus.subprocess, "check_output", return_value=server):
                    self.assertEqual(corpus.docker_api_for_tests("1.32", Path("/var/run/docker.sock")), expected)

    def test_testcontainers_arms_need_matching_api_receipts(self):
        self.app["testcontainers_api"] = "1.32"
        self.assertEqual(self.report("candidate"), (False, "unmatched-docker-api"))
        self.base["testcontainers_api"] = "1.32"
        self.arm["testcontainers_api"] = "1.44"
        self.assertEqual(self.report("candidate"), (False, "unmatched-docker-api"))
        self.base["testcontainers_api"] = "1.44"
        self.assertEqual(self.report("candidate"), (True, "clean"))

    def test_resource_limits_must_match_between_arms_and_at_exit(self):
        self.base["container_limits"] = {"Memory": 4096, "NanoCpus": 1000000000}
        self.arm["container_limits"] = {"Memory": 8192, "NanoCpus": 1000000000}
        self.assertEqual(self.report("candidate"), (False, "different-container-limits"))
        self.arm["container_limits"] = dict(self.base["container_limits"])
        self.assertEqual(self.report("candidate"), (True, "clean"))
        self.arm["container_end_limits"] = {"Memory": 8192, "NanoCpus": 1000000000}
        self.assertEqual(self.report("candidate"), (False, "container-limits-changed"))
        self.arm["container_end_limits"] = dict(self.base["container_limits"])
        self.arm["jvm_budget"] = ["-XX:ActiveProcessorCount=1"]
        self.assertEqual(self.report("candidate"), (False, "different-jvm-budget"))

    def test_socket_reservation_rejects_both_socket_modes_before_measurement(self):
        with patch.object(corpus, "docker_socket_allowed", return_value=False):
            for mode in (True, "test"):
                error = io.StringIO()
                with contextlib.redirect_stderr(error), self.assertRaises(SystemExit) as failure:
                    corpus.check_socket_access({"name": "scheduled", "docker_socket": mode})
                self.assertEqual(failure.exception.code, 2)
                self.assertIn("private test host", error.getvalue())
            corpus.check_socket_access({"name": "ordinary", "docker_socket": False})
            corpus.check_socket_access({"name": "prepare-only", "docker_socket": "test"}, "prepare")
        with patch.object(corpus, "docker_socket_allowed", return_value=True):
            corpus.check_socket_access({"name": "scheduled", "docker_socket": "test"})

    def test_host_budget_builds_memory_swap_and_cpu_args_together(self):
        self.assertEqual(corpus.budget_docker_args({}), [])
        args = corpus.budget_docker_args({"corpusMemoryMiB": 1024, "corpusCpus": 2, "corpusMaxApps": 1})
        self.assertEqual(args, ["--memory", "1024m", "--memory-swap", "1024m", "--cpus", "2"])
        self.assertEqual(corpus.budget_jvm_options({"corpusMemoryMiB": 1024, "corpusCpus": 2}),
                         ["-XX:MaxRAM=1024m", "-XX:ActiveProcessorCount=2"])

    def test_cpu_affinity_preserves_the_quota_and_pairs_the_same_cpus(self):
        def config(cmd, **_kwargs):
            settings = {"ohmyrasp.corpusCpus": "4", "ohmyrasp.corpusCpuSet": "1-2,6,8"}
            return subprocess.CompletedProcess(cmd, int(cmd[-1] not in settings), settings.get(cmd[-1], ""))

        with patch.object(corpus.subprocess, "run", side_effect=config):
            budget = corpus.host_budget.__wrapped__()
        self.assertEqual(corpus.budget_docker_args(budget), ["--cpus", "4", "--cpuset-cpus", "1-2,6,8"])
        self.assertEqual(corpus.budget_jvm_options(budget), ["-XX:ActiveProcessorCount=4"])
        limits = dict(CpusetCpus="1-2,6,8", NanoCpus=4000000000)
        self.base["container_limits"] = corpus.container_limits({"HostConfig": limits})
        self.arm["container_limits"] = corpus.container_limits({"HostConfig": dict(limits, CpusetCpus="0-3")})
        self.assertEqual(self.report("candidate"), (False, "different-container-limits"))
        self.arm["container_limits"] = self.base["container_limits"]
        self.assertEqual(self.report("candidate"), (True, "clean"))

    def test_invalid_cpu_affinity_fails_before_container_creation(self):
        for value in ("", "3-0", "1,", "-1", "0,1 --other", "1-2-3"):
            def config(cmd, **_kwargs):
                return subprocess.CompletedProcess(cmd, int(cmd[-1] != "ohmyrasp.corpusCpuSet"), value)

            with self.subTest(value=value), patch.object(corpus.subprocess, "run", side_effect=config), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                corpus.host_budget.__wrapped__()

    def test_agent_replaced_during_a_run_is_not_clean(self):
        self.arm["agent_changed"] = True
        self.assertEqual(self.report("candidate"), (False, "agent-changed"))

    def test_older_reports_with_repeated_ids_need_more_evidence(self):
        self.base["tests"]["total"] = 3
        self.assertEqual(self.report("candidate"), (False, "missing-repeat-evidence"))

    def test_repeated_names_are_compared_by_report_and_outcome(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = [root / name for name in ("first.xml", "second.xml")]
            for arm, counts in (("baseline", (1, 2)), ("block", (2, 1))):
                for path, count in zip(paths, counts):
                    path.write_text('<testsuite>' + '<testcase classname="Report" name="list"/>' * count
                                    + '</testsuite>')
                totals, cases, details = corpus.parse_reports(paths, arm, root)
                sample = self.base if arm == "baseline" else self.arm
                sample["tests"] = {**totals, **details}
                self.cases[arm] = cases
            self.assertEqual(self.report("candidate"), (False, "different-repetitions"))
            self.arm["tests"] = self.base["tests"].copy()
            self.assertEqual(self.report("candidate"), (True, "clean"))

    def test_each_database_arm_sees_the_prepared_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            src = cache / "template"
            db = src / "runtime" / "data" / "db"
            db.parent.mkdir(parents=True)
            db.write_bytes(b"original")
            self.app["prepared_fixture"] = "runtime/data"
            received = []
            def write_database(app, arm, checkout, agent, receipt):
                arm_db = checkout / "runtime" / "data" / "db"
                self.assertEqual(arm_db.read_bytes(), b"original")
                received.append(receipt)
                arm_db.write_bytes(arm.encode())
            with patch.object(corpus, "CACHE", cache), patch.object(corpus, "measure_arm", write_database):
                for arm in ("baseline", "block"):
                    corpus.run_arm(self.app, arm, src, None)
            self.assertEqual(db.read_bytes(), b"original")
            self.assertEqual(received[0], received[1])
            self.assertEqual(received[0]["file_count"], 1)
            self.assertEqual(list(cache.iterdir()), [src])

    def test_file_pattern_identifies_compiled_inputs_in_multiple_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            first = src / "client/target/classes/example/Client.class"
            second = src / "server/target/test-classes/ServerTest.class"
            for path in (first, second):
                path.parent.mkdir(parents=True)
                path.write_bytes(b"original")
            pattern = "**/target/**/*.class"
            original = corpus.fixture_receipt(src, pattern)
            self.assertEqual((original["file_count"], original["bytes"]), (2, 16))
            (src / "unrelated.class").write_bytes(b"other")
            self.assertEqual(corpus.fixture_receipt(src, pattern), original)
            second.write_bytes(b"recompiled")
            self.assertNotEqual(corpus.fixture_receipt(src, pattern)["sha256"], original["sha256"])

    def test_verified_aggregate_does_not_count_a_second_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            detail, aggregate = root / "inventory.xml", root / "all.xml"
            suite = ('<testsuite name="inventory" hostname="corpus-block" timestamp="start">'
                     '<testcase classname="Inventory" name="total" time="0.2"><failure type="error" '
                     'message="wrong quantity"/></testcase></testsuite>')
            detail.write_text(suite)
            aggregate.write_text("<testsuites>" + suite + "</testsuites>")
            files = [aggregate, detail]
            legacy, _, _ = corpus.parse_reports(files, "block", root)
            totals, _, counts = corpus.parse_reports(files, "block", root, aggregate_report="all.xml")
            self.assertEqual((legacy["total"], totals["total"], totals["failed"]), (2, 1, 1))
            self.assertEqual(counts["aggregate_report_status"], "matched")
            aggregate.write_text("<testsuites>" + suite.replace('time="0.2"', 'time="0.3"') + "</testsuites>")
            totals, _, counts = corpus.parse_reports(files, "block", root, aggregate_report="all.xml")
            self.assertEqual(counts["aggregate_report_status"], "different")
            self.app["aggregate_report"] = "all.xml"
            self.arm["tests"] = dict(self.arm["tests"], aggregate_report_status="different")
            self.assertEqual(self.report("candidate"), (False, "inconsistent-aggregate-report"))
            self.assertEqual(corpus.parse_reports([detail], "block", root, aggregate_report="all.xml")[2]
                             ["aggregate_report_status"], "missing")

    def test_fresh_prepare_leaves_the_cached_database_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cached = root / "cache"
            cached.mkdir()
            def git(*args):
                subprocess.run(["git", "-c", "user.name=Corpus", "-c", "user.email=corpus@example.org", *args],
                               cwd=cached, check=True, stdout=subprocess.DEVNULL)
            git("init", "-q")
            (cached / "seed.properties").write_text("upstream")
            git("add", "seed.properties")
            git("commit", "-qm", "initial seed configuration")
            ref = corpus.git("rev-parse", "HEAD", cwd=cached)
            (cached / "seed.properties").write_text("old setup")
            (cached / "existing.db").write_bytes(b"preserve")
            fresh = corpus.clean_template(cached, root / "fresh", {"repo": str(cached), "ref": ref})
            self.assertEqual((fresh / "seed.properties").read_text(), "upstream")
            self.assertFalse((fresh / "existing.db").exists())
            self.assertEqual((cached / "existing.db").read_bytes(), b"preserve")
            self.assertEqual((cached / "seed.properties").read_text(), "old setup")

    def test_different_or_missing_seeded_database_is_inconclusive(self):
        self.app["prepared_fixture"] = "runtime/data"
        self.assertEqual(self.report("candidate"), (False, "missing-prepared-fixture"))
        self.base["initial_fixture"] = {"path": "runtime/data", "sha256": "original"}
        self.arm["initial_fixture"] = {"path": "runtime/data", "sha256": "after-baseline"}
        self.assertEqual(self.report("candidate"), (False, "different-prepared-fixture"))
        self.arm["initial_fixture"] = self.base["initial_fixture"]
        self.assertEqual(self.report("candidate"), (True, "clean"))

    def test_passing_a_previously_failing_case_is_an_observed_change(self):
        self.cases["baseline"]["Report#edit"] = "failed"
        self.cases["block"]["Report#edit"] = "passed"
        self.base["tests"] = dict(self.base["tests"], total=2)
        self.arm["tests"] = dict(self.arm["tests"], total=2, passed=2)
        self.assertEqual(self.report("candidate"), (False, "different-outcomes"))
        self.arm["detections"] = [{"count": 1, "rule": "sample", "action": "log"}]
        self.assertEqual(self.report("candidate"), (False, "different-outcomes"))

    def test_extra_passing_case_is_visible_even_when_all_baseline_tests_pass(self):
        self.cases["block"]["Report#extra"] = "passed"
        self.arm["tests"] = dict(self.arm["tests"], total=2, passed=2)
        self.assertEqual(self.report("candidate"), (False, "different-outcomes"))

    def test_nonblocking_receipts_still_need_assessment(self):
        self.arm["detections"] = [{"count": 1, "rule": "sample", "action": "log"}]
        self.assertEqual(self.report("candidate"), (False, "recorded-only"))
