import contextlib
import io
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import offline_acceptance as replay
from policy_comparison import SCENARIOS


class AcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.jar = self.root / "agent.jar"
        self.jar.write_bytes(b"reference")
        self.golden = {"rule|": {i: [True, "rule", "LOG"] for i in SCENARIOS}}
        # Packs from December 2026 also hold the decisions 0 to 3 of an agent that no longer exists.
        recorded = {"rule|": {str(i): [True, "rule", "LOG"] for i in range(8)}}
        self.pack = {
            "schema": 1, "reference_sha256": replay.sha(b"reference"), "smoke": {},
            "cases": {"app/report": {"status": "recorded-only", "paired": True, "tests": 2, "blocked": 0, "observations": ["rule|"]},
                      "advisory/example": {"status": "passed", "observations": [], "shared_sources": True}},
            "expected": recorded,
        }

    def run_cases(self, cases, table, gate="behavior", rule=None, measurements=None, group=None):
        data = json.dumps(self.pack).encode()
        path = self.root / (replay.sha(data) + ".json")
        path.write_bytes(data)
        with patch.object(replay, "policy_table", return_value=table), contextlib.redirect_stdout(io.StringIO()) as out:
            code = replay.check(SimpleNamespace(jar=self.jar, java="java", pack=path, case=cases, gate=gate, rule=rule, measurements=measurements, group=group))
        return code, json.loads(out.getvalue())

    def test_changed_candidate_cannot_inherit_application_result(self):
        self.assertEqual(0, self.run_cases(["app/report"], self.golden)[0])
        self.jar.write_bytes(b"new candidate")
        code, result = self.run_cases(["app/report"], self.golden)
        self.assertEqual(2, code)
        self.assertEqual("unverified", result["cases"]["app/report"]["behavior"])

    def test_independent_readers_overlap_and_keep_their_results(self):
        started = Barrier(2, timeout=5)

        def reader(result):
            def run():
                started.wait()
                return result
            return run

        checks = {"policy": reader({"allow": 1}), "classifier": reader(({}, {}))}
        values, timings = replay.run_checks(checks)
        self.assertEqual(list(values), list(checks))
        self.assertEqual(values, {"policy": {"allow": 1}, "classifier": ({}, {})})
        self.assertEqual(list(timings), list(checks))
        self.assertTrue(all(t >= 0 for t in timings.values()))

    def test_failed_reader_cannot_produce_a_partial_verdict(self):
        with patch.object(replay.archive_reads, "replay", side_effect=ValueError("missing input")):
            with self.assertRaisesRegex(ValueError, "missing input"):
                self.run_cases(["app/report"], self.golden)

    def test_independent_measurements_bind_only_formal_pairs_and_never_change_the_policy_inputs(self):
        self.jar.write_bytes(b"next build")
        self.pack["application_ledger_sha256"] = "a" * 64
        phases = dict(baseline="b" * 64, block="c" * 64)
        record = dict(status="clean", paired=True, run="20261212T083520Z-348e1ca042a9",
                      tests=10, blocked=0, observations=["another_rule|"], receipt_sha256="d" * 64,
                      phase_sha256=phases, worker_options=dict(phase_sha256=phases, baseline={"mismatched_workers": 0},
                                                             block={"mismatched_workers": 0}))
        receipt = dict(schema=1, reference_sha256=replay.sha(self.jar.read_bytes()), cases={"app/report": record},
                       basis_ledger_sha256="a" * 64, application_ledger_sha256="e" * 64)

        def measure(**changes):
            raw = json.dumps(receipt | changes).encode()
            path = self.root / (replay.sha(raw) + ".json")
            path.write_bytes(raw)
            return self.run_cases(["app/report"], self.golden, measurements=path)

        code, report = measure()
        self.assertEqual(0, code)
        row = report["cases"]["app/report"]
        self.assertEqual(("recorded-only", "clean", 2, 10), (row["reference_status"], row["behavior"],
                                                             row["reference_tests"], row["measured_tests"]))
        self.assertEqual(["rule"], row["rules"])
        self.assertEqual(2, measure(reference_sha256="9" * 64)[0])
        self.assertEqual(2, measure(cases={"app/report": dict(paired=False, status="not-run")})[0])
        record["worker_options"]["block"]["mismatched_workers"] = 1
        self.assertEqual(1, measure()[0])
        for extra in (dict(basis_ledger_sha256="f" * 64), dict(cases={"sample/report": record}),
                      dict(cases={"app/report": record, "advisory/example": record})):
            with self.assertRaises(ValueError):
                measure(**extra)
        record["phase_sha256"] = dict(phases, baseline="1" * 64)
        with self.assertRaisesRegex(ValueError, "Unbound application"):
            measure()

    def test_advanced_reference_ledger_reuses_only_the_exact_frozen_bytes(self):
        old = b'{"original":true}'
        checksum = replay.sha(old)
        current = self.root / "application-set.json"
        current.write_bytes(old)
        read = replay.application_measurements.reference_ledger
        self.assertEqual({"original": True}, read(self.root, checksum))
        current.write_bytes(b'{"new":true}')
        with self.assertRaisesRegex(ValueError, "frozen"):
            read(self.root, checksum)
        archived = self.root / "cohort-history" / ("application-set-" + checksum + ".json")
        archived.parent.mkdir()
        archived.write_bytes(old)
        self.assertEqual({"original": True}, read(self.root, checksum))
        archived.write_bytes(current.read_bytes())
        with self.assertRaisesRegex(ValueError, "frozen"):
            read(self.root, checksum)
        archived.unlink()
        current.write_bytes(old + b" ")
        archived.symlink_to(current)
        with self.assertRaisesRegex(ValueError, "Redirected"):
            read(self.root, checksum)
        with self.assertRaisesRegex(ValueError, "digest"):
            read(self.root, "../invalid")

    def test_select_cohort_without_changing_individual_case_verdicts(self):
        code, apps = self.run_cases(None, self.golden, group="applications")
        self.assertEqual((0, "applications", {"app/report"}), (code, apps["selection"], set(apps["cases"])))
        code, advisories = self.run_cases(None, {}, gate="replay", group="advisories")
        self.assertEqual((2, "advisories", {"advisory/example"}),
                         (code, advisories["selection"], set(advisories["cases"])))

    def test_insufficient_baseline_cannot_establish_an_application_difference(self):
        for reason in ("baseline-too-small", "baseline-timed-out"):
            self.pack["cases"]["app/report"]["status"] = reason
            self.assertEqual(2, self.run_cases(["app/report"], self.golden)[0])

    def test_measured_subset_is_counted_separately_and_cannot_upgrade_the_original(self):
        self.jar.write_bytes(b"another measured build")
        self.pack["application_ledger_sha256"] = "a" * 64
        run = "20261212T123456Z-123456789abc"
        phases = dict(baseline="b" * 64, block="d" * 64)
        one = dict(application="report", paired=True, run=run, status="clean", tests=8, blocked=0,
                   receipt_sha256="1" * 64, workload_sha256="f" * 64, phase_sha256=phases,
                   worker_options=dict(phase_sha256=phases, baseline={"mismatched_workers": 0},
                                       block={"mismatched_workers": 0}))
        key = "sample/report/" + run
        receipt = dict(schema=1, reference_sha256=replay.sha(self.jar.read_bytes()), samples={key: one},
                       cases={"app/report": dict(paired=False, status="not-run")},
                       basis_ledger_sha256="a" * 64, application_ledger_sha256="e" * 64)
        raw = json.dumps(receipt).encode()
        path = self.root / (replay.sha(raw) + ".json")
        path.write_bytes(raw)
        code, report = self.run_cases(None, self.golden, group="applications", measurements=path)
        self.assertEqual(2, code)
        original = report["cases"]["app/report"]
        self.assertEqual("unverified", original["behavior"])
        self.assertEqual("clean", original["measured_samples"][run]["behavior"])
        self.assertEqual({"clean": 1}, replay.acceptance_layers.summary(report)["supplemental_behavior_counts"])
        for bad in (dict(application="other"), dict(run="20261201T123456Z-123456789abc"), dict(workload_sha256="")):
            with self.assertRaisesRegex(ValueError, "supplemental"):
                replay.application_measurements.validate(dict(receipt, samples={key: one | bad}),
                                                         self.pack, receipt["reference_sha256"])

        # No full test has run. The same build's partial failure must still be visible.
        one["status"] = "command-failed"
        raw = json.dumps(receipt).encode()
        path = self.root / (replay.sha(raw) + ".json")
        path.write_bytes(raw)
        self.assertEqual(1, self.run_cases(None, self.golden, group="applications", measurements=path)[0])
        self.assertEqual(0, self.run_cases(["app/report"], self.golden, gate="replay", measurements=path)[0])
        code, report = self.run_cases(None, self.golden, rule="rule", measurements=path)
        self.assertEqual(2, code)
        self.assertNotIn("measured_samples", report["cases"]["app/report"])

    def test_changed_policy_reports_scenario_even_on_new_jar(self):
        current = json.loads(json.dumps(self.golden))
        current["rule|"]["6"][-1] = "BLOCK"
        self.jar.write_bytes(b"changed")
        code, result = self.run_cases(["app/report"], current)
        self.assertEqual(1, code)
        self.assertEqual(["rule|"], result["cases"]["app/report"]["changed_pairs"])
        self.assertEqual("BLOCK", result["changes"]["rule|"]["6"]["candidate"][-1])

    def test_gradle_display_reconciliation_applies_only_to_measured_successful_occurrences(self):
        row = self.pack["cases"]["app/report"]
        row.update(status="uncompared-tests", run="original", new_failures=[],
                   outcome_changes={"reports#one": {"baseline": "passed", "observed": None},
                                    "reports#two": {"baseline": None, "observed": "passed"}})
        row["gradle_identities"] = dict(schema=replay.GRADLE_IDENTITY_SCHEMA, status="different-display-labels", run="original",
            matching_gradle_version=True, executed_tasks_confirmed=True,
            xml_outcome_changes_sha256=replay.sha(replay.cohort_audit.encode(row["outcome_changes"])),
            candidate_sha256=self.pack["reference_sha256"], outcome_counts={arm: {"SUCCESS": 2} for arm in ("baseline", "block")})
        code, report = self.run_cases(["app/report"], self.golden)
        self.assertEqual(0, code)
        measured = report["cases"]["app/report"]
        self.assertEqual(("uncompared-tests", "matched-tests-different-labels"),
                         (measured["reference_status"], measured["behavior"]))
        for key in ("matching_gradle_version", "executed_tasks_confirmed", "xml_outcome_changes_sha256"):
            original = row["gradle_identities"].pop(key)
            self.assertEqual(1, self.run_cases(["app/report"], self.golden)[0])
            row["gradle_identities"][key] = original
        row["status"] = "command-failed"
        self.assertEqual(1, self.run_cases(["app/report"], self.golden)[0])
        row.update(status="uncompared-tests", blocked=1)
        self.assertEqual(1, self.run_cases(["app/report"], self.golden)[0])
        row["blocked"] = 0
        row["gradle_identities"]["outcome_counts"]["baseline"] = {"SUCCESS": 1, "SKIPPED": 1}
        self.assertEqual(1, self.run_cases(["app/report"], self.golden)[0])
        self.jar.write_bytes(b"another build")
        self.assertEqual(2, self.run_cases(["app/report"], self.golden)[0])

    def test_missing_advisory_inputs_preserve_uncertainty(self):
        code, result = self.run_cases(["advisory/example"], {})
        self.assertEqual(2, code)
        row = result["cases"]["advisory/example"]
        self.assertEqual(("no-input", "unverified", True), (row["policy"], row["behavior"], row["shared_sources"]))

    def test_replay_gate_can_pass_across_builds_without_claiming_behavior(self):
        self.jar.write_bytes(b"new")
        code, result = self.run_cases(None, self.golden, gate="replay", rule="rule")
        self.assertEqual(0, code)
        self.assertEqual(["app/report"], list(result["cases"]))
        self.assertEqual("unverified", result["cases"]["app/report"]["behavior"])
        self.assertEqual(2, self.run_cases(["advisory/example"], {}, gate="replay")[0])

    def test_unrecognized_rule_cannot_pass_replay_by_agreeing_with_itself(self):
        unknown = {"rule|": {i: [False, "rule", "LOG"] for i in SCENARIOS}}
        self.pack["expected"] = unknown
        code, result = self.run_cases(["app/report"], unknown, gate="replay")
        self.assertEqual(2, code)
        self.assertEqual({"unknown-rule": 1}, result["replay_counts"])
        self.assertEqual(["rule|"], result["cases"]["app/report"]["unknown_pairs"])

    def test_classifier_regression_names_the_input_even_when_policy_agrees(self):
        self.pack["cases"]["app/spring-boot"] = self.pack["cases"]["app/report"]
        self.pack["smoke"] = {"Lw==|empty": "-"}
        with patch.object(replay, "classify_smoke", return_value={"Lw==|empty": "unexpected"}):
            code, result = self.run_cases(["app/spring-boot"], self.golden, gate="replay")
        self.assertEqual(1, code)
        row = result["cases"]["app/spring-boot"]
        self.assertEqual(("equal", "changed"), (row["policy"], row["replay_status"]))
        self.assertEqual({"reference": "-", "candidate": "unexpected"},
                         row["credential_classifier"]["differences"]["Lw==|empty"])

    def test_direct_jetty_hook_catches_a_regression_without_a_formal_pair(self):
        fixture = {"expected": [["allow", "source_webroot"], ["allow", "source_webroot"]]}
        fixture["expected_events"] = [["log", "source_webroot"]]
        self.pack["jetty"] = fixture
        self.pack["cases"]["app/jetty"] = {"status": "not-run", "observations": [], "paired": False}
        with patch.object(replay.jetty_fixture, "replay", return_value=(fixture["expected"], fixture["expected_events"])):
            code, result = self.run_cases(None, {}, gate="replay", rule="writeFile_script")
        self.assertEqual(0, code)
        self.assertEqual({"equal": 1}, result["replay_counts"])
        self.assertEqual("unverified", result["cases"]["app/jetty"]["behavior"])
        with patch.object(replay.jetty_fixture, "replay", return_value=([fixture["expected"][0], ["block", "webroot_script"]], [])):
            code, result = self.run_cases(["app/jetty"], {}, gate="replay")
        self.assertEqual(1, code)
        self.assertEqual(2, result["cases"]["app/jetty"]["fixture_write_hook"]["differences"][0]["write"])

        with patch.object(replay.jetty_fixture, "replay", return_value=(fixture["expected"], [])):
            code, result = self.run_cases(["app/jetty"], {}, gate="replay")
        self.assertEqual(1, code)
        self.assertEqual("changed", result["cases"]["app/jetty"]["replay_status"])
        self.assertEqual([], result["cases"]["app/jetty"]["fixture_write_hook"]["candidate_events"])

    def test_timeout_fails_closed(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            status = replay.bounded_command([sys.executable, "-c", "import time; time.sleep(10)"], 0.1)
        self.assertEqual(3, status)
        self.assertEqual("timeout", json.loads(out.getvalue())["status"])

    def test_parent_agent_does_not_cover_a_worker_with_missing_or_wrong_options(self):
        sample = self.pack["cases"]["app/report"]
        parent = "8\t1000\tother\ttrue\tfalse\ttrue"
        worker = "9\t1100\tsurefire-test\tfalse\tfalse\ttrue"
        base = "9\t200\tsurefire-test\tfalse\ttrue\tfalse"
        sample["worker_options"] = {
            "block": replay.worker_options.summarize("block", [parent, worker, worker, "unreadable"]),
            "baseline": replay.worker_options.summarize("baseline", [base]),
        }
        code, result = self.run_cases(["app/report"], self.golden)
        self.assertEqual(1, code)
        case = result["cases"]["app/report"]
        self.assertEqual("worker-options-mismatch", case["behavior"])
        self.assertEqual(1, case["reference_worker_options"]["block"]["worker_jvms"])
        self.assertEqual(1, case["reference_worker_options"]["block"]["other_entrypoint_jvms"])
        self.assertEqual(0, case["reference_worker_options"]["block"]["candidate_option"])
        self.assertEqual({"unreadable": 1}, case["reference_worker_options"]["block"]["unavailable"])
        self.jar.write_bytes(b"new jar")
        self.assertEqual("unverified", self.run_cases(["app/report"], self.golden)[1]["cases"]["app/report"]["behavior"])

    def test_worker_records_with_same_pid_and_different_boot_times_are_distinct(self):
        rows = ["5\t10\tgradle-test\ttrue\tfalse\ttrue", "5\t20\tgradle-test\ttrue\ttrue\tfalse"]
        view = replay.worker_options.summarize("block", rows)
        self.assertEqual((2, 1), (view["worker_jvms"], view["mismatched_workers"]))
        with self.assertRaises(ValueError):
            replay.worker_options.summarize("block", [rows[0], rows[1].replace("\t20\t","\t10\t")])

    def test_recorded_jvm_with_missing_entrypoint_is_distinct_from_an_unreadable_recording(self):
        view = replay.worker_options.summarize("block", ["17\t19500\tunknown\ttrue\tfalse\ttrue", "unreadable"])
        self.assertEqual(0, view["worker_jvms"])
        self.assertEqual(1, view["unknown_entrypoint_jvms"])
        self.assertEqual({"unreadable": 1}, view["unavailable"])

    def test_supplemental_success_cannot_turn_a_missing_original_into_a_pass(self):
        key = "sample/report/20261201T000000Z-aaaaaaaaaaaa"
        self.pack["samples"] = {key: dict(self.pack["cases"]["app/report"], application="report",
                                          workload_sha256="f"*64, description="Ordinary report subset")}
        self.pack["cases"]["app/report"] = {"status": "not-run", "observations": [], "paired": False}
        code, result = self.run_cases(None, {})
        self.assertEqual(2, code)
        self.assertNotIn(key, result["cases"])
        app = result["cases"]["app/report"]
        self.assertEqual("unverified", app["behavior"])
        self.assertEqual("recorded-only", app["reference_supplemental_runs"][key]["verdict"])
        code, result = self.run_cases([key], self.golden)
        self.assertEqual(0, code)
        self.assertEqual("supplemental", result["cases"][key]["scope"])
        self.jar.write_bytes(b"changed")
        self.assertEqual("unverified", self.run_cases([key], self.golden)[1]["cases"][key]["behavior"])

    def test_tamper_fails_before_replay(self):
        path = self.root / ("0" * 64 + ".json")
        path.write_text("{}")
        with self.assertRaisesRegex(ValueError, "Digest mismatch"):
            replay.read_bound(path, path.stem)
