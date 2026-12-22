"""Current coverage is tied to original observations. Fast tests have separate evidence and scope."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

import coverage_data
import progress
import progress_store
import stages
from application_measurements import worker_options

BUILD = "1" * 64
OLD = "2" * 64
APP = "reporting"
SCENARIO = "app-" + APP
SCRIPT = "sample/java11.sh"
SID = coverage_data.script_id(SCRIPT)
ADVISORY = "advisory-" + SID
RUN = "20261211T120000Z-000000000001"


def pair(run=RUN, **fields):
    ok = dict(xml=True, xmlMatched=True, mismatch=False)
    return dict(dict(state="complete", run=run, verdict="clean", pairedRequested=True, candidateMatched=True,
                     raw=True, baseline=5, protected=5, baseFailed=0, failed=0, blocks=0, events=0, starts=1,
                     rules=[], offline=dict(baseline=ok, block=dict(ok, events=True, eventsMatched=True))), **fields)


def view():
    return dict(updated="2026-12-12T00:00:00+00:00", default=BUILD, apps=[APP], cohorts={BUILD:[APP]},
                builds={BUILD:{APP:[pair()]}, OLD:{APP:[pair(blocks=17)]}}, supplemental={},
                cases={SID:dict(title="Example", product="sample", receipts={OLD:dict(last=["passed"])})},
                layerReports={BUILD:dict(reportSha="a"*64,rows={
                    SCENARIO:dict(kind="app", label=APP),
                    ADVISORY:dict(kind="advisory", label="sample", targets=["CVE-2000-1234"])})})


def read(data):
    with closing(progress_store.build_database(data)) as db:
        return progress_store.project(db)


class ProgressTest(unittest.TestCase):
    def test_command_errors_and_testcase_failures_are_independent(self):
        data = view()
        sample = pair(verdict="command-failed", baseFailed=1, commandExits=dict(baseline=1, block=0))
        data["builds"][BUILD][APP] = [sample]
        card = read(data)["scenarios"][SCENARIO]
        self.assertEqual(card["status"], "baseline")
        self.assertEqual(card["attempts"][0]["commandExits"], dict(baseline=1, protected=0))
        del sample["commandExits"]
        self.assertEqual(read(data)["scenarios"][SCENARIO]["status"], "review")
        sample["commandExits"] = dict(baseline=1, block=1)
        card = read(data)["scenarios"][SCENARIO]
        self.assertEqual(card["status"], "review")
        self.assertIn("测试命令执行失败", card["note"])
        self.assertIn("关闭防护 1，开启防护 1", " ".join(progress.tree([card])))
        sample.update(failed=2)
        self.assertEqual(read(data)["scenarios"][SCENARIO]["status"], "changed")
        sample.update(blocks=1)
        self.assertEqual(read(data)["scenarios"][SCENARIO]["status"], "blocked_unexpected")
        for codes in (dict(baseline=0, block=0), dict(baseline=False, block=1), dict(block=1)):
            sample["commandExits"] = codes
            with self.assertRaises(ValueError):
                read(data)

    def test_missing_output_is_review_only_and_requires_a_selected_pair(self):
        data = view()
        result = data["builds"][BUILD][APP][0]
        result["outputReview"] = dict(distinct=1, phase="c"*64)
        projected = read(data)
        card = projected["scenarios"][SCENARIO]
        self.assertEqual((card["logged"], card["blocked"], card["outputReview"]), (0, 0, 1))
        self.assertEqual(1, projected["totals"]["applications"]["outputReview"])
        self.assertTrue(any("事件文件" in line for line in card["limitations"]))
        result["candidateMatched"] = False
        self.assertNotIn("outputReview", read(data)["scenarios"][SCENARIO])

    def test_no_junit_results_do_not_read_as_zero_failures(self):
        data = view()
        data["supplemental"] = {BUILD: {APP: [
            pair("20261211T122000Z-000000000003", recipe="startup", verdict="baseline-too-small",
                 baseline=0, protected=0, minimumPassed=5)]}}
        row = read(data)["scenarios"][SCENARIO]
        self.assertIn("两组都没有记录到用例结果", row["limitations"][0])
        self.assertNotIn("失败 0 项", row["limitations"][0])
        self.assertEqual((0, 5), (row["has_partial"], row["tests"]))

    def test_container_preparation_uses_a_slot_but_cannot_count_as_a_comparison(self):
        manifest = dict(selected_apps=[APP], runtime_images={})

        def phase():
            return coverage_data.collection_stage(manifest, APP, "block")

        self.assertEqual("queued", phase())
        manifest["runtime_images"] = {"platform": "incomplete"}
        self.assertEqual("queued", phase())
        manifest["runtime_images"]["platform"] = "a" * 64
        self.assertEqual("prepare", phase())
        data = view()
        data["builds"][BUILD][APP] = [pair(state="collecting", liveStage=phase(), protected=None, baseline=None)]
        result = read(data)
        counts = result["totals"]["applications"]
        self.assertEqual((1, 0, 0), (counts["active"], counts["queued"], counts["complete"]))
        self.assertEqual("prepare", result["scenarios"][SCENARIO]["running"])
        manifest["selected_apps"].append("another")
        self.assertEqual("queued", phase())
        manifest["phases"] = {"another/block": {}}
        self.assertEqual("queued", phase())
        for arm, expected in (("prepare", "baseline"), ("baseline", "protected"), ("block", "checking")):
            manifest["phases"][APP + "/" + arm] = {}
            self.assertEqual(expected, phase())

    def test_independent_subsets_keep_each_result_and_retry_replaces_only_its_selection(self):
        old = pair("20261211T121000Z-000000000002", recipe="a", blocks=1, events=2,
                   verdict="detections", rules=[dict(id="report", action="block", count=1),
                                                dict(id="read", action="log", count=1)])
        other = pair("20261211T122000Z-000000000003", recipe="b", verdict="recorded-only",
                     events=2, rules=[dict(id="read", action="log", count=2)])
        data = view()
        data["supplemental"] = {BUILD: {APP: [other, old]}}
        items = data["supplemental"][BUILD][APP]
        for retry, status, blocks, alerts, selected in [
                (None, "blocked_unexpected", 1, 3, 2),
                ("collecting", "blocked_unexpected", 1, 3, 2),
                ("complete", "matched", 0, 2, 2)]:
            if retry:
                items[:] = [other, old, pair("20261211T123000Z-000000000004", recipe="a", state=retry)]
            with self.subTest(retry=retry), closing(progress_store.build_database(data)) as db:
                row = progress_store.project(db)["scenarios"][SCENARIO]
                self.assertEqual((status, blocks, alerts), (row["status"], row["blocked"], row["logged"]))
                self.assertEqual(5, row["tests"])
                self.assertEqual(selected, sum(a["selected"] for a in row["attempts"] if a["scope"] == "components"))
                component, full = row["stages"][-2:]
                self.assertEqual(("changed" if blocks else "equal", 10, "matched"),
                                 (component["status"], component["checks"], full["status"]))
                self.assertEqual(alerts, db.execute(
                    "SELECT occurrences FROM rules WHERE rule='read' AND source='log'").fetchone()[0])

    def test_missing_result_does_not_borrow_an_unrelated_subsets_pass_or_duration(self):
        data = view()
        data["builds"][BUILD][APP] = []
        first, second = pair(recipe="subset-a"), pair("20261211T130000Z-000000000003", recipe="subset-b")
        data["supplemental"] = {BUILD:{APP:[first, second]}}
        phases = [(r["run"], APP, arm, t, 5, 5, 0, 0, int(arm == "block"), 0, 0, 0, 1, None, "d"*64)
                  for r,t in ((first, 3), (second, 5)) for arm in ("baseline","block")]

        def result(records):
            with closing(progress_store.build_database(data, phases=records)) as db:
                return progress_store.project(db)["scenarios"][SCENARIO]

        self.assertEqual(16, result(phases)["testSeconds"])
        self.assertNotIn("testSeconds", result(phases[2:]))
        data["supplemental"][BUILD][APP].append(
            pair("20261211T135000Z-000000000004", recipe="subset-a", raw=False))
        item = result(phases)
        self.assertEqual(("review", 1, "unknown"),
                         (item["status"], item["has_partial"], item["stages"][2]["status"]))
        self.assertNotIn("testSeconds", item)

    def test_read_side_effect_is_visible_even_when_worker_configuration_needs_review(self):
        data = view()
        data["layerReports"][BUILD]["rows"][SCENARIO].update(
            uriReads=dict(expected=1, actual=2), behavior="worker-options-mismatch")
        data["handoffCases"] = {BUILD: {APP: dict(localDifferent=1)}}
        row = read(data)["scenarios"][SCENARIO]
        self.assertIn("1 次增加到 2 次", row["note"])
        self.assertIn("再读一次", row["note"])
        self.assertIn("未按计划加载", row["note"])
        data["layerReports"][BUILD]["rows"][SCENARIO]["uriReads"] = dict(expected=2, actual=1)
        other = read(data)["scenarios"][SCENARIO]["note"]
        self.assertIn("2 次减少到 1 次", other)
        self.assertNotIn("再读一次", other)

    def test_failed_subset_command_is_not_cleared_by_an_unrelated_clean_test_run(self):
        data = view()
        data["supplemental"] = {BUILD: {APP: [
            pair("20261211T130000Z-000000000003", recipe="reports", verdict="command-failed"),
            pair("20261211T140000Z-000000000004", recipe="accounts")]}}
        row = read(data)["scenarios"][SCENARIO]
        self.assertEqual(("changed", "changed", "matched"),
                         (row["status"], row["stages"][2]["status"], row["stages"][3]["status"]))

    def test_current_rechecks_are_not_new_tests_or_a_complete_application_comparison(self):
        data = view()
        data["builds"][BUILD][APP] = []
        data["supplemental"] = {BUILD: {APP: [pair()]}}
        checks = dict(total=7, localPass=3, localDifferent=1, unmeasured=3, localClassCases=5)
        data["handoffCases"] = {BUILD: {APP: checks}, OLD: {APP: dict(total=7, formalPass=7)}}
        report = read(data)
        app = report["scenarios"][SCENARIO]
        self.assertEqual(3, app["rechecks"]["missing"])
        self.assertIn("局部结果一致", next(progress.tree([app])))
        self.assertEqual(0, app["rechecks"]["full_passed"])
        self.assertIn("3 项在局部复测中两边都通过", app["limitations"][0])
        self.assertIn("1 项在局部复测中仍有差异", app["limitations"][0])
        self.assertIn("3 项尚未复测", app["limitations"][0])
        self.assertEqual(0, report["totals"]["applications"]["complete"])
        self.assertEqual(0, report["totals"]["applications"]["tests"])
        checks["total"] += 1
        with self.assertRaisesRegex(ValueError, "recheck counts"):
            read(data)
        del data["handoffCases"][BUILD]
        self.assertNotIn("rechecks", read(data)["scenarios"][SCENARIO])

    def test_retries_explain_the_count_difference_without_granting_a_pass(self):
        data = view()
        data["builds"][BUILD][APP] = [pair(verdict="uncompared-tests", baseline=6, protected=5,
            retryCounts={"methods": 1, "baseline": 1, "block": 0})]
        with closing(progress_store.build_database(data)) as db:
            row = progress_store.project(db)["scenarios"][SCENARIO]
            self.assertEqual("review", row["status"])
            self.assertEqual((6, 5), tuple(db.execute(
                "SELECT baseline_tests,protected_tests FROM experiments WHERE selected").fetchone()))
            self.assertEqual(1, row["retries"][0]["baseline"])
            self.assertIn("重试后通过", " ".join(progress.tree([row])))
            self.assertEqual(0, db.execute("SELECT matched FROM totals WHERE goal='applications'").fetchone()[0])
        data["builds"][BUILD][APP].append(pair("20261211T130000Z-000000000002"))
        self.assertNotIn("retries", read(data)["scenarios"][SCENARIO])

    def test_failure_breakdown_explains_both_arms_without_reclassifying_their_verdict(self):
        data = view()
        rows = data["builds"][BUILD][APP]
        item = rows[0]
        item.update(baseFailed=1, failed=1,
                    failureCounts={"block":{"name-resolution":1}, "baseline":{"name-resolution":1}})
        app = read(data)["scenarios"][SCENARIO]
        self.assertEqual("review", app["status"])
        self.assertEqual([dict(scope="full", label="域名解析失败", baseline=1, protected=1)], app["failures"])
        self.assertIn("域名解析失败", " ".join(progress.tree([app])))
        item.update(failed=2, verdict="command-failed")
        app = read(data)["scenarios"][SCENARIO]
        self.assertEqual("changed", app["status"])
        self.assertNotIn("failures", app)
        item["failureCounts"]["block"]["timeout"] = 1
        self.assertEqual(2, len(read(data)["scenarios"][SCENARIO]["failures"]))
        rows.append(pair("20261211T130000Z-000000000002"))
        self.assertNotIn("failures", read(data)["scenarios"][SCENARIO])

    def test_alert_source_checks_follow_the_selected_run_and_do_not_change_the_verdict(self):
        data = view()
        compiler = "java_compile_runtime"
        auth = "request_default_credential"
        checks = dict(run=RUN, expected=2, unexpected=1)
        data["layerReports"][BUILD]["rows"][SCENARIO]["compilerAlerts"] = checks
        contexts = [dict(rule=compiler, operation="compiler", count=3, located=0, suites=0, tests=0),
                    dict(rule=auth, operation="basic-auth", count=1, located=1, suites=1, tests=0)]
        row = data["builds"][BUILD][APP][0]
        row.update(verdict="recorded-only", events=4, rules=[
            dict(id=compiler, action="log", count=3), dict(id=auth, action="log", count=1)],
            junitOutput=dict(contexts=contexts, fixtureMatches=1))
        with closing(progress_store.build_database(data)) as db:
            self.assertEqual(dict(db.execute("SELECT result,occurrences FROM alert_source_checks")),
                             {"compiler-expected": 2, "compiler-unexpected": 1, "test-input": 1})
            result = progress_store.project(db)["scenarios"][SCENARIO]
            self.assertEqual((result["logged"], result["blocked"]), (4, 0))
            self.assertEqual(sum(r["count"] for r in result["alertReasons"]), 4)
            self.assertIn("复查误报", " ".join(progress.alert_details(result, compiler)))
            db.execute("DROP TABLE alert_source_checks")
            self.assertNotIn("alertReasons", progress_store.project(db)["scenarios"][SCENARIO])
        checks["expected"] = 3
        with self.assertRaisesRegex(ValueError, "source check"):
            read(data)
        checks["run"] = "previous"
        self.assertEqual([auth], [r["rule"] for r in read(data)["scenarios"][SCENARIO]["alertReasons"]])

    def test_only_current_verified_alerts_have_operation_examples(self):
        data = view()
        rule = "command_execution_exploit_primitive"
        context = dict(rule=rule, operation="git-version", count=1, located=1, suites=1, tests=0,
                       bases={"script_evaluation": 1})
        sample = pair(verdict="recorded-only", events=1, rules=[dict(id=rule, action="log", count=1)],
                      junitOutput=dict(contexts=[context]))
        runs = data["builds"][BUILD][APP] = [sample]
        with closing(progress_store.build_database(data)) as db:
            self.assertEqual([(RUN, "full", rule, "git-version", 1)], [tuple(r) for r in db.execute(
                "SELECT run,scope,rule,operation,occurrences FROM alert_contexts")])
            result = progress_store.project(db)
            app = result["scenarios"][SCENARIO]
            self.assertIn("查询 Git 版本", app["alertContexts"][0]["label"])
            self.assertIn("1 组测试", app["alertContexts"][0]["label"])
            self.assertIn("Groovy", app["alertReasons"][0]["reason"])
            self.assertEqual("script_evaluation", db.execute("SELECT basis FROM alert_bases").fetchone()[0])
            self.assertEqual(1, result["totals"]["applications"]["alerts"])
            self.assertIn("误报", app["next_step"])
        context["bases"] = {"local_entity": 1}
        with self.assertRaisesRegex(ValueError, "Condition does not match"):
            read(data)
        context["bases"] = {"script_evaluation": 2}
        with self.assertRaisesRegex(ValueError, "More conditions"):
            read(data)
        context["bases"] = {"script_evaluation": 1}
        context["count"] = 2
        with self.assertRaisesRegex(ValueError, "More described"):
            read(data)
        context["count"] = 1
        runs.append(pair("20261211T130000Z-000000000002"))
        self.assertNotIn("alertContexts", read(data)["scenarios"][SCENARIO])
        self.assertNotIn("alertReasons", read(data)["scenarios"][SCENARIO])
        runs.pop()
        sample["candidateMatched"] = False
        self.assertNotIn("alertContexts", read(data)["scenarios"][SCENARIO])

    def test_exclusive_queue_requires_a_live_lock_and_the_selected_workload(self):
        import fcntl
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp)
            folder = archive / "candidates" / ("sha256-" + BUILD) / "checks"
            batch = folder / "complete-applications"
            batch.mkdir(parents=True)
            (batch / "batch.json").write_text(json.dumps(dict(
                candidate_sha256=BUILD, workloads_sha256="b" * 64, groups={"services": [APP]})))
            target = folder / (APP + "-exclusive-capacity")
            target.mkdir()
            config = target / "basis.json"
            config.write_text(json.dumps(dict(candidate_sha256=BUILD, workload_sha256="b" * 64)))
            status = target / "coordinator.json"
            waiting = dict(state="waiting-for-both-slots", candidate_sha256=BUILD)
            status.write_text(json.dumps(waiting))
            with (target / "coordinator.lock").open("a") as owner:
                fcntl.flock(owner, fcntl.LOCK_EX)
                active = progress_store.guest_activity(archive, BUILD)
                self.assertEqual(active, {APP: {"phase": "queued"}})
                data = view()
                data["builds"][BUILD][APP] = [pair(state="interrupted")]
                with closing(progress_store.build_database(data, activity=active)) as db:
                    report = progress_store.project(db)
                    totals = report["totals"]["applications"]
                    self.assertEqual((1, 0, 0), (totals["queued"], totals["active"], totals["complete"]))
                    self.assertEqual("等待测试资源", report["scenarios"][SCENARIO]["next_step"])
                for change in (dict(candidate_sha256=OLD), dict(state="complete")):
                    status.write_text(json.dumps(waiting | change))
                    self.assertFalse(progress_store.guest_activity(archive, BUILD))
                status.write_text(json.dumps(waiting))
                config.write_text(json.dumps(dict(candidate_sha256=BUILD, workload_sha256="c" * 64)))
                self.assertFalse(progress_store.guest_activity(archive, BUILD))
                config.write_text(json.dumps(dict(candidate_sha256=BUILD, workload_sha256="b" * 64)))
            self.assertFalse(progress_store.guest_activity(archive, BUILD))

    def test_guest_is_visible_during_collection_and_cannot_grant_test_credit(self):
        import fcntl
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp)
            folder = archive / "candidates" / ("sha256-"+BUILD) / "checks"
            batch = folder / "complete-applications"
            batch.mkdir(parents=True)
            (batch/"batch.json").write_text(json.dumps(dict(
                candidate_sha256=BUILD, private_guest_workloads={APP:"test-guest/coordinator.json"})))
            guest = folder / "test-guest"
            guest.mkdir()
            marker = guest / "coordinator.json"
            marker.write_text(json.dumps(dict(state="running", collector_commit="a"*40, workspace="PRIVATE")))
            plan = guest / "collector-plan.json"
            record = dict(candidate_sha256=BUILD, collector_commit="a"*40)
            plan.write_text(json.dumps(record))
            with (guest/"coordinator.lock").open("a") as owner:
                self.assertFalse(progress_store.guest_activity(archive, BUILD))
                fcntl.flock(owner, fcntl.LOCK_EX)
                active = progress_store.guest_activity(archive, BUILD)
                self.assertEqual({APP:{"phase":"isolated"}},active)
                data = view()
                data["builds"][BUILD] = {}
                with closing(progress_store.build_database(data, activity=active)) as db:
                    shown = progress_store.project(db)
                    self.assertEqual("isolated",shown["scenarios"][SCENARIO]["running"])
                    self.assertFalse(shown["totals"]["applications"]["complete"])
                    self.assertNotIn("PRIVATE",json.dumps(shown))
                (guest/"runs.json").touch()
                self.assertEqual("checking",progress_store.guest_activity(archive, BUILD)[APP]["phase"])
                (guest/"original").mkdir()
                (guest/"runs.json").rename(guest/"original/runs.json")
                self.assertEqual("checking",progress_store.guest_activity(archive, BUILD)[APP]["phase"])
                plan.write_text(json.dumps(record | {"candidate_sha256": OLD}))
                self.assertFalse(progress_store.guest_activity(archive, BUILD))
                plan.write_text(json.dumps(record))
            self.assertFalse(progress_store.guest_activity(archive, BUILD))

    def test_reversed_guest_retains_the_previous_verdict_and_requires_a_matching_live_trial(self):
        import fcntl
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp)
            checks = archive / "candidates" / ("sha256-" + BUILD) / "checks"
            batch = checks / "complete-applications"
            batch.mkdir(parents=True)
            recipe = "b" * 64
            (batch / "batch.json").write_text(json.dumps(dict(candidate_sha256=BUILD, workloads_sha256=recipe,
                private_guest_workloads={APP: "first/coordinator.json"})))
            original = archive / "jvm-evidence" / RUN
            original.mkdir(parents=True)
            meta = dict(agent_sha256=BUILD, selected_apps=[APP], selected_arms=["baseline", "block"],
                        state="complete", runner_head="a"*40, apps_sha256=recipe)
            (original / "run.json").write_text(json.dumps(meta))
            folder = checks / (APP + "-reversed-full")
            folder.mkdir()
            plan = dict(build=BUILD, collector="a"*40, original=RUN, recipe=recipe, order=["block", "baseline"])
            status = dict(candidate_sha256=BUILD, collector_commit="a"*40, state="running")
            (folder / "plan.json").write_text(json.dumps(plan))
            (folder / "coordinator.json").write_text(json.dumps(status))
            with (folder / "coordinator.lock").open("a") as owner:
                fcntl.flock(owner, fcntl.LOCK_EX)
                active = progress_store.guest_activity(archive, BUILD)
                self.assertEqual({APP: {"phase": "isolated"}}, active)
                data = view()
                data["builds"][BUILD][APP] = [pair(verdict="command-failed", baseFailed=2,
                                                  commandExits=dict(baseline=1, block=0))]
                with closing(progress_store.build_database(data, activity=active)) as db:
                    app = progress_store.project(db)["scenarios"][SCENARIO]
                    self.assertEqual(("baseline", 2, "isolated"), (app["status"], app["baseline_failed"], app["running"]))
                for change in (dict(order=["baseline", "block"]), dict(original="../outside"), dict(collector="b"*40),
                               dict(build=OLD), dict(recipe="7"*64)):
                    (folder / "plan.json").write_text(json.dumps(plan | change))
                    self.assertFalse(progress_store.guest_activity(archive, BUILD))
                (folder / "plan.json").write_text(json.dumps(plan))
                (original / "run.json").write_text(json.dumps(meta | dict(selected_apps=["other"])))
                self.assertFalse(progress_store.guest_activity(archive, BUILD))
                (original / "run.json").write_text(json.dumps(meta))
            self.assertFalse(progress_store.guest_activity(archive, BUILD))

    def test_old_detection_cannot_confirm_prevention_or_replace_a_new_measurement(self):
        data = view()
        binding = dict(reader="a"*64, inputs="b"*64)
        observation = "d"*64
        data["cases"][SID]["receipts"][BUILD] = dict(last=["passed"], latest="20261212T120000Z",
            verifiedAction="log", verifiedObservation=observation, verifiedRules=["example"])
        name = "advisory/" + SCRIPT
        steps = [dict(stage=step, status="equal") for step in stages.STAGES]
        result = dict(status="passed", steps=steps, measurement=dict(digest=observation, action="log"))
        record = dict(candidate_sha256=BUILD, schema=1, checked_utc="2026-12-12T12:01:00+00:00", rule=None,
                      pack_sha256=binding["inputs"], reader_sha256=binding["reader"], measurements_sha256=None,
                      seconds=1, question="detection", observations={name:observation}, cases={name:result})
        def load():
            return progress_store.build_database(data, history=[("f"*64,record)], binding=binding)

        with closing(load()) as db:
            self.assertEqual(1, db.execute("SELECT count(*) FROM latest_checks").fetchone()[0])
            self.assertEqual(("log", observation), tuple(db.execute(
                "SELECT action,observation_sha256 FROM verification_observations").fetchone()))
        record["question"] = "prevention"
        with self.assertRaisesRegex(ValueError, "No matching full test"):
            load()
        record["question"] = "detection"
        data["cases"][SID]["receipts"][BUILD]["verifiedObservation"] = "9"*64
        with closing(load()) as db:
            self.assertEqual(0, db.execute("SELECT count(*) FROM latest_checks").fetchone()[0])
            self.assertEqual(1, db.execute("SELECT count(*) FROM verification_runs").fetchone()[0])

    def test_newer_completed_failure_replaces_previous_pass_without_hiding_attempts(self):
        data = view()
        newer = pair("20261211T160000Z-000000000002", failed=1, verdict="command-failed")
        data["builds"][BUILD][APP].append(newer)
        item = read(data)
        row = item["scenarios"][SCENARIO]
        self.assertEqual("changed", row["status"])
        self.assertEqual(2, len(row["attempts"]))
        self.assertEqual(SCENARIO, item["queue"][0])
        self.assertEqual(0, item["totals"]["applications"]["blocks"])
        self.assertEqual(0, item["totals"]["vulnerabilities"]["complete"])
        self.assertEqual(list(stages.STAGES), [s["stage"] for s in row["stages"]])
        self.assertNotIn(OLD, json.dumps(item))

    def test_verified_gradle_names_explain_the_current_pair_but_preserve_its_xml_result(self):
        data = view()
        proof = dict(status="different-display-labels", explains=True, matched=5, changed=2)
        sample = pair(sameWorkload=True, protectedArm="block", verdict="uncompared-tests", gradleIdentity=proof,
                      events=1, rules=[dict(id="sample", action="log", count=1)])
        runs = data["builds"][BUILD][APP] = [sample]
        result = read(data)
        item = result["scenarios"][SCENARIO]
        self.assertEqual("matched", item["status"])
        self.assertEqual("matched", item["stages"][-1]["status"])
        self.assertEqual("uncompared-tests", item["attempts"][0]["verdict"])
        self.assertIn("2 项测试的显示名不同", item["note"])
        self.assertEqual((1, 1), (result["totals"]["applications"]["matched"], item["logged"]))
        for change in (dict(gradleIdentity=None), dict(gradleIdentity=proof | {"explains": False}),
                       dict(gradleIdentity=proof | {"matched": 4}), dict(gradleIdentity=proof | {"changed": 0}),
                       dict(gradleIdentity=proof | {"status": "different-native-outcomes"}),
                       dict(protectedArm="monitor"), dict(failed=1), dict(blocks=1), dict(verdict="command-failed")):
            with self.subTest(change=change):
                runs[:] = [sample | change]
                self.assertNotEqual("matched", read(data)["scenarios"][SCENARIO]["status"])
        runs[:] = [sample, pair("20261215T120000Z-000000000002", verdict="uncompared-tests")]
        self.assertEqual("review", read(data)["scenarios"][SCENARIO]["status"])

    def test_a_new_failure_is_not_hidden_by_other_tests_recovering(self):
        for total in (2, 3):
            for scope in ("full", "components"):
                with self.subTest(baseline=total, scope=scope):
                    data = view()
                    sample = pair(baseFailed=total, failed=2, verdict="command-failed",
                                  failureCounts={"baseline": {"assertion": total}, "block": {"assertion": 2},
                                                 "previous": {"passed": 2}})
                    data["builds"][BUILD] = {APP: [sample]} if scope == "full" else {}
                    if scope == "components":
                        data["supplemental"] = {BUILD: {APP: [sample]}}
                    with closing(progress_store.build_database(data)) as db:
                        self.assertEqual([(scope, "passed", 2)], [tuple(row) for row in db.execute(
                            "SELECT scope,outcome,occurrences FROM previous_test_outcomes")])
                        app = progress_store.project(db)["scenarios"][SCENARIO]
                        self.assertEqual("changed", app["status"])
                        self.assertIn("2 项原本通过", app["note"])
                        check = next(s for s in app["stages"] if s["stage"] == scope)
                        self.assertEqual((check["status"], check["differences"]), ("changed", 2))
                    sample["failureCounts"]["previous"] = {"failed": 2}
                    if total == 2:
                        sample["verdict"] = "shared-failures"
                    reviewed = read(data)["scenarios"][SCENARIO]
                    # A failed subset command must remain visible in its own right.
                    self.assertEqual("changed" if scope == "components" and total == 3 else "review", reviewed["status"])
                    if total == 2:
                        self.assertIn("同样的 2 项", reviewed["note"])
                    sample["verdict"] = "command-failed"
                    sample["failureCounts"]["previous"] = {"skipped": 2}
                    self.assertIn("被跳过", read(data)["scenarios"][SCENARIO]["note"])

    def test_shared_failure_and_partial_results_do_not_become_false_positive_counts(self):
        data = view()
        data["builds"][BUILD][APP] = [pair(baseFailed=1,failed=1)]
        row = read(data)["scenarios"][SCENARIO]
        self.assertEqual("review", row["status"])
        self.assertIn("两组", row["note"])
        data["builds"][BUILD][APP][0]["verdict"] = "different-failure-messages"
        result = read(data)
        self.assertEqual("review", result["scenarios"][SCENARIO]["status"])
        self.assertIn("报错内容不同", result["scenarios"][SCENARIO]["note"])
        self.assertEqual(0, result["totals"]["applications"]["matched"])
        self.assertEqual(0, result["totals"]["applications"]["unexpected"])
        data["builds"][BUILD] = {}
        data["supplemental"] = {BUILD:{APP:[pair(blocks=1,events=3, rules=[
            dict(id="test_rule",action="log",count=2),dict(id="other",action="block",count=1)])]}}
        result = read(data)
        self.assertEqual("blocked_unexpected", result["scenarios"][SCENARIO]["status"])
        apps = result["totals"]["applications"]
        self.assertEqual((0,1,1,2),tuple(apps[k] for k in ["complete","partial","blocks","alerts"]))
        self.assertEqual("pending",result["scenarios"][SCENARIO]["stages"][-1]["status"])

    def test_current_missing_or_damaged_inputs_never_acquire_credit(self):
        for update in (dict(candidateMatched=False),dict(starts=0),dict(offline=None),dict(raw=False),
                       dict(verdict="different-agent"), dict(state="interrupted"), dict(verdict="different-image"),
                       dict(verdict="not-run"), dict(verdict=None), dict(verdict="baseline-too-small"),
                       dict(verdict="incomplete-test-steps"), dict(protected=-1), dict(starts=True)):
            data = view()
            data["builds"][BUILD][APP] = [pair(**update)]
            self.assertEqual(0, read(data)["totals"]["applications"]["complete"])
        data = view()
        data["builds"][BUILD][APP].append(pair("20261212T201100Z-000000000003",state="collecting",
                                              liveStage="protected", protected=None))
        row = read(data)["scenarios"][SCENARIO]
        self.assertEqual(("protected",1), (row["running"],row["has_full"]))
        data["builds"][BUILD][APP][-1].update(state="complete", raw=False)
        row = read(data)["scenarios"][SCENARIO]
        self.assertEqual(("review", 0, 2), (row["status"], row["has_full"], len(row["attempts"])))

    def test_a_summary_status_cannot_establish_detection_or_prevention(self):
        data = view()
        case = data["cases"][SID]
        receipt = dict(last=["passed"],latest="20261212T080000Z")
        case["receipts"][BUILD] = receipt
        self.assertEqual("review", read(data)["scenarios"][ADVISORY]["status"])
        for action,status in [("block","blocked"),("log","detected"),("miss","missed")]:
            receipt.update(verifiedAction=action, verifiedRules=["test_rule"])
            self.assertEqual(status,read(data)["scenarios"][ADVISORY]["status"])
            self.assertEqual(1,read(data)["totals"]["vulnerabilities"]["complete"])
        case["boundary"]=True
        self.assertEqual(0,read(data)["totals"]["vulnerabilities"]["complete"])

    def test_unsuccessful_subset_cannot_inherit_a_passing_hook_check(self):
        data = view()
        data["supplemental"] = {BUILD: {APP: [pair("20261212T160000Z-000000000002",
                                                    verdict="baseline-too-small")]}}
        data["layerReports"][BUILD]["rows"][SCENARIO]["layers"] = {
            name: dict(status="equal", comparisons=1, differences=0, sources={source: 1}, rules=[])
            for name, source in [("detector", "control"), ("policy", "finding"), ("hook", "servlet")]}
        row = read(data)["scenarios"][SCENARIO]
        self.assertEqual("unknown", row["stages"][2]["status"])
        self.assertEqual(("matched", 1, 0), (row["status"], row["has_full"], row["has_partial"]))

    def test_show_durations_only_for_verified_pairs_with_matching_phase_metadata(self):
        source = view()
        baseline = (RUN, APP, "baseline", 61.1, 5, 5, 0, 0, 0, 0, 0, 0, 1, None, "c"*64)
        protected = (RUN, APP, "block", 124.2, 5, 5, 0, 0, 1, 0, 0, 0, 1, None, "c"*64)

        def row(*phases):
            with closing(progress_store.build_database(source, phases=phases)) as db:
                return progress_store.project(db)["scenarios"][SCENARIO]

        good = row(baseline, protected)
        self.assertEqual(185.3, good["testSeconds"])
        self.assertEqual({"baseline": 61.1, "protected": 124.2}, good["attempts"][0]["seconds"])
        self.assertIn("关闭防护 1 分 1 秒，开启防护 2 分 4 秒", "\n".join(progress.tree([good])))
        self.assertEqual("2 分", progress.elapsed(119.9))
        self.assertEqual("6.5 秒", progress.elapsed(6.5))
        self.assertNotIn("testSeconds", row(baseline))
        for i, value in ((0,"other"), (1,"other"), (3,0), (3,float("inf")), (3,-1), (4,4), (5,4), (6,1),
                         (8,2), (9,1), (10,1), (14,"a"*64), (14,None)):
            with self.subTest(position=i, value=value):
                altered = list(protected)
                altered[i] = value
                item = row(baseline, altered)
                self.assertNotIn("testSeconds", item)
                self.assertNotIn("seconds", item["attempts"][0])
                self.assertEqual("matched", item["status"])
        source["builds"][BUILD][APP][0]["candidateMatched"] = False
        self.assertNotIn("testSeconds", row(baseline, protected))

    def test_partial_timings_never_replace_or_inflate_the_full_duration(self):
        source = view()
        subset = "20261211T150000Z-000000000004"
        source["supplemental"] = {BUILD: {APP: [pair(subset)]}}
        phases = [(rid, APP, arm, t, 5, 5, 0, 0, int(arm == "block"), 0, 0, 0, 1, None, "d"*64)
                  for rid,t in ((subset, 2), (RUN, 150)) for arm in ("baseline", "block")]

        def item(records):
            with closing(progress_store.build_database(source, phases=records)) as db:
                return progress_store.project(db)["scenarios"][SCENARIO]

        self.assertEqual(300, item(phases)["testSeconds"])
        self.assertNotIn("testSeconds", item(phases[:2]))
        source["builds"][BUILD][APP] = []
        self.assertEqual(4, item(phases)["testSeconds"])

    def test_too_few_passing_tests_do_not_mean_too_few_executed_tests(self):
        data = view()
        trial = "20261211T140000Z-000000000004"
        sample = pair(trial, verdict="baseline-too-small", baseline=19, protected=19, minimumPassed=18,
                      baseFailed=4, failed=5)
        data["supplemental"] = {BUILD: {APP: [sample]}}
        # The skipped item cannot contribute to the minimum pass count.
        phase = (trial, APP, "baseline", 1, 19, 14, 4, 1, 0, 0, 0, 1, 1, None, None)
        with closing(progress_store.build_database(data, phases=[phase])) as db:
            item = progress_store.project(db)["scenarios"][SCENARIO]
            self.assertEqual(0, item["has_partial"])
            self.assertEqual("matched", item["status"])
            message, = item["limitations"]
            self.assertIn("14 项通过", message)
            self.assertIn("至少需要 18 项", message)
            self.assertIn("失败 4 项", message)
            self.assertIn("失败 5 项", message)
        data["supplemental"][BUILD][APP].append(pair("20261211T150000Z-000000000005"))
        self.assertEqual([], read(data)["scenarios"][SCENARIO]["limitations"])

    def test_observation_binds_current_source_run_rules_and_explicit_result(self):
        metadata = {SCRIPT:dict(scriptSha="c"*64,rules=["test_rule"])}
        doc = dict(schema=1,run_id="20261212T080000Z",agent_sha256=BUILD,script=SCRIPT,script_sha256="c"*64,
                   baseline_confirmed=True,protected_step_completed=True,events_complete=True,prevented=True,
                   events=[dict(phase="test",algorithm="alias",action="block",secret="PRIVATE")])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / "observations"
            directory.mkdir()
            def load(**updates):
                raw = json.dumps(doc | updates).encode()
                digest = sha256(raw).hexdigest()
                (directory / (digest + ".json")).write_bytes(raw)
                summary = root / "summary.json"
                summary.write_text(json.dumps(dict(meta=dict(run_id=doc["run_id"]),results=[
                    dict(script=SCRIPT,status="passed",agent_sha256=BUILD,protection_sha256=digest)])))
                result, errors = coverage_data.case_evidence(metadata,[summary],{},{"alias":"test_rule"})
                self.assertNotIn("PRIVATE",json.dumps(result))
                return result[SID]["receipts"][BUILD],errors
            receipt, errors = load()
            self.assertEqual((0,"block"),(errors,receipt["verifiedAction"]))
            for bad in (dict(agent_sha256=OLD), dict(script_sha256="d"*64),dict(baseline_confirmed=False),
                        dict(events_complete=False),dict(prevented=False),dict(run_id="another"),
                        dict(events=[dict(action="block",phase="setup",algorithm="alias")])):
                receipt, errors = load(**bad)
                self.assertNotIn("verifiedAction",receipt)
                self.assertTrue(errors)

    def test_a_component_result_with_previous_application_measurements_is_historical(self):
        binding = dict(reader="a"*64, inputs="b"*64, measurements="c"*64)
        record = dict(candidate_sha256=BUILD, reader_sha256=binding["reader"], pack_sha256=binding["inputs"],
                      measurements_sha256="d"*64, schema=1, question="component", rule=None, seconds=1.25,
                      checked_utc="2026-12-12T11:20:00+00:00",
                      cases={"app/"+APP: dict(status="passed", steps=[
                          dict(stage=name, status="equal") for name in stages.STAGES[:3]])})
        with closing(progress_store.build_database(view(), history=[("e"*64, record)], binding=binding)) as db:
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM latest_checks").fetchone()[0])
            self.assertEqual(1, db.execute("SELECT COUNT(*) FROM verification_runs").fetchone()[0])

    def test_rebuild_and_resume_from_database_excludes_outdated_checks(self):
        data = view()
        binding = dict(reader="a"*64,inputs="b"*64,measurements="c"*64)
        run = dict(candidate_sha256=BUILD,reader_sha256=binding["reader"],pack_sha256=binding["inputs"],
                   measurements_sha256=binding["measurements"],schema=1,question="rule",rule="test_rule",
                   seconds=1.25,checked_utc="2026-12-12T11:20:00+00:00",
                   cases={"advisory/"+SCRIPT:dict(status="passed",steps=[dict(stage="examples",status="equal")])})
        old = dict(run,reader_sha256="9"*64,checked_utc="2026-12-12T15:00:00+00:00")
        with tempfile.TemporaryDirectory() as tmp, closing(progress_store.build_database(
                data,history=[("f"*64,run),("e"*64,old)],binding=binding)) as db:
            path=Path(tmp)/"progress.sqlite3"
            path.write_bytes(db.serialize())
            self.assertEqual(2,db.execute("SELECT COUNT(*) FROM verification_runs").fetchone()[0])
            result=progress.read(path,case="CVE-2000-1234")
            self.assertEqual(run["checked_utc"], result["items"][0]["latestCheck"]["checked_utc"])
            self.assertEqual(0,result["totals"]["vulnerabilities"]["complete"])
            self.assertEqual("ok", db.execute("PRAGMA integrity_check").fetchone()[0])

    def test_separate_questions_retain_their_own_current_check_and_batch_size(self):
        binding = dict(reader="a"*64, inputs="b"*64, measurements="c"*64)
        name = "advisory/" + SCRIPT
        success = dict(status="passed", steps=[dict(stage=k, status="equal") for k in stages.STAGES[:2]])
        policy = dict(candidate_sha256=BUILD, reader_sha256=binding["reader"], pack_sha256=binding["inputs"],
                      measurements_sha256=binding["measurements"], schema=1, question="decision", rule=None,
                      seconds=3.45, checked_utc="2026-12-12T11:20:00+00:00",
                      cases={name: success, "app/" + APP: success})
        missing = dict(status="needs_evidence", steps=[dict(stage=k, status="no-input") for k in stages.STAGES])
        prevention = dict(policy, question="prevention", cases={name: missing}, checked_utc="2026-12-12T11:30:00+00:00")
        previous = dict(policy, seconds=9, checked_utc="2026-12-12T11:19:00+00:00")
        limited = dict(policy, rule="one_rule", cases={name: success}, checked_utc="2026-12-12T11:21:00+00:00")
        old = dict(policy, reader_sha256="f"*64, checked_utc="2026-12-12T12:00:00+00:00")
        history = [(n*64, entry) for n, entry in zip("12345", (prevention, previous, policy, old, limited))]
        with closing(progress_store.build_database(view(), history=history, binding=binding)) as db:
            row = progress_store.project(db)["scenarios"][ADVISORY]
            self.assertEqual(2, db.execute("SELECT COUNT(*) FROM latest_checks").fetchone()[0])
            self.assertEqual("prevention", row["latestCheck"]["question"])
            self.assertEqual("no-input", row["latestCheck"]["stage_status"])
            self.assertEqual([
                ("prevention", None, 1, "needs_evidence", 3.45),
                ("decision", "one_rule", 1, "passed", 3.45),
                ("decision", None, 2, "passed", 3.45),
            ], [(r["question"], r["rule"], r["case_count"], r["result"], r["seconds"]) for r in row["checksByQuestion"]])
            self.assertFalse(row["has_full"])

    def test_partial_check_cannot_claim_overall_application_success(self):
        binding = dict(reader="a"*64, inputs="b"*64, measurements="c"*64)
        record = dict(candidate_sha256=BUILD, reader_sha256=binding["reader"], pack_sha256=binding["inputs"],
                      measurements_sha256=binding["measurements"], schema=1, question="behavior", rule=None,
                      seconds=1.25, checked_utc="2026-12-12T11:20:00+00:00",
                      cases={"app/" + APP: dict(status="passed", steps=[
                          dict(stage=k, status="equal") for k in stages.STAGES[:3]])})
        with self.assertRaisesRegex(ValueError, "verification steps"):
            progress_store.build_database(view(), history=[("f"*64, record)], binding=binding)

    def test_historical_inputs_and_policy_decisions_are_counted_separately(self):
        def layer(**sources):
            n = sum(sources.values())
            return dict(status="equal" if n else "no-input", comparisons=n, differences=0,
                        sources=sources, rules=["example"] if n else [])

        data = view()
        measured = data["layerReports"][BUILD]["rows"][ADVISORY]
        measured["layers"] = dict(policy=layer(finding=8, **{"runner-finding": 8}),
                                  detector=layer(control=2, **{"rule-control": 1}), hook=layer())
        for archived in (False, True):
            if archived:
                measured["layers"]["detector"] = layer(control=2, **{"archived-event": 3})
            result = read(data)
            counts = result["totals"]["vulnerabilities"]
            self.assertEqual((int(archived), 1, 0), (counts["input_cases"], counts["decision_cases"], counts["complete"]))
            row = result["scenarios"][ADVISORY]
            self.assertEqual((3 if archived else 0, 16), (row["inputChecks"], row["decisionChecks"]))
            self.assertEqual(archived, "用保存的输入" in " ".join(progress.tree([row])))
        measured["layers"]["policy"] = layer()
        counts = read(data)["totals"]["vulnerabilities"]
        self.assertEqual((1, 0, 0), (counts["input_cases"], counts["decision_cases"], counts["complete"]))

    def test_input_rule_overlap_requires_an_explicit_recording_for_the_rule(self):
        data = view()
        data["groups"] = {SID: {"rules": ["listed", "control_only"]}}
        row = data["layerReports"][BUILD]["rows"][ADVISORY]
        empty = dict(status="no-input", comparisons=0, differences=0, sources={}, rules=[])
        row["layers"] = dict(policy=empty, hook=empty, detector=dict(
            status="equal", comparisons=3, differences=0, rules=["listed", "other", "control_only"],
            sources={"control": 1, "archived-event": 2}))
        for inputs, expected in (({"listed": 1, "other": 1}, (1, 0, 0)),
                                 ({"other": 2}, (0, 1, 0)), ({"other": 1}, (0, 0, 1)), ({}, (0, 0, 1))):
            row["inputRules"] = inputs
            result = read(data)
            totals = result["totals"]["vulnerabilities"]
            self.assertEqual(expected, tuple(totals[k] for k in ("input_overlap", "input_other", "input_unassigned")))
            self.assertEqual((1, 0, 0), (totals["input_cases"], totals["complete"], totals["detected"]))
            case = result["scenarios"][ADVISORY]
            self.assertEqual(None if expected[2] else expected[0], case.get("inputOverlap"))
            self.assertEqual(bool(expected[1]), "只用于复查其他规则" in " ".join(progress.tree([case])))
        for bad in ({"listed": 3}, {"unrelated": 2}, {"other": True}):
            row["inputRules"] = bad
            with self.assertRaises(ValueError):
                read(data)

    def test_old_markdown_cannot_turn_a_case_into_a_pass(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            (repo/"docs").mkdir()
            (repo/"docs/stale.md").write_text("CVE-2020-1234 passed")
            path = repo/"java-agent/acceptance/vulhub"/SCRIPT
            path.parent.mkdir(parents=True)
            path.write_text("# CVE-2021-2345")
            targets, _, cases = coverage_data.scenario_catalogue(repo,{})
            self.assertIn(SCRIPT,cases)
            self.assertEqual({"CVE-2021-2345"},set(targets))

    def test_active_scripts_determine_coverage_even_before_the_report_is_updated(self):
        data = view()
        data["cases"] = {
            "added": dict(product="new", targets=["CVE-2000-1234"]),
            "old": dict(product="old", legacy=True, boundary=True),
            "setup": dict(product="waiting", boundary=True)}
        report = read(data)
        self.assertEqual({SCENARIO, "advisory-added", "advisory-setup"}, set(report["scenarios"]))
        self.assertEqual(2, report["totals"]["vulnerabilities"]["total"])
        self.assertEqual(0, report["totals"]["vulnerabilities"]["replayed"])
        self.assertIn("保存数据", report["scenarios"]["advisory-added"]["next_step"])
        data["layerReports"] = {}
        self.assertEqual(2, read(data)["totals"]["vulnerabilities"]["total"])

    def test_no_input_records_a_decision_without_inventing_a_test(self):
        binding = dict(reader="a"*64, inputs="b"*64, measurements="c"*64)
        entry = dict(candidate_sha256=BUILD, reader_sha256=binding["reader"], pack_sha256=binding["inputs"],
                     measurements_sha256=binding["measurements"], schema=1, question="behavior", rule=None,
                     seconds=0.12, checked_utc="2026-12-12T12:01:00+00:00",
                     cases={"advisory/"+SCRIPT: dict(status="collect_first", steps=[])})
        with closing(progress_store.build_database(view(), history=[("f"*64,entry)], binding=binding)) as db:
            self.assertEqual(0, db.execute("SELECT count(*) FROM verification_steps").fetchone()[0])
            row = progress_store.project(db)["scenarios"][ADVISORY]
            self.assertEqual("collect_first", row["latestCheck"]["result"])
            self.assertIsNone(row["latestCheck"]["stage"])
            self.assertFalse(row["has_full"])
            self.assertFalse(db.execute("PRAGMA foreign_key_check").fetchall())

    def test_component_timing_is_scoped_to_each_selected_run(self):
        data = view()
        layer = data["layerReports"][BUILD]["rows"][SCENARIO]
        def measured(run, recipe, logs):
            return pair(run, recipe=recipe, verdict="recorded-only", events=logs,
                        rules=[dict(id="r", action="log", count=logs)])
        old, first, second, missing = [RUN[:-1] + str(i) for i in (2, 3, 4, 5)]
        data["builds"][BUILD][APP] = [measured(RUN, "full", 3)]
        data["supplemental"] = {BUILD: {APP: [
            measured(old, "one", 7), measured(first, "one", 4), measured(second, "two", 5),
            measured(missing, "three", 6)]}}
        def timing(before, later):
            return dict(first_worker_ms=1797000000000, before=before, later=later, unknown=0)
        layer["alertTiming"] = dict(run=RUN, **timing(1, 2))
        layer["sampleAlertTiming"] = {old: timing(7, 0), first: timing(3, 1), second: timing(2, 3),
                                      missing: timing(5, 0), RUN: timing(3, 0)}
        with closing(progress_store.build_database(data)) as db:
            report = progress_store.project(db)
            counts = report["totals"]["applications"]
            self.assertEqual((1, 18, 6, 6, 6), tuple(counts[k] for k in
                             ("total", "alerts", "before_tests", "after_start", "unknown_time")))
            card = report["scenarios"][SCENARIO]
            self.assertEqual(1, card["alertTiming"]["before"])
            self.assertEqual(dict(before=5, later=4, unknown=6), card["componentAlertTiming"])
            self.assertEqual({RUN, first, second}, {r[0] for r in db.execute("SELECT run FROM alert_timing")})
            self.assertEqual([], db.execute("PRAGMA foreign_key_check").fetchall())
        del layer["sampleAlertTiming"][first]
        self.assertEqual(dict(before=2, later=3, unknown=10),
                         read(data)["scenarios"][SCENARIO]["componentAlertTiming"])

    def test_alert_times_are_bound_to_a_run_without_discounting_alerts(self):
        data = view()
        data["builds"][BUILD][APP] = [pair(events=3, verdict="recorded-only",
                                         rules=[dict(id="r", action="log", count=3)])]
        layer = data["layerReports"][BUILD]["rows"][SCENARIO]
        start = 1797000000000
        roles = worker_options.summarize("block", [
            f"5\t{start-100}\tother\ttrue\tfalse\ttrue",
            f"42\t{start+20}\tgradle-test\ttrue\tfalse\ttrue",
            f"43\t{start}\tofbiz-test\ttrue\tfalse\ttrue"])
        events = [json.dumps(dict(action="log", timestamp=t, secret="PRIVATE")) for t in (start-1, start, None)]
        events.append(json.dumps(dict(action="block", timestamp=start)))
        timing = worker_options.alert_timing(events, roles)
        self.assertEqual(dict(before=1, later=1, unknown=1, first_worker_ms=start), timing)
        self.assertIsNone(worker_options.alert_timing(events, {}))
        self.assertIsNone(worker_options.alert_timing(events, dict(roles, mismatched_workers=1)))
        self.assertIsNone(worker_options.alert_timing(events + ["{"], roles))
        for run, count in [(RUN, 1), (RUN+"x", 0)]:
            layer["alertTiming"] = dict(timing, run=run)
            report = read(data)
            totals = report["totals"]["applications"]
            self.assertEqual(3, totals["alerts"])
            self.assertEqual(count, totals["before_tests"])
            self.assertEqual(count, totals["after_start"])
            self.assertEqual(3-count*2, totals["unknown_time"])
            self.assertNotIn("PRIVATE", json.dumps(report))
            self.assertIn("告警", report["scenarios"][SCENARIO]["next_step"])
        layer["alertTiming"] = dict(timing, run=RUN, before=4)
        self.assertNotIn("alertTiming", read(data)["scenarios"][SCENARIO])
