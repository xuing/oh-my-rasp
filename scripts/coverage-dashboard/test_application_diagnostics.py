"""A control explains one measured outcome. It must not count as a new application test."""
from contextlib import closing
import hashlib
import json
import sqlite3
from pathlib import Path
import tempfile
import unittest

import application_diagnostics as controls
from coverage_data import stamp
from handoff_outcomes import Handoff
import progress
import progress_store
from test_progress_store import BUILD, RUN, pair


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(value).encode()
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


class DiagnosticTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.archive = Path(temp.name)
        self.pointer, self.git = controls.pointers(self.archive, BUILD)
        self.run = self.archive / "jvm-evidence" / RUN / "run.json"
        self.manifest = put(self.run, dict(agent_sha256=BUILD, state="complete",
                                           selected_apps=["vertx"], selected_arms=["baseline", "block"]))
        self.phases = [(RUN, "vertx", arm, 4, 5, 4, 1, 0, int(arm == "block"),
                        0, 0, 2, 1, "private-image", self.manifest) for arm in controls.ARMS]
        self.entry = dict(run=RUN, conditions={mode + "-" + arm: outcome
                          for mode, outcome in (("loopback", "passed"), ("unmapped", "no-resolution"))
                          for arm in controls.ARMS}, unused="PRIVATE_PARAMETER")
        self.document = dict(candidate_sha256=BUILD, schema=2, applications=dict(vertx=self.entry),
                             manifests=dict(vertx=self.manifest))
        self.row = pair(failed=1, baseFailed=1, verdict="shared-failures",
                        failureCounts={a: {"name-resolution": 1} for a in controls.ARMS})
        self.view = dict(default=BUILD, builds={BUILD: {"vertx": [self.row]}},
                         apps=["vertx"], updated="2026-12-12T00:00:00+00:00")
        self.reports = Handoff(controls.read)
        self.publish(self.pointer, self.document)

    def publish(self, pointer, doc):
        tmp = pointer.with_name("next")
        digest = put(tmp, doc)
        self.record = pointer.with_name(digest + ".json")
        tmp.replace(self.record)
        pointer.write_text(digest + "\n")

    def collect(self, pointer=None, invalid=0):
        reports, failures = self.reports.collect([pointer or self.pointer], self.archive, stamp)
        self.assertEqual(invalid, failures)
        return list(reports.values())

    def test_only_explains_the_current_observation(self):
        with closing(progress_store.build_database(self.view, phases=self.phases)) as db:
            original = progress_store.project(db)
        with closing(progress_store.build_database(self.view, phases=self.phases, diagnostics=self.collect())) as db:
            updated = progress_store.project(db)
            row = updated["scenarios"]["app-vertx"]
            self.assertEqual("review", row["status"])
            self.assertIn("本机测试服务", row["limitations"][0])
            self.assertNotIn("PRIVATE_PARAMETER", json.dumps(updated))
            self.assertIsNone(db.execute("PRAGMA foreign_key_check").fetchone())
            saved = self.archive / "progress.sqlite3"
            saved.write_bytes(db.serialize())
            output = progress.read(saved, case="app-vertx")
            self.assertIn("本机测试服务", "\n".join(progress.tree(output["items"])))
            row["limitations"].clear()
            self.assertEqual(original, updated)

    def test_missing_phase_wrong_failure_latest_retry_and_subset_cannot_borrow_the_control(self):
        full = self.view["builds"][BUILD]["vertx"]
        for phases, rows, partial in [
                (self.phases[:1], [self.row], []),
                (self.phases, [dict(self.row, failureCounts={})], []),
                (self.phases, [dict(self.row, raw=False)], []),
                (self.phases, [self.row, pair("20261211T130000Z-000000000002")], []),
                (self.phases, [], [self.row])]:
            full[:] = rows
            self.view["supplemental"] = {BUILD: {"vertx": partial}}
            with closing(progress_store.build_database(self.view, phases=phases, diagnostics=self.collect())) as db:
                self.assertIsNone(db.execute("SELECT 1 FROM application_diagnostics").fetchone())

    def test_replaced_sources_invalidate_the_cached_result(self):
        self.assertTrue(self.collect())
        self.run.write_bytes(self.run.read_bytes() + b" ")
        self.assertFalse(self.collect(invalid=1))
        self.document["manifests"]["vertx"] = hashlib.sha256(self.run.read_bytes()).hexdigest()
        self.publish(self.pointer, self.document)
        self.assertTrue(self.collect())
        self.record.write_bytes(self.record.read_bytes() + b" ")
        self.assertFalse(self.collect(invalid=1))
        self.pointer.write_text("../private")
        self.assertFalse(self.collect(invalid=1))

    def test_wrong_build_and_incomplete_controls_are_not_published(self):
        self.publish(self.pointer, dict(self.document, candidate_sha256="2" * 64))
        self.assertFalse(self.collect(invalid=1))
        self.entry["conditions"].pop("unmapped-block")
        self.publish(self.pointer, self.document)
        self.assertFalse(self.collect(invalid=1))

    def test_local_http_recheck_never_replaces_original_network_failures(self):
        later = "20261211T130000Z-000000000002"
        def manifest(run, workload):
            return dict(agent_sha256=BUILD, state="complete", apps_sha256=workload,
                        selected_apps=["vertx"], selected_arms=list(controls.ARMS),
                        phases={"vertx/"+arm: dict(files_sha256=hashlib.sha256((run+arm).encode()).hexdigest())
                                for arm in controls.ARMS})
        original, repeat = manifest(RUN, "1"*64), manifest(later, "2"*64)
        seals = {RUN: put(self.run, original), later: put(self.run.parents[1] / later / "run.json", repeat)}
        self.document["manifests"]["vertx"] = seals[RUN]
        folder = self.pointer.parents[1] / "vertx-default-port/full-suite"
        put(folder / "host-isolation.json", dict(candidate_sha256=BUILD, app="vertx", host_network_mode="none",
                                                host_port_bindings={}, publish_all_ports=False))
        files = folder / "endpoint-observations"
        files.mkdir()
        for arm in controls.ARMS:
            (files / (arm+"-served")).write_bytes(b"one matching loopback GET on port 80\n")
        def outcome(meta, n):
            return {a: dict(tests=5, skipped=1, passed=4-n, failed=n, method="failed" if n else "passed",
                            phase=meta["phases"]["vertx/"+a]["files_sha256"]) for a in controls.ARMS}
        report = dict(original=RUN, run=later, build=BUILD, manifests=seals,
                      results={RUN: outcome(original, 1), later: outcome(repeat, 0)},
                      changes={a: dict(different=1, same=4, only_default_port=True) for a in controls.ARMS},
                      served=dict.fromkeys(controls.ARMS, 1), current_pair=dict(same=5, different=0))
        def publish():
            pending = folder / "next"
            token = put(pending, report)
            pending.replace(folder / ("comparison-"+token+".json"))
            self.entry["http_suite"] = token
            self.publish(self.pointer, self.document)
        publish()
        extra = [pair(later, recipe="alternate")]
        self.view["supplemental"] = {BUILD: {"vertx": extra}}
        all_phases = [(r, "vertx", a, 4, 5, 4-failed, failed, 1, int(a=="block"), 0, 0, 2, 1, None, seals[r])
                      for r, failed in ((RUN, 1), (later, 0)) for a in controls.ARMS]
        for records in (all_phases, all_phases[:-1], all_phases[1:]):
            with closing(progress_store.build_database(self.view, phases=records, diagnostics=self.collect())) as db:
                item = progress_store.project(db)["scenarios"]["app-vertx"]
                self.assertEqual(("review", 1, 1), (item["status"], item["baseline_failed"], item["protected_failed"]))
                self.assertEqual(len(records) == 4, "localHttpRecheck" in item)
                if len(records) == 4:
                    self.assertEqual(dict(tests=5, passed=4, skipped=1), item["localHttpRecheck"])
                    self.assertIn("本地 HTTP 复测用时", "\n".join(progress.tree([item])))
                    self.assertEqual(1, len(item["limitations"]))
        extra.append(pair("20261211T140000Z-000000000003", recipe="alternate"))
        with closing(progress_store.build_database(self.view, phases=all_phases, diagnostics=self.collect())) as db:
            self.assertNotIn("localHttpRecheck", progress_store.project(db)["scenarios"]["app-vertx"])
        for field, replacement in (("passed", 3), ("skipped", True), ("phase", "0"*64), ("method", "skipped")):
            arm = report["results"][later]["block"]
            old, arm[field] = arm[field], replacement
            publish()
            self.assertFalse(self.collect(invalid=1))
            arm[field] = old
        publish()
        self.assertTrue(self.collect())
        (files / "baseline-served").unlink()
        self.assertFalse(self.collect(invalid=1))

    def test_diagnostic_updates_only_count_independently_checked_results(self):
        folder = self.pointer.parents[1] / "jgit-merge-prompt" / ("update-results-"+RUN)
        plan = put(folder / "plan.json", dict(run=RUN, agent=BUILD, iterations=1, condition="pinned",
                                              order=["ab", "ba", "ba", "ab"]))
        results = {a: dict(LOCK_FAILURE=29, NO_CHANGE=2, failed=2, passed=2) for a in controls.ARMS}
        def metrics():
            h = put(folder / "summary.json", dict(plan=plan, results=results))
            proof = dict(run=RUN, summary=h, results=results)
            return controls.update_results(dict(run=RUN, diagnostic_updates=proof), self.pointer.parents[1], Path.read_bytes)
        self.assertEqual(dict(failures=4, updates=62), metrics())
        for key, value in (("LOCK_FAILURE", 19), ("LOCK_FAILURE", 39), ("NO_CHANGE", 1), ("passed", True)):
            counts = results["baseline"]
            old, counts[key] = counts[key], value
            with self.assertRaises(ValueError):
                metrics()
            counts[key] = old

    def test_method_detail_requires_fixed_inputs_in_the_selected_pair_and_never_adds_alerts(self):
        app, rule = "spring-boot", "request_default_credential"
        context = dict(rule=rule, operation="basic-auth", count=2, located=2, suites=1, tests=0)
        sample = pair(verdict="recorded-only", events=2, rules=[dict(id=rule, action="log", count=2)],
                      junitOutput=dict(contexts=[context]))
        data = dict(default=BUILD, apps=[app], updated=self.view["updated"], builds={BUILD: {app: [sample]}})
        phases = [(RUN, app, a, 4, 5, 5, 0, 0, i, 2*i, 0, 1, 1, None, self.manifest)
                  for i, a in enumerate(controls.ARMS)]
        metrics = dict(alerts=2, methods=1, calls=1, ok=0, not_found=1, unchecked=0, error_paths=1)
        item = controls.Diagnostic(app, RUN, self.manifest, "a"*64, "client-methods", metrics, {}, {"basic-auth": 2})
        for matches, run in [(1, RUN), (2, "20261211T130000Z-000000000002"), (2, RUN)]:
            sample["junitOutput"]["fixtureMatches"] = matches
            with closing(progress_store.build_database(data, phases=phases, diagnostics=[[item._replace(run=run)]])) as db:
                result = progress_store.project(db)["scenarios"]["app-" + app]
                self.assertEqual((2, 0), (result["logged"], result["blocked"]))
                reason, = result["alertReasons"]
                self.assertEqual(matches, reason["count"])
                self.assertEqual(matches == 2 and run == RUN, "1 个测试方法" in reason["reason"])

    def test_unique_retests_are_bound_to_the_current_report_and_all_phase_pairs(self):
        app = "test-app"
        earlier = "20261211T105500Z-000000000002"
        runs = {earlier: "2" * 64, RUN: "3" * 64}
        report = "5" * 64
        metrics = dict(original_passed=8, paired=6, passed_both=5, regressions=1, not_retested=2)
        source = self.pointer.parents[1] / "subset-verification.json"
        data = dict(candidate_sha256=BUILD, report_sha256=report,
                    upstream=dict(applications={app: metrics}), pairs={
                        f"sample/{app}/{rid}": dict(application=app) for rid in runs})

        def publish():
            details = dict(report=report, comparison=put(source, data), runs={app: runs})
            self.publish(self.pointer, dict(self.document, applications={}, manifests={}, retests=details))

        publish()
        view = dict(default=BUILD, apps=[app], updated=self.view["updated"],
                    layerReports={BUILD: dict(reportSha=report, rows={})},
                    supplemental={BUILD: {app: [pair(earlier, recipe="a"), pair(recipe="b")]}})
        phases = [(rid, app, a, 4, 5, 5, 0, 0, int(a == "block"), 0, 0, 1, 1, None, seal)
                  for rid, seal in runs.items() for a in controls.ARMS]

        def project(records):
            with closing(progress_store.build_database(view, phases=records, diagnostics=self.collect())) as db:
                self.assertIsNone(db.execute("PRAGMA foreign_key_check").fetchone())
                return progress_store.project(db)["scenarios"]["app-" + app]

        row = project(phases)
        self.assertEqual(metrics, row["retest"])
        self.assertEqual((0, 1), (row["has_full"], row["has_partial"]))
        self.assertNotIn(RUN, json.dumps(row["retest"]))
        for missing in (phases[1:], phases[2:], phases[:-1]):
            self.assertNotIn("retest", project(missing))
        view["layerReports"][BUILD]["reportSha"] = "6" * 64
        self.assertNotIn("retest", project(phases))
        view["layerReports"][BUILD]["reportSha"] = report
        view["supplemental"][BUILD][app].pop()
        self.assertNotIn("retest", project(phases))
        view["supplemental"][BUILD][app].append(pair(recipe="b"))
        runs[earlier] = "c" * 64
        publish()
        self.assertNotIn("retest", project(phases))
        runs[earlier] = "2" * 64
        metrics.update(original_passed=12, paired=11, not_retested=1)
        publish()
        self.assertNotIn("retest", project(phases))
        metrics["paired"] = 9
        publish()
        self.assertFalse(self.collect(invalid=1))
        metrics["paired"] = 11
        data["candidate_sha256"] = "9" * 64
        publish()
        self.assertFalse(self.collect(invalid=1))

    def test_clean_build_needs_both_original_and_rebuilt_classes_and_tests(self):
        later = "20261211T130000Z-000000000002"
        app = "shiro"
        trial = dict(schema=1, agent=BUILD, changes=["9" * 64], prepared={"service": 2})
        records, manifests = [], {}
        for rid, part, failures in [(RUN, "initial", 1), (later, "clean", 0)]:
            phases = {side: str(1 + i + 2 * failures) * 64 for i, side in enumerate(controls.ARMS)}
            meta = dict(agent_sha256=BUILD, state="complete", selected_apps=[app], selected_arms=list(controls.ARMS),
                        apps_sha256=phases["baseline"], phases={app + "/" + k: {"files_sha256": v} for k, v in phases.items()})
            manifests[rid] = put(self.run.parent.parent / rid / "run.json", meta)
            trial[part] = dict(run=rid, command=meta["apps_sha256"], phases=phases, arms={})
            for i, arm in enumerate(controls.ARMS):
                trial[part]["arms"][arm] = dict(total=5, starts=i, skipped_weaves=failures,
                    tests=dict(passed=4 - failures, skipped=1, failed=failures),
                    classes={"service": dict(advice=0 if failures else 2)})
                records.append((rid, app, arm, 4, 5, 4 - failures, failures, 1, i, 0, 0, 1, 1, None, manifests[rid]))
        folder = self.pointer.parents[1] / "shiro-full/clean-verify"

        def publish():
            receipt = put(folder / "next", trial)
            (folder / "next").replace(folder / ("verified-" + receipt + ".json"))
            row = dict(run=RUN, clean=later, scope="full", receipt=receipt)
            self.publish(self.pointer, dict(self.document, applications={app: row}, manifests={app: manifests[RUN]}))

        publish()
        original = pair(verdict="shared-failures", baseFailed=1, failed=1)
        view = dict(default=BUILD, apps=[app], updated=self.view["updated"], builds={BUILD: {app: [original]}},
                    supplemental={BUILD: {app: [pair(later, recipe="clean")]}})
        for selected in (records, records[1:], records[:-1]):
            with closing(progress_store.build_database(view, phases=selected, diagnostics=self.collect())) as db:
                row = progress_store.project(db)["scenarios"]["app-shiro"]
                self.assertEqual(("review", 1, 1), (row["status"], row["baseline_failed"], row["protected_failed"]))
                self.assertEqual(len(selected) == 4, "AspectJ" in "".join(row["limitations"]))
        side = trial["clean"]["arms"]["block"]
        for field, value in (("classes", {"service": {"advice": 0}}), ("skipped_weaves", 1),
                             ("starts", 0), ("total", 4), ("tests", dict(passed=3, skipped=2))):
            old, side[field] = side[field], value
            publish()
            self.assertFalse(self.collect(invalid=1))
            side[field] = old
        trial["clean"]["phases"]["block"] = "0" * 64
        publish()
        self.assertFalse(self.collect(invalid=1))

    def test_gradle_comparison_keeps_repeated_labels_and_skips(self):
        app = "spring-security"
        seals = dict(baseline="1" * 64, block="2" * 64)
        manifest = put(self.run, dict(agent_sha256=BUILD, state="complete", selected_apps=[app],
                       selected_arms=list(controls.ARMS), phases={app + "/" + a: dict(files_sha256=h)
                       for a, h in seals.items()}))
        folder = self.pointer.parents[1] / "spring-security-full/method-review" / RUN
        folder.mkdir(parents=True)
        info = dict(run=RUN, seals=seals, methods=dict(common=5, baseline_only=0, block_only=0),
                    displays=dict(common=4, baseline_only=1, block_only=1),
                    totals={a: dict(SUCCESS=4, SKIPPED=1) for a in controls.ARMS})
        lines = [f"/stores/{arm}-web\tPRIVATE\tm{i}\t{arm if i == 1 else 'same'}\t"
                 + ("SKIPPED" if i == 4 else "SUCCESS") for arm in controls.ARMS for i in range(5)]

        def publish(records):
            data = "\n".join(records).encode()
            (folder / "tests.tsv").write_bytes(data)
            receipt = put(folder / "summary.json", dict(info, data=hashlib.sha256(data).hexdigest()))
            row = dict(run=RUN, scope="full", receipt=receipt)
            self.publish(self.pointer, dict(self.document, applications={app: row}, manifests={app: manifest}))

        publish(lines)
        view = dict(default=BUILD, apps=[app], updated=self.view["updated"],
                    builds={BUILD: {app: [pair(verdict="uncompared-tests")]}})
        phases = [(RUN, app, a, 4, 5, 4, 0, 1, i, 0, 0, 1, 1, None, manifest) for i, a in enumerate(controls.ARMS)]
        for records in (phases, phases[:1]):
            with closing(progress_store.build_database(view, phases=records, diagnostics=self.collect())) as db:
                item = progress_store.project(db)["scenarios"]["app-" + app]
                self.assertEqual("review", item["status"])
                self.assertEqual(len(records) == 2, "按 Gradle" in "".join(item["limitations"]))
                self.assertNotIn("PRIVATE", json.dumps(item))
        for bad in (lines[:-1], lines + [lines[-1]], lines[:-1] + [lines[-1].replace("m4", "m3")],
                    lines[:-1] + [lines[-1].replace("SKIPPED", "SUCCESS")]):
            publish(bad)
            self.assertFalse(self.collect(invalid=1))
        seals["block"] = "3" * 64
        publish(lines)
        self.assertFalse(self.collect(invalid=1))

    def test_browser_explanation_requires_same_names_and_both_attempts(self):
        app = "javalin"
        earlier = "20261211T105500Z-000000000002"
        manifests = {}
        for rid in (earlier, RUN):
            retry = rid == RUN
            directory = self.archive / "jvm-evidence" / rid
            phases = {}
            for arm in controls.ARMS:
                block = arm == "block"
                side = directory / app / arm
                summary = dict(app=app, arm=arm, identity={"sha256": BUILD} if block else None,
                               agent=dict(starts=int(block)), detections=[], timed_out=False, agent_changed=False,
                               exit_code=0 if retry else 1, tests=dict(total=5, skipped=0, passed=5 if retry else 0,
                                                                    failed=0 if retry else 5), ref="rev", image_id="image")
                cases = {"PRIVATE" + str(i): "passed" if retry else "failed" for i in range(5)}
                log = b"Driver location: /tmp/wdm/chromedriver/1" if retry else b"UnknownHostException: googlechromelabs.github.io"
                files = {"summary.json": put(side / "summary.json", summary), "tests.json": put(side / "tests.json", cases),
                         "test.console.log": hashlib.sha256(log).hexdigest()}
                (side / "test.console.log").write_bytes(log)
                phases[app + "/" + arm] = dict(files_sha256=put(side / "files.json", files))
            meta = dict(agent_sha256=BUILD, state="complete", selected_apps=[app], selected_arms=list(controls.ARMS), phases=phases)
            manifests[rid] = put(directory / "run.json", meta)

        def publish():
            row = dict(run=RUN, scope="components", previous=earlier, previous_manifest=manifests[earlier])
            self.publish(self.pointer, dict(self.document, applications={app: row}, manifests={app: manifests[RUN]}))

        publish()
        view = dict(default=BUILD, apps=[app], updated=self.view["updated"], supplemental={BUILD: {app: [
            pair(earlier, recipe="a", verdict="baseline-too-small", baseFailed=5, failed=5, minimumPassed=5),
            pair(recipe="b")]}})
        records = [(rid, app, a, 4, 5, 5 - n, n, 0, int(a == "block"), 0, 0, 1, 1, None, manifests[rid])
                   for rid, n in ((earlier, 5), (RUN, 0)) for a in controls.ARMS]
        for rows in (records, records[1:], records[:-1]):
            with closing(progress_store.build_database(view, phases=rows, diagnostics=self.collect())) as db:
                item = progress_store.project(db)["scenarios"]["app-" + app]
                self.assertEqual(("review", 0), (item["status"], item["has_full"]))
                self.assertEqual(len(rows) == 4, "镜像自带" in "".join(item["limitations"]))
                self.assertNotIn("PRIVATE", json.dumps(item))
        cases["different"] = cases.pop("PRIVATE1")
        files["tests.json"] = put(side / "tests.json", cases)
        phases[app + "/block"]["files_sha256"] = put(side / "files.json", files)
        manifests[RUN] = put(self.run, meta)
        publish()
        self.assertFalse(self.collect(invalid=1))
        manifests[RUN] = put(self.run, dict(meta, agent_sha256="f" * 64))
        publish()
        self.assertFalse(self.collect(invalid=1))

    def test_http_rechecks_preserve_unmatched_cases_and_skips(self):
        phases = dict(baseline="1" * 64, block="2" * 64)
        manifest = put(self.run, dict(agent_sha256=BUILD, state="complete", selected_apps=["keycloak"],
                       selected_arms=list(controls.ARMS), phases={"keycloak/" + a: dict(files_sha256=h)
                       for a, h in phases.items()}))
        plan = "a" * 64
        values = {"b" * 64: 2, "c" * 64: 2, "d" * 64: 2}
        trial = dict(schema=1, plan=plan, agent=BUILD, run=RUN, phases=phases, network="none",
                     same_names=3, dns_skips=1, arms={
                         a: dict(passed=4, skipped=1, original_values=[list(values)[i]], values=values.copy(),
                                 https_retested=1, starts=2*i, events=0, failures=0)
                         for i, a in enumerate(controls.ARMS)})
        folder = self.pointer.parents[1] / "keycloak-full/controls" / plan

        def publish():
            digest = put(folder / "next", trial)
            (folder / "next").replace(folder / (digest + ".json"))
            row = dict(run=RUN, scope="full", plan=plan, receipt=digest)
            self.publish(self.pointer, dict(self.document, applications={"keycloak": row},
                                            manifests={"keycloak": manifest}))

        publish()
        for skipped in (1, 2):
            data = dict(default=BUILD, apps=["keycloak"], updated=self.view["updated"],
                        builds={BUILD: {"keycloak": [pair(verdict="uncompared-tests")]}})
            records = [(RUN, "keycloak", a, 4, 5, 5-skipped, 0, skipped, i, 0, 0, 1, 1, None, manifest)
                       for i, a in enumerate(controls.ARMS)]
            with closing(progress_store.build_database(data, phases=records, diagnostics=self.collect())) as db:
                case = progress_store.project(db)["scenarios"]["app-keycloak"]
                self.assertEqual(("review", 1, 5), (case["status"], case["has_full"], case["tests"]))
                self.assertEqual(skipped == 1, "6 次编码检查" in "".join(case["limitations"]))
                self.assertNotIn("b" * 64, json.dumps(case))
        for field, value in (("values", {"c" * 64: 2}), ("original_values", ["b" * 64]),
                             ("starts", 1), ("https_retested", 0), ("failures", 1), ("events", 1)):
            arm = trial["arms"]["block"]
            old, arm[field] = arm[field], value
            publish()
            self.assertFalse(self.collect(invalid=1))
            arm[field] = old
        trial["network"] = "connected"
        publish()
        self.assertFalse(self.collect(invalid=1))

    def test_alert_reasons_are_bound_to_matched_counts_and_both_phase_receipts(self):
        app = "jetty"
        stream, recording, library = ("f" * 64, "a" * 64, "b" * 64)
        phases = {}
        for arm in controls.ARMS:
            folder = self.run.parent / app / arm
            cp = put(folder / "classpath.json", dict(entries={"SECRET": dict(status="jar", sha256=library)}))
            files = {"classpath.json": cp, "calls.jfr": recording, "events.jsonl": stream}
            phases[app + "/" + arm] = dict(files_sha256=put(folder / "files.json", files))
        seal = put(self.run, dict(agent_sha256=BUILD, state="complete", selected_apps=[app],
                                  selected_arms=list(controls.ARMS), phases=phases))
        base = dict(run=RUN, scope="components", manifest=seal, stream=stream)
        one = dict(base, kind="compiled-classes", alerts=3, main=2, test=1, recording=recording, same_outputs=True)
        two = dict(base, kind="upload-fixtures", alerts=4, named=2, length_only=2, fixtures=2, tests=2, library=library)

        def publish():
            self.publish(self.pointer, dict(self.document, applications={}, manifests={}, alert_observations=[one, two]))

        publish()
        for n in (2, 3):
            rules = [dict(id=rule, action="log", count=v) for rule, v in
                     (("writeFile_script", n), ("fileUpload_multipart_html", 4))]
            sample = pair(verdict="recorded-only", events=n + 4, rules=rules)
            view = dict(default=BUILD, apps=[app], updated=self.view["updated"], supplemental={BUILD: {app: [sample]}})
            rows = [(RUN, app, arm, 4, 5, 5, 0, 0, i, i*(n+4), 0, 1, 1, None, seal)
                    for i, arm in enumerate(controls.ARMS)]
            for records in (rows, rows[:1]):
                with closing(progress_store.build_database(view, phases=records, diagnostics=self.collect())) as db:
                    card = progress_store.project(db)["scenarios"]["app-jetty"]
                    reasons = card.get("alertReasons", [])
                    self.assertEqual(n + 4, card["logged"])
                    self.assertEqual(0 if len(records) == 1 else 4 + (3 if n == 3 else 0), sum(r["count"] for r in reasons))
                    self.assertNotIn("SECRET", json.dumps(card))
                    self.assertNotIn(recording, json.dumps(card))
        for record, key, bad in ((one, "same_outputs", False), (one, "test", 3), (one, "recording", "0"*64),
                                 (two, "named", 1), (two, "library", "c"*64), (two, "tests", 1),
                                 (two, "stream", "0"*64), (two, "manifest", "e"*64)):
            good, record[key] = record[key], bad
            publish()
            self.assertFalse(self.collect(invalid=1))
            record[key] = good

    def test_same_rule_in_separate_selected_runs_keeps_every_explained_alert(self):
        app, seal = "jetty", "f" * 64
        samples, phases, diagnostics = [], [], []
        # The first run was superseded. Two current runs have identical metrics,
        # and another records a different set of class writes.
        for i, (recipe, main) in enumerate([("server", 9), ("server", 2), ("client", 2), ("http", 4)]):
            run = RUN[:-1] + str(i)
            count = main + 1
            samples.append(pair(run, recipe=recipe, verdict="recorded-only", events=count,
                                rules=[dict(id="writeFile_script", action="log", count=count)]))
            phases.extend((run, app, arm, 4, 5, 5, 0, 0, j, j * count, 0, 1, 1, None, seal)
                          for j, arm in enumerate(controls.ARMS))
            diagnostics.append(controls.Diagnostic(app, run, seal, self.record.stem, "compiled-classes",
                               dict(alerts=count, main=main, test=1), {}, {}, scope="components"))
        view = dict(default=BUILD, apps=[app], updated=self.view["updated"], supplemental={BUILD: {app: samples}})
        with closing(progress_store.build_database(view, phases=phases, diagnostics=[diagnostics])) as db:
            card = progress_store.project(db)["scenarios"]["app-jetty"]
            self.assertEqual(11, card["logged"])
            by_count = {item["count"]: item["reason"] for item in card["alertReasons"]}
            self.assertEqual({5, 6}, set(by_count))
            self.assertIn("每轮 3 条", by_count[6])
            self.assertIn("4 个应用类", by_count[5])
            self.assertNotIn("包名", by_count[5])
            db.execute("""UPDATE application_diagnostics SET metrics=json_set(metrics,
                       '$.package_alerts',2,'$.deployment_alerts',2) WHERE kind='compiled-classes'""")
            updated = progress_store.project(db)["scenarios"]["app-jetty"]
            self.assertEqual(11, updated["logged"])
            self.assertTrue(all("包名含 webapp" in r["reason"] for r in updated["alertReasons"]))
            # Context from the same scope and rule already explains these events.
            groups = {"app-jetty": {"alertReasons": [dict(rule="writeFile_script", scope="components", count=11)]}}
            controls.project(db, groups)
            self.assertEqual(1, len(groups["app-jetty"]["alertReasons"]))

    def test_deployment_writes_need_matching_worker_and_stream(self):
        app = "tomcat9"
        worker = "org.apache.catalina.startup.TestHostConfigAutomaticDeploymentExample"
        logs, streams = {}, {}
        for arm, digest in zip(controls.ARMS, ("b" * 64, "c" * 64)):
            streams[arm] = {worker: digest}
            index = {"jvm/jfr/worker.jfr": digest, "events.jsonl": "a" * 64}
            logs[app + "/" + arm] = dict(files_sha256=put(self.run.parent / app / arm / "files.json", index))
        stamp = put(self.run, dict(agent_sha256=BUILD, state="complete", selected_apps=[app],
                                   selected_arms=list(controls.ARMS), phases=logs))
        folder = self.pointer.parents[1] / "request-tests/tomcat9/groups/lifecycle"
        report = dict(run=RUN, classes=streams, agent_starts=1, deployments=dict(
            alerts=3, destinations=1, stream="a" * 64, recordings={"c" * 64: 3}))

        def publish():
            seal = put(folder / "next", report)
            (folder / "next").rename(folder / ("recordings-" + seal + ".json"))
            row = dict(run=RUN, scope="components", manifest=stamp, stream="a" * 64,
                       kind="deployment-tests", alerts=3, receipt=seal)
            self.publish(self.pointer, dict(self.document, applications={}, manifests={}, alert_observations=[row]))

        publish()
        item = self.collect()[0][0]
        self.assertEqual(item.metrics, dict(alerts=3, classes=1, destinations=1))
        for target, key, bad in ((report, "agent_starts", 2), (report["deployments"], "destinations", 4),
                                 (report["deployments"], "stream", "f" * 64),
                                 (report["deployments"], "recordings", {"b" * 64: 3}),
                                 (report["deployments"], "recordings", {"c" * 64: 2})):
            original, target[key] = target[key], bad
            publish()
            self.assertFalse(self.collect(invalid=1))
            target[key] = original
        for arm in controls.ARMS:
            streams[arm]["AnotherTest"] = streams[arm].pop(worker)
        publish()
        self.assertFalse(self.collect(invalid=1))

    def test_deployment_details_refine_the_same_observation_count(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE application_diagnostics(scenario,kind,metrics,scope,run)")
            db.execute("CREATE TABLE alert_bases(scenario,run,scope,rule,operation,basis,occurrences)")
            db.execute("INSERT INTO application_diagnostics VALUES(?,?,?,?,?)",
                       ("app-tomcat9", "deployment-tests", json.dumps(dict(alerts=3, classes=2, destinations=1)),
                        "components", RUN))
            basis = controls.BASES["deployment_artifact"]
            for run, operation, count, expected in (
                (RUN, "war-file", 2, False), (RUN, "war-file", 3, True), (RUN, "war-file", 5, True),
                ("other", "war-file", 3, False), (RUN, "jar-file", 3, False), (RUN, "class-file", 3, False),
            ):
                db.execute("DELETE FROM alert_bases")
                db.execute("INSERT INTO alert_bases VALUES(?,?,?,?,?,?,?)",
                           ("app-tomcat9", run, "components", basis.rules[0], operation, "deployment_artifact", min(count, 3)))
                reason = dict(rule=basis.rules[0], scope="components", count=count, title=basis.title, reason=basis.reason)
                group = {"alertReasons": [reason]}
                controls.project(db, {"app-tomcat9": group})
                self.assertEqual(count, sum(r["count"] for r in group["alertReasons"]))
                self.assertEqual([3] if expected else [], [r["count"] for r in group["alertReasons"] if "WAR" in r["title"]])

    def test_map_and_login_alerts_do_not_borrow_evidence_from_other_runs(self):
        for app, kind in (("geoserver", "map-image"), ("shiro", "login-window")):
            stream = "a" * 64
            seals = {a: put(self.run.parent / app / a / "files.json", {"events.jsonl": stream, "arm": a})
                     for a in controls.ARMS}
            stamp = put(self.run, dict(agent_sha256=BUILD, state="complete", selected_apps=[app],
                        selected_arms=list(controls.ARMS), phases={app + "/" + k: dict(files_sha256=v)
                        for k, v in seals.items()}))
            row = dict(run=RUN, scope="components", manifest=stamp, stream=stream, kind=kind, alerts=1)
            checks = self.pointer.parents[1]
            if app == "geoserver":
                folder = checks / "geoserver-protocol"
                plan = put(folder / "next", dict(run=RUN, agent=BUILD, phases=seals))
                (folder / plan).mkdir()
                (folder / "next").rename(folder / plan / "plan.json")
                proof = dict(trial=plan, windows=[[1, 2], [5, 7]], event=6, arms={a: dict(tested=3) for a in controls.ARMS})
                row.update(plan=plan, stacks=put(folder / plan / "checked-stack.json", proof), tests=3)
            else:
                folder = checks / "shiro-full/clean-verify"
                alerts = dict(sample_tests=1, events=[dict(active=2, sample=1, parent=1)])
                trial = dict(agent=BUILD, clean=dict(run=RUN, phases=seals, arms={"block": dict(alerts=alerts)}))
                seal = put(folder / "next", trial)
                (folder / "next").rename(folder / ("verified-" + seal + ".json"))
                row.update(trial=seal, part="clean")
            self.publish(self.pointer, dict(self.document, applications={}, manifests={}, alert_observations=[row]))
            self.assertEqual(kind, self.collect()[0][0].kind)
            other = "20261211T132700Z-000000000004"
            (self.run.parent.parent / other).mkdir(exist_ok=True)
            (self.run.parent.parent / other / "run.json").write_bytes(self.run.read_bytes())
            for arm in controls.ARMS:
                put(self.run.parent.parent / other / app / arm / "files.json", {"events.jsonl": stream, "arm": arm})
            self.publish(self.pointer, dict(self.document, applications={}, manifests={},
                                            alert_observations=[dict(row, run=other)]))
            self.assertFalse(self.collect(invalid=1))
            row["alerts"] = 2
            self.publish(self.pointer, dict(self.document, applications={}, manifests={}, alert_observations=[row]))
            self.assertFalse(self.collect(invalid=1))

    def test_local_map_reference_requires_the_recorded_path_and_rule(self):
        app = "geoserver"
        resource = "[dtd] file:/work/src/src/wms/src/test/resources/geoserver/schemas/wms/1.1.1/WMS_MS_Capabilities.dtd"
        event = dict(event="ohmyrasp-detection", algorithm="java17_xxe_external_entity_protocol", action="log",
                     hook="XMLEntityManager.setupCurrentEntity",
                     details=dict(decision_basis="local_entity", entity=resource))
        folder = self.run.parent / app
        def record(second):
            data = b"".join(json.dumps(item).encode() + b"\n" for item in (dict(kind="startup"), event, second))
            stream = hashlib.sha256(data).hexdigest()
            phases = {app + "/" + arm: dict(files_sha256=put(folder / arm / "files.json", {"events.jsonl": stream}))
                      for arm in controls.ARMS}
            (folder / "block/events.jsonl").write_bytes(data)
            stamp = put(self.run, dict(agent_sha256=BUILD, state="complete", selected_apps=[app],
                                       selected_arms=list(controls.ARMS), phases=phases))
            row = dict(scope="components", kind="map-local-dtd", alerts=2, run=RUN, manifest=stamp, stream=stream)
            self.publish(self.pointer, dict(self.document, applications={}, manifests={}, alert_observations=[row]))
            return stamp

        stamp = record(event)
        sample = pair(verdict="recorded-only", events=2, rules=[dict(id="xxe_protocol", action="log", count=2)])
        view = dict(default=BUILD, apps=[app], updated=self.view["updated"], supplemental={BUILD: {app: [sample]}})
        phases = [(RUN, app, arm, 4, 5, 5, 0, 0, i, 2*i, 0, 1, 1, None, stamp)
                  for i, arm in enumerate(controls.ARMS)]
        with closing(progress_store.build_database(view, phases=phases, diagnostics=self.collect())) as db:
            card = progress_store.project(db)["scenarios"]["app-geoserver"]
            reason, = card["alertReasons"]
            self.assertEqual((reason["rule"], reason["count"]), ("xxe_protocol", 2))
            self.assertNotIn("/work/", json.dumps(card))

        with (folder / "block/events.jsonl").open("ab") as out:
            out.write(b"\n")
        self.assertFalse(self.collect(invalid=1))
        for other in (dict(event, event="other"), dict(event, action="block"),
                      dict(event, algorithm="other"), dict(event, hook="other"),
                      dict(event, details=dict(event["details"], entity=resource + ".bak")),
                      dict(event, details=dict(event["details"], decision_basis="other"))):
            record(other)
            self.assertFalse(self.collect(invalid=1))

    def test_local_dtd_trial_is_bound_to_the_original_partial_run(self):
        phases = dict(baseline="1" * 64, block="2" * 64)
        manifest = put(self.run, dict(agent_sha256=BUILD, state="complete", selected_apps=["geoserver"],
                       selected_arms=list(controls.ARMS), phases={"geoserver/" + a: dict(files_sha256=h)
                       for a, h in phases.items()}))
        plan = "a" * 64
        counts = {"b" * 64: 2}
        trial = dict(schema=1, plan=plan, agent=BUILD, run=RUN, resource="c" * 64, phases=phases,
                     original_tests=5, original_alerts=3, original_local_dtd=2, original_loopback=1, arms={
                         a: dict(selection="d" * 64, recording=phases[a], total=4, passed=4, starts=i, blocks=0,
                                 alerts=2*i, reads=counts, linked_alerts=counts if i else {})
                         for i, a in enumerate(controls.ARMS)})
        folder = self.pointer.parents[1] / "geoserver-xml-references" / plan

        def publish():
            digest = put(folder / "next", trial)
            (folder / "next").replace(folder / (digest + ".json"))
            row = dict(run=RUN, scope="components", plan=plan, receipt=digest)
            self.publish(self.pointer, dict(self.document, applications={"geoserver": row},
                                            manifests={"geoserver": manifest}))

        publish()
        for n, rule, explain in ((3, "xxe_protocol", True), (2, "xxe_protocol", False), (3, "other", False)):
            sample = pair(verdict="recorded-only", events=n, rules=[dict(id=rule, action="log", count=n)])
            data = dict(default=BUILD, apps=["geoserver"], updated=self.view["updated"],
                        supplemental={BUILD: {"geoserver": [sample]}})
            records = [(RUN, "geoserver", a, 4, 5, 5, 0, 0, i, i*n, 0, 1, 1, None, manifest)
                       for i, a in enumerate(controls.ARMS)]
            with closing(progress_store.build_database(data, phases=records, diagnostics=self.collect())) as db:
                case = progress_store.project(db)["scenarios"]["app-geoserver"]
                self.assertEqual((n, 0, 1), (case["logged"], case["has_full"], case["has_partial"]))
                self.assertEqual(explain, "各读取这份 DTD 文件 2 次" in "".join(case["limitations"]))
                self.assertEqual(explain, "地图服务说明" in json.dumps(case.get("alertReasons", []), ensure_ascii=False))
                self.assertNotIn("b" * 64, json.dumps(case))
        for field, value in (("linked_alerts", {"e" * 64: 2}), ("recording", phases["baseline"]),
                             ("starts", 0), ("blocks", 1), ("passed", 3), ("selection", "f" * 64)):
            arm = trial["arms"]["block"]
            old, arm[field] = arm[field], value
            publish()
            self.assertFalse(self.collect(invalid=1))
            arm[field] = old
        trial["phases"]["baseline"] = "0" * 64
        publish()
        self.assertFalse(self.collect(invalid=1))

    def test_live_cxf_health_does_not_clear_a_direct_dispatch_failure(self):
        manifest = put(self.run, dict(agent_sha256=BUILD, state="complete", selected_apps=["cxf"],
                                      selected_arms=list(controls.ARMS)))
        observations = {
            name: dict(plan="a" * 64, report="b" * 64, arms={
                arm: dict(http_200=6, agent_starts=i, direct_reads=1+i, wrapped_reads=[1] * 3,
                          service_entries=[1] * 4, actions=[]) for i, arm in enumerate(controls.ARMS)})
            for name in ("tomcat10", "tomcat11", "jetty12")}
        row = dict(run=RUN, scope="components", containers=observations)
        doc = dict(self.document, applications={"cxf": row}, manifests={"cxf": manifest})
        self.publish(self.pointer, doc)
        failed = pair(verdict="command-failed", failed=1, failureCounts={"block": {"extra-call": 1}})
        data = dict(default=BUILD, apps=["cxf"], updated=self.view["updated"],
                    supplemental={BUILD: {"cxf": [failed]}})
        phases = [(RUN, "cxf", a, 4, 5, 5-i, i, 0, i, 0, 0, 1, 1, None, manifest)
                  for i, a in enumerate(controls.ARMS)]
        for problem in ("extra-call", "timeout"):
            failed["failureCounts"]["block"] = {problem: 1}
            with closing(progress_store.build_database(data, phases=phases, diagnostics=self.collect())) as db:
                item = progress_store.project(db)["scenarios"]["app-cxf"]
                self.assertEqual(("changed", 0, 1), (item["status"], item["has_full"], item["has_partial"]))
                self.assertEqual(problem == "extra-call", "各发出 18 次" in "".join(item["limitations"]))
        arm = observations["jetty12"]["arms"]["block"]
        for field, value in (("actions", ["log"]), ("wrapped_reads", [1, 2, 1]), ("http_200", 5),
                             ("direct_reads", 1), ("service_entries", [1]), ("agent_starts", 0)):
            old, arm[field] = arm[field], value
            self.publish(self.pointer, doc)
            self.assertFalse(self.collect(invalid=1))
            arm[field] = old
        del observations["tomcat10"]
        self.publish(self.pointer, doc)
        self.assertFalse(self.collect(invalid=1))

    def test_listener_repetition_needs_both_comparisons_and_never_promotes_a_subset(self):
        earlier = "20261211T105500Z-000000000002"
        meta = dict(agent_sha256=BUILD, state="complete", selected_apps=["jetty"], selected_arms=list(controls.ARMS))
        old = self.archive / "jvm-evidence" / earlier / "run.json"
        seal = put(old, dict(meta, apps_sha256="1" * 64))
        current = put(self.run, dict(meta, apps_sha256="2" * 64))
        row = dict(run=RUN, previous=earlier, scope="components", receipt="3" * 64, plan="4" * 64,
                   previous_manifest=seal, headers=1, tests=5, counts={
                       "baseline": dict(attempted=3, passed=2, alerts=0, orders={"pass": 2, "PRIVATE": 1}),
                       "block": dict(attempted=3, passed=3, alerts=0, orders={"pass": 3})})
        doc = dict(self.document, applications={"jetty": row}, manifests={"jetty": current})
        self.publish(self.pointer, doc)
        data = dict(default=BUILD, apps=["jetty"], updated=self.view["updated"], supplemental={BUILD: {"jetty": [
            pair(earlier, recipe="a", verdict="baseline-too-small", baseFailed=2, failed=2, minimumPassed=5),
            pair(recipe="b")]}})
        phases = [(rid, "jetty", a, 4, 5, 5 - failed, failed, 0, int(a == "block"), 0, 0, 1, 1, None, digest)
                  for rid, failed, digest in ((earlier, 2, seal), (RUN, 0, current)) for a in controls.ARMS]
        for records in (phases, phases[1:], phases[:-1]):
            with closing(progress_store.build_database(data, phases=records, diagnostics=self.collect())) as db:
                item = progress_store.project(db)["scenarios"]["app-jetty"]
                self.assertEqual(("review", 0, 1), (item["status"], item["has_full"], item["has_partial"]))
                self.assertEqual(len(records) == 4, "异步测试" in "".join(item["limitations"]))
                self.assertNotIn("PRIVATE", json.dumps(item))
                self.assertIsNone(db.execute("PRAGMA foreign_key_check").fetchone())
        put(old, dict(meta, agent_sha256="5" * 64))
        self.assertFalse(self.collect(invalid=1))

    def test_timing_numbers_are_never_interpreted_as_strings_or_a_proven_cause(self):
        original = dict(status="failed", query_interval_ms=3001, gc_overlap_ms=2842.8)
        measured = dict(status="passed", query_interval_ms=175)
        trial = dict(arms=dict(baseline=original, block=measured), default_delay_ms=2000)
        kind, values, _, _ = next(controls.controls("solr", trial))
        self.assertEqual(2843, values["pause"])
        self.assertIn("尚不能确认", controls.MESSAGES[kind].format(**values))
        for sample in ("500", True, -1, 4000, float("inf"), float("nan")):
            original["gc_overlap_ms"] = sample
            with self.assertRaises(ValueError):
                list(controls.controls("solr", trial))

    def test_git_queries_must_match_the_sealed_arms_and_alert_counts(self):
        phases = {"vertx/" + arm: dict(files_sha256=str(i)*64) for i, arm in enumerate(controls.ARMS)}
        self.manifest = put(self.run, dict(agent_sha256=BUILD, state="complete", phases=phases,
                                          selected_apps=["vertx"], selected_arms=list(controls.ARMS)))
        alerts = {"git-version": 2}
        arms = {arm: dict(phase=phases["vertx/"+arm]["files_sha256"], all_queries=alerts,
                          roles=dict(gradle=2)) for arm in controls.ARMS}
        obs = dict(run=RUN, arms=arms, alerts=alerts, associations={"unique-temporal-match": 2})
        report = dict(build=BUILD, schema=3, applications={"vertx": obs})
        self.publish(self.git, report)
        verified = self.collect(self.git)
        rule = "command_execution_exploit_primitive"
        phases = [(RUN, "vertx", arm, 4, 5, 5, 0, 0, int(arm == "block"),
                   2 if arm == "block" else 0, 0, 2, 1, None, self.manifest) for arm in controls.ARMS]
        for actual in (1, 2):
            query = dict(rule=rule, operation="git-version", count=actual, located=0, suites=0, tests=0)
            self.view["builds"][BUILD]["vertx"] = [pair(events=2, verdict="recorded-only",
                rules=[dict(id=rule, action="log", count=2)], junitOutput=dict(contexts=[query]))]
            with closing(progress_store.build_database(self.view, phases=phases, diagnostics=verified)) as db:
                item = progress_store.project(db)["scenarios"]["app-vertx"]
                self.assertEqual(2, item["logged"])
                self.assertEqual(actual == 2, "Gradle" in "".join(item["limitations"]))
        arms["block"]["phase"] = "2"*64
        self.publish(self.git, report)
        self.assertFalse(self.collect(self.git, invalid=1))

    def test_groovy_queries_with_mixed_timing_do_not_require_a_gradle_worker(self):
        queries = {"git-config": 1, "git-version": 1}
        arms = {a: dict(roles={"maven": 4}, all_queries={k: 2 for k in queries},
                        stack_families={"groovy": 2}, stack_results={
                            k: {"script_evaluation": 1, "-": 1} for k in queries}) for a in controls.ARMS}
        row = dict(alerts=queries, arms=arms, associations={"unique-temporal-match": 1, "ambiguous": 1})
        kind, metrics, failures, counts = next(controls.git_controls(row))
        self.assertEqual(("git-groovy", dict(queries=2, matched=1, ambiguous=1), {}, queries),
                         (kind, metrics, failures, counts))
        for arm in arms.values():
            arm.update(roles={"gradle": 2}, all_queries=queries)
        self.assertEqual("git-gradle-mixed", next(controls.git_controls(row))[0])
        arms["baseline"]["roles"] = {"maven": 2}
        arms["baseline"]["stack_results"]["git-version"]["script_evaluation"] = 0
        with self.assertRaises(ValueError):
            list(controls.git_controls(row))

    def test_concurrent_updates_keep_both_resource_settings_and_original_failure(self):
        app = "jgit"
        manifest = put(self.run, dict(agent_sha256=BUILD, state="complete", selected_apps=[app],
                                      selected_arms=list(controls.ARMS)))
        folder = self.pointer.parents[1] / "jgit-merge-prompt" / ("profile-" + RUN)
        resources = {"quota": ["--cpus", "2", "--memory", "1g"],
                     "pinned": ["--cpus", "4", "--cpuset-cpus", "0,1,2,3", "--memory", "16g", "--memory-swap", "16g"]}
        order = [(mode, side) for mode in resources for side in ("ab", "ba")]
        plan = dict(run=RUN, jar=BUILD, repeats=2, resources=resources, order=order)
        details = {str(i): dict(mode=mode, order=side, assertions=dict(baseline=[1], block=[1, 2] if i == 2 else []))
                   for i, (mode, side) in enumerate(order)}
        failed = dict(quota=dict(baseline=2, block=0), pinned=dict(baseline=2, block=2))
        summary = dict(plan=put(folder / "plan.json", plan), run=RUN, details=details,
                       repeats_per_arm_per_profile=4, failed=failed)
        profiles = dict(failed=failed, attempts=4, run=RUN, report=put(folder / "summary.json", summary))
        doc = dict(self.document, manifests={app: manifest}, applications={app: dict(run=RUN, profiles=profiles)})
        self.publish(self.pointer, doc)
        row = dict(self.row, failureCounts={a: {"assertion": 1} for a in controls.ARMS})
        data = dict(self.view, apps=[app], builds={BUILD: {app: [row]}})
        phases = [(rid, app, *values, manifest) for rid, _, *values, _ in self.phases]
        with closing(progress_store.build_database(data, phases=phases, diagnostics=self.collect())) as db:
            item = progress_store.project(db)["scenarios"]["app-jgit"]
            self.assertEqual(("review", 1, 1), (item["status"], item["baseline_failed"], item["protected_failed"]))
            self.assertIn("开启后失败 0 次", "".join(item["limitations"]))
            self.assertIn("开启后失败 2 次", "".join(item["limitations"]))
        for bad in ([2, 2], [1, 3], [True, 2], [1]):
            details["2"]["assertions"]["block"] = bad
            profiles["report"] = put(folder / "summary.json", summary)
            self.publish(self.pointer, doc)
            self.assertFalse(self.collect(invalid=1))
        details["2"]["assertions"]["block"] = [1, 2]
        for change in (dict(order=[("quota", "ab")] * 4), dict(jar="2" * 64), dict(run="stale")):
            summary["plan"] = put(folder / "plan.json", dict(plan, **change))
            profiles["report"] = put(folder / "summary.json", summary)
            self.publish(self.pointer, doc)
            self.assertFalse(self.collect(invalid=1))

    def test_branch_and_repository_queries_need_the_same_operations_on_both_sides(self):
        queries = {"git-branch": 4, "git-directory": 1}
        arms = {a: dict(roles={"gradle": 5}, all_queries=dict(queries)) for a in controls.ARMS}
        row = dict(alerts=queries, arms=arms, associations={"unique-temporal-match": 5})
        result, = controls.git_controls(row)
        self.assertEqual(("git-gradle", {"queries": 5}, {}, queries), result)
        mixed = dict(row, associations={"unique-temporal-match": 2, "ambiguous": 3})
        kind, metrics, _, _ = next(controls.git_controls(mixed))
        self.assertEqual({"queries": 5, "matched": 2, "ambiguous": 3}, metrics)
        self.assertIn("3 条无法逐条区分", controls.MESSAGES[kind].format(**metrics))
        with self.assertRaises(ValueError):
            list(controls.git_controls(dict(row, associations={"unique-temporal-match": 4, "ambiguous": 2})))
        for changed in ({"git-branch": 5}, {"git-directory": 4, "git-branch": 1}):
            arms["baseline"]["all_queries"] = changed
            with self.assertRaises(ValueError):
                list(controls.git_controls(row))
        for unknown in ({"arbitrary-command": 5}, {"git-branch": 5, "git-directory": 0}):
            invalid = {a: dict(roles={"gradle": 5}, all_queries=unknown) for a in controls.ARMS}
            with self.assertRaises(ValueError):
                list(controls.git_controls(dict(row, alerts=unknown, arms=invalid)))
