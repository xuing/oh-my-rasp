"""Layer reports have their own source-bound scope and expose only public summaries."""

import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import layer_view

from coverage_data import DashboardData, script_id
from server import ROOT, Snapshots


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())


def hashed(folder, prefix, doc):
    raw = json.dumps(doc).encode()
    digest = hashlib.sha256(raw).hexdigest()
    save(folder / (prefix + digest + ".json"), raw)
    return digest


class LayerViewTest(unittest.TestCase):
    def test_input_rule_counts_exclude_controls_and_repeated_log_occurrences(self):
        case = "advisory/sample/java11.sh"
        checks = [["a"*64,"observed","archived-event","b"*64,9],
                  ["c"*64,"fixture","control","d"*64,1]]
        detector = dict(rules=["observed", "fixture"], sources={"archived-event":1, "control":1})
        pack = dict(detectors=dict(inputs={"a"*64: [], "c"*64: []}, cases={case:dict(checks=checks)}))
        self.assertEqual({"observed":1}, layer_view.input_rules(pack, case, detector))
        self.assertEqual({}, layer_view.input_rules({}, case, detector))
        for index, bad in ((0,"f"*64), (1,"unrelated"), (2,"control"), (3,"short"), (4,0)):
            saved, checks[0][index] = checks[0][index], bad
            with self.assertRaises(ValueError):
                layer_view.input_rules(pack, case, detector)
            checks[0][index] = saved

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.project = Path(tmp.name)
        archive = self.project / "evidence"
        self.jar = b"candidate for layer screen"
        self.sha = hashlib.sha256(self.jar).hexdigest()
        self.candidate = archive / "candidates" / ("sha256-" + self.sha)
        save(self.candidate / "ohmyrasp-agent-all.jar", self.jar)
        self.checks = self.candidate / "checks/offline-acceptance"
        self.pointer = self.checks / "latest-layers.json"
        self.case = "advisory/activemq/java11.sh"
        self.app = "app/mybatis-3"
        self.seed = {
            "schema": 1,
            "reference_sha256": self.sha,
            "cases": {
                self.case: {"status": "failed", "shared_sources": True},
                self.app: {"status": "clean", "paired": True},
            },
            "private": "PRIVATE-PATH",
        }
        pack = hashed(self.checks, "", self.seed)

        def layer(source=None):
            return {
                "status": "equal" if source else "no-input",
                "comparisons": int(bool(source)),
                "differences": 0,
                "rules": ["archive_traversal", "PRIVATE_RULE"] if source else [],
                "sources": {source: 1} if source else {},
            }

        self.report = {
            "layers_schema": 1,
            "selection": "all",
            "candidate_sha256": self.sha,
            "reference_sha256": self.sha,
            "pack_sha256": pack,
            "seconds": 0.125,
            "raw": "/private/PRIVATE-PATH",
            "cases": {
                self.case: {
                    "behavior": "unverified",
                    "reference_status": "failed",
                    "replay_status": "equal",
                    "shared_sources": True,
                    "layers": {
                        "policy": layer("finding"),
                        "detector": layer("archived-event"),
                        "hook": layer(),
                    },
                    "gaps": {"shared": 3},
                },
                self.app: {
                    "behavior": "clean",
                    "reference_status": "clean",
                    "replay_status": "equal",
                    "shared_sources": False,
                    "layers": {
                        "policy": layer(),
                        "detector": layer("test-class"),
                        "hook": layer("servlet"),
                    },
                    "gaps": {},
                },
            },
        }
        save(
            self.candidate / "checks/application-set.json",
            {
                "candidate_sha256": self.sha,
                "applications": {"mybatis-3": {"verdict": "not-run"}},
            },
        )
        self.store = Snapshots(
            DashboardData(ROOT, archive, [], None), self.project / "snapshot.html"
        )

    def publish(self, report):
        digest = hashed(self.checks, "layers-", report)
        save(self.pointer, {"schema": 1, "report_sha256": digest})
        return digest

    def snapshot(self):
        self.store.refresh()
        return json.loads(self.store.snapshot[1])

    def test_database_rebuild_agrees_with_page_and_protects_unrelated_files(self):
        import progress
        path = self.project / "progress.sqlite3"
        self.store.database = path
        expected = self.snapshot()["progress"]
        result = progress.read(path)
        self.assertEqual(expected["totals"], result["totals"])
        self.assertEqual(list(expected["scenarios"].values()), result["items"])
        path.unlink()
        self.assertEqual(self.snapshot()["progress"], expected)
        self.assertTrue(path.is_file())
        path.write_bytes(b"unrelated")
        with self.assertRaisesRegex(ValueError, "unrelated database"):
            self.store.refresh()
        self.assertEqual(path.read_bytes(), b"unrelated")

    def test_only_setup_receipts_with_no_inputs_are_labeled(self):
        self.seed["cases"][self.case]["historical_runner"] = {"setup_output_verified": True}
        self.report["pack_sha256"] = hashed(self.checks, "", self.seed)
        self.report["cases"][self.case]["replay_status"] = "no-input"
        self.publish(self.report)
        key = "advisory-" + script_id("activemq/java11.sh")
        self.assertTrue(self.snapshot()["layerReports"][self.sha]["rows"][key]["setupOnly"])
        self.seed["cases"][self.case]["observations"] = ["rule|"]
        self.report["pack_sha256"] = hashed(self.checks, "", self.seed)
        self.publish(self.report)
        self.assertFalse(self.snapshot()["layerReports"][self.sha]["rows"][key]["setupOnly"])

    def test_archive_receipt_must_match_runtime_and_exact_input_set(self):
        from detector_inputs import Corpus

        phase, origin = "a" * 64, "b" * 64
        self.seed["cases"][self.app]["phase_sha256"] = {"baseline": phase}
        self.seed["archive_reads"] = {self.app: dict(java=17, paths=1, baseline_sha256=phase, classpath_sha256=origin)}
        corpus = Corpus([self.app])
        corpus.add(self.app, "file_sensitive_read", "archive-read", origin, "read", "/private/SECRET.jar", "-")
        self.seed["detectors"] = corpus.document()
        self.report["pack_sha256"] = hashed(self.checks, "", self.seed)
        row = self.report["cases"][self.app]
        for rule in ("java17_file_sensitive_read", "readFile_unwanted"):  # the older agent for Java 17, the present one
            receipt = dict(source_java=17, rule=rule, comparisons=1, differences={})
            row["archive_read_hook"] = receipt
            row["layers"]["hook"].update(sources={"archive-path": 1}, rules=[rule])
            self.publish(self.report)
            self.assertNotIn("SECRET", json.dumps(self.snapshot()["layerReports"][self.sha]))
        for field, value in (("rule", "java8_file_sensitive_read"), ("source_java", 8), ("comparisons", 0),
                             ("differences", {"unrelated": {}})):
            row["archive_read_hook"] = {**receipt, field: value}
            self.publish(self.report)
            self.assertFalse(self.snapshot()["layerReports"])

    def test_publication_selects_exact_build_and_report_even_when_older_files_are_touched(self):
        self.store.data.default_candidate = self.sha
        self.publish(self.report)
        self.assertEqual(self.snapshot()["default"], self.sha)
        data = b"next release"
        latest = hashlib.sha256(data).hexdigest()
        folder = self.candidate.parent / ("sha256-" + latest)
        save(folder / "ohmyrasp-agent-all.jar", data)
        report = copy.deepcopy(self.report)
        report["candidate_sha256"] = latest
        report["cases"][self.app]["behavior"] = "unverified"
        checks = folder / "checks/offline-acceptance"
        pointer = checks / "latest-layers.json"
        report_hash = hashed(checks, "layers-", report)
        save(pointer, {"schema": 1, "report_sha256": report_hash})
        selected = self.candidate.parent / "current-layers.json"
        save(selected, dict(schema=1, report_sha256=report_hash, candidate_sha256=latest,
                            published_at="2026-12-10T12:34:56+00:00"))
        os.utime(self.pointer, (1000, 1000))
        os.utime(pointer, (2000, 2000))
        view = self.snapshot()
        self.assertEqual(view["default"], latest)
        for name in ("layerReports", "builds"):
            self.assertEqual(set(view[name]), {latest})
        self.assertNotIn(self.sha, json.dumps(view))
        self.assertEqual(view["layerReports"][latest]["publishedAt"], "2026-12-10T12:34:56+00:00")
        self.assertNotIn("候选 JAR", self.store.snapshot[0].decode())
        self.assertNotIn('id="build"', self.store.snapshot[0].decode())
        os.utime(self.candidate / "checks/application-set.json", (3000, 3000))
        os.utime(self.pointer, (4000, 4000))
        os.utime(selected, (5000, 5000))
        self.assertEqual(self.snapshot()["default"], latest)
        save(pointer, {"schema": 1, "report_sha256": "a"*64})
        self.assertEqual(view["layerReports"], self.snapshot()["layerReports"])
        save(checks / ("layers-" + report_hash + ".json"), b"damaged")
        fallback = self.snapshot()
        self.assertEqual(fallback["default"], latest)
        self.assertFalse(fallback["layerReports"])
        self.assertNotIn(self.sha, json.dumps(fallback))
        self.assertTrue(any("快速验收" in s for s in fallback["warnings"]))

    def test_ambiguous_or_invalid_version_cannot_silently_select_an_older_pass(self):
        self.publish(self.report)
        parent = self.candidate.parent
        other = parent / ("sha256-" + "a"*64) / "checks/offline-acceptance/latest-layers.json"
        save(other, json.loads(self.pointer.read_bytes()))
        with self.assertRaises(ValueError):
            self.snapshot()
        self.store.data.default_candidate = self.sha
        self.assertEqual(self.sha, self.snapshot()["default"])
        marker = parent / "current-layers.json"
        save(marker, dict(schema=1, candidate_sha256="../elsewhere", report_sha256="a"*64))
        with self.assertRaises(ValueError):
            self.snapshot()
        marker.unlink()
        marker.symlink_to(self.pointer)
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_only_consistent_health_read_counts_are_exposed(self):
        from layer_view import health_reads

        change = {"label": "health", "expected": [1, 1, "private"], "candidate": [1, 2, "other"]}
        runs = {"javax": {"differences": [change]}, "jakarta": {"differences": [copy.deepcopy(change)]}}
        row = {"servlet_controls": {"namespaces": runs}}
        self.assertEqual(health_reads(row), {"expected": 1, "actual": 2})
        change["candidate"][1] = 3
        self.assertIsNone(health_reads(row))
        change["candidate"][1] = "private"
        self.assertIsNone(health_reads(row))

    def test_transitions_recompute_from_the_pinned_pair(self):
        from acceptance_diff import compare

        self.report["reader_sha256"] = "a" * 64
        prior = copy.deepcopy(self.report)
        prior["cases"][self.app]["layers"]["hook"].update(status="changed", differences=1)
        prior["cases"][self.app]["replay_status"] = "changed"
        prior_hash = self.publish(prior)
        self.report["comparison"] = dict(compare(prior, self.report), previous_report_sha256=prior_hash)
        self.publish(self.report)
        view = self.snapshot()["layerReports"][self.sha]
        hook = view["rows"]["app-mybatis-3"]["layers"]["hook"]
        self.assertEqual(("fixed", 1), (hook["transition"], hook["priorDifferences"]))
        self.report["comparison"]["transitions"]["fixed"][0]["before"] = 999
        self.publish(self.report)
        self.assertNotIn(self.sha, self.snapshot()["layerReports"])

    def test_detached_controls_only_expose_counts(self):
        self.seed["detectors"] = {"unassigned": {"checks": [["PRIVATE-INPUT", "id", "control"]]}}
        self.report["pack_sha256"] = hashed(self.checks, "", self.seed)
        self.report["classifiers"] = {"changes": {}, "unassigned": {"comparisons": 1, "differences": 0}}
        self.publish(self.report)
        view = self.snapshot()["layerReports"][self.sha]
        self.assertEqual({"comparisons": 1, "differences": 0}, view["standalone"])
        self.assertNotIn("PRIVATE", json.dumps(view))
        self.report["classifiers"]["unassigned"]["differences"] = 1
        self.publish(self.report)
        self.assertNotIn(self.sha, self.snapshot()["layerReports"])

    def test_refresh_preserves_formal_scope_and_does_not_expose_input_names(self):
        initial = self.snapshot()
        self.assertEqual(initial["layerReports"], {})
        self.assertFalse(any("快速验收" in s for s in initial["warnings"]))
        self.publish(self.report)
        visible = self.snapshot()
        view = visible["layerReports"][self.sha]
        self.assertEqual(visible["builds"], initial["builds"])
        self.assertEqual(visible["cases"], initial["cases"])
        advisory = view["rows"]["advisory-" + script_id("activemq/java11.sh")]
        self.assertEqual(advisory["behavior"], "unverified")
        detector = advisory["layers"]["detector"]
        self.assertEqual(
            (detector["sources"], detector["rules"], detector["outsideCatalogue"]),
            ({"archived-event": 1}, ["archive_traversal"], 1),
        )
        self.assertEqual(
            view["rows"]["app-mybatis-3"]["layers"]["detector"]["sources"],
            {"test-class": 1},
        )
        for text in ["PRIVATE", "java11.sh", str(self.project)]:
            self.assertNotIn(text, json.dumps(view))
        changed = copy.deepcopy(self.report)
        changed["cases"][self.app]["layers"]["hook"].update(
            status="changed", differences=1
        )
        self.publish(changed)
        self.assertEqual(
            self.snapshot()["layerReports"][self.sha]["rows"]["app-mybatis-3"][
                "layers"
            ]["hook"]["differences"],
            1,
        )
        # Standalone report and pack replacements are detected even with no pointer update.
        packpath = self.checks / (changed["pack_sha256"] + ".json")
        packraw = packpath.read_bytes()
        save(packpath, b"wrong")
        self.assertFalse(self.snapshot()["layerReports"])
        save(packpath, packraw)
        self.assertTrue(self.snapshot()["layerReports"])
        save(self.candidate / "ohmyrasp-agent-all.jar", b"different")
        failed = self.snapshot()
        self.assertFalse(failed["layerReports"])
        self.assertTrue(any("快速验收" in s for s in failed["warnings"]))
        self.pointer.unlink()
        self.assertFalse(any("快速验收" in s for s in self.snapshot()["warnings"]))

    def test_synthetic_form_hook_only_enriches_its_own_layer(self):
        report = copy.deepcopy(self.report)
        row = report["cases"].pop(self.app)
        report["cases"]["app/spring-boot"] = row
        row.update(
            behavior="recorded-only",
            reference_status="recorded-only",
            replay_status="changed",
        )
        row["layers"]["hook"] = {
            "status": "changed",
            "comparisons": 44,
            "differences": 42,
            "sources": {"servlet": 44},
            "rules": ["report_label", "PRIVATE_RULE"],
        }
        reference = copy.deepcopy(self.seed)
        del reference["cases"][self.app]
        reference["cases"]["app/spring-boot"] = {
            "status": "recorded-only",
            "paired": True,
        }
        report["pack_sha256"] = hashed(self.checks, "", reference)
        report["timings"] = {"servlet": 0.1, "PRIVATE-TIMER": 17}
        save(
            self.candidate / "checks/application-set.json",
            {
                "candidate_sha256": self.sha,
                "applications": {"spring-boot": {"verdict": "not-run"}},
            },
        )
        self.publish(report)
        data = self.snapshot()
        self.assertFalse(data["builds"][self.sha])
        view = data["layerReports"][self.sha]
        case = view["rows"]["app-spring-boot"]
        self.assertEqual(case["behavior"], "recorded-only")
        hook = case["layers"]["hook"]
        self.assertTrue(hook["syntheticForm"])
        self.assertEqual(
            (
                hook["comparisons"],
                hook["differences"],
                hook["rules"],
                hook["outsideCatalogue"],
            ),
            (44, 42, [], 1),
        )
        self.assertEqual(view["timings"], {"servlet": 0.1})
        self.assertNotIn("PRIVATE", json.dumps(view))

    def test_tampered_report_is_hidden_and_recovery_is_detected(self):
        digest = self.publish(self.report)
        self.assertTrue(self.snapshot()["layerReports"])
        target = self.checks / ("layers-" + digest + ".json")
        raw = target.read_bytes()
        save(target, {**self.report, "seconds": 1.5})
        self.assertFalse(self.snapshot()["layerReports"])
        target.unlink()
        self.assertFalse(self.snapshot()["layerReports"])
        save(target, raw)
        self.assertTrue(self.snapshot()["layerReports"])

    def test_invalid_scopes_and_counts_never_become_success(self):
        for key, value in (
            ("selection", "sample"),
            ("seconds", float("nan")),
            ("seconds", 51),
            ("candidate_sha256", "0" * 64),
            ("layers_schema", True),
        ):
            self.publish({**self.report, key: value})
            self.assertFalse(self.snapshot()["layerReports"])
        for data in (
            {"sources": {"test-class": 2}},
            {"status": "equal", "differences": 1},
            {"comparisons": True},
            {"sources": {"private-key": 1}},
            {"status": "changed", "differences": 0},
        ):
            r = copy.deepcopy(self.report)
            r["cases"][self.app]["layers"]["detector"].update(data)
            self.publish(r)
            self.assertFalse(self.snapshot()["layerReports"])
        r = copy.deepcopy(self.report)
        del r["cases"][self.case]
        self.publish(r)
        self.assertFalse(self.snapshot()["layerReports"])
        r = copy.deepcopy(self.report)
        r["cases"][self.case]["behavior"] = "clean"
        self.publish(r)
        self.assertFalse(self.snapshot()["layerReports"])
        save(self.pointer, {"schema": 1, "report_sha256": "../../PRIVATE"})
        self.assertFalse(self.snapshot()["layerReports"])

    def test_cross_candidate_compares_layers_but_cannot_borrow_application_runs(self):
        reference = "c" * 64
        ref_folder = (
            self.candidate.parent
            / ("sha256-" + reference)
            / "checks/offline-acceptance"
        )
        self.report.update(
            reference_sha256=reference,
            pack_sha256=hashed(
                ref_folder, "", {**self.seed, "reference_sha256": reference}
            ),
        )
        self.publish(self.report)
        self.assertFalse(self.snapshot()["layerReports"])
        self.report["cases"][self.app]["behavior"] = "unverified"
        self.publish(self.report)
        self.assertTrue(self.snapshot()["layerReports"][self.sha])

    def test_independent_application_receipt_must_match_the_jar_and_the_reference_cohort(self):
        reference, basis = "b" * 64, "c" * 64
        folder = self.candidate.parent / ("sha256-" + reference) / "checks/offline-acceptance"
        seed = dict(self.seed, reference_sha256=reference, application_ledger_sha256=basis)
        self.report.update(reference_sha256=reference, pack_sha256=hashed(folder, "", seed))
        phases = {"baseline": "a" * 64, "block": "b" * 64}
        record = dict(status="recorded-only", paired=True, run="20261212T083520Z-348e1ca042a9",
                      tests=4, blocked=0, receipt_sha256="d" * 64, phase_sha256=phases,
                      worker_options=dict(phase_sha256=phases, baseline={"mismatched_workers": 0},
                                          block={"mismatched_workers": 0}))
        receipt = dict(schema=1, reference_sha256=self.sha, basis_ledger_sha256=basis,
                       application_ledger_sha256="e" * 64, cases={self.app: record})
        row = self.report["cases"][self.app]
        row.update(behavior="recorded-only", measured_status=record["status"], measured_run=record["run"],
                   measured_tests=record["tests"], measured_blocks=0)
        self.report["measurements_sha256"] = hashed(self.checks, "", receipt)
        self.publish(self.report)
        view = self.snapshot()["layerReports"][self.sha]["rows"]["app-mybatis-3"]
        self.assertEqual(("recorded-only", 4, 0), (view["behavior"], view["measuredTests"], view["measuredBlocks"]))
        self.assertNotIn(record["run"], json.dumps(view))
        for key, value in (("behavior", "clean"), ("measured_tests", 3), ("measured_run", "older")):
            saved, row[key] = row[key], value
            self.publish(self.report)
            self.assertFalse(self.snapshot()["layerReports"])
            row[key] = saved
        for replacement in (dict(reference_sha256=reference), dict(basis_ledger_sha256="a" * 64), dict(cases={})):
            self.report["measurements_sha256"] = hashed(self.checks, "", receipt | replacement)
            self.publish(self.report)
            self.assertFalse(self.snapshot()["layerReports"])

    def test_partial_alert_times_are_bound_to_the_measured_worker(self):
        basis, reference = "c" * 64, "b" * 64
        folder = self.candidate.parent / ("sha256-" + reference) / "checks/offline-acceptance"
        seed = dict(self.seed, reference_sha256=reference, application_ledger_sha256=basis)
        self.report.update(reference_sha256=reference, pack_sha256=hashed(folder, "", seed))
        run = "20261212T083520Z-348e1ca042a9"
        phases = {"baseline": "a" * 64, "block": "b" * 64}
        timing = dict(before=1, later=2, unknown=0, first_worker_ms=100)
        workers = dict(phase_sha256=phases, baseline=dict(mismatched_workers=0),
                       block=dict(mismatched_workers=0, first_worker_ms=100), alert_timing=timing)
        sample = dict(application="mybatis-3", run=run, paired=True, status="recorded-only",
                      workload_sha256="f" * 64, tests=4, blocked=0, receipt_sha256="d" * 64,
                      phase_sha256=phases, worker_options=workers)
        receipt = dict(schema=1, reference_sha256=self.sha, basis_ledger_sha256=basis,
                       application_ledger_sha256="e" * 64, cases={self.app: dict(paired=False, status="not-run")},
                       samples={"sample/mybatis-3/" + run: sample})
        self.report["cases"][self.app].update(behavior="unverified", measured_samples={
            run: dict(workload_sha256=sample["workload_sha256"], tests=4, blocked=0, behavior="recorded-only")})
        def read():
            self.report["measurements_sha256"] = hashed(self.checks, "", receipt)
            self.publish(self.report)
            return self.snapshot()["layerReports"]

        result = read()[self.sha]["rows"]["app-mybatis-3"]
        self.assertEqual({run: timing}, result["sampleAlertTiming"])
        self.assertNotIn("alertTiming", result)
        for invalid in (dict(first_worker_ms=101), dict(before=-1), dict(unknown=True), dict(extra="PRIVATE")):
            workers["alert_timing"] = timing | invalid
            self.assertFalse(read())
        workers["alert_timing"] = timing
        workers["block"]["mismatched_workers"] = 1
        self.report["cases"][self.app]["measured_samples"][run]["behavior"] = "worker-options-mismatch"
        self.assertFalse(read())

    def test_request_family_controls_do_not_replace_historical_inputs(self):
        import request_rule_controls as controls

        del self.seed["cases"][self.case]
        template = self.report["cases"].pop(self.case)
        for case in controls.CONTROLS:
            self.seed["cases"][case] = dict(status="passed", observations=[], historical_runner=dict(
                jar_sha256="2" * 64, fingerprint="3" * 24, setup_output_verified=True))
            tests = controls.selection([case])
            proof = controls.summarize(tests, [method + "\tSUCCESSFUL" for method in tests])[case]
            row = copy.deepcopy(template)
            row.update(shared_sources=False, reference_status="passed", replay_status="no-input",
                       request_rule_controls=proof)
            row["layers"]["detector"].update(sources={"rule-control": len(tests)}, rules=list(proof["rules"]),
                                            comparisons=len(tests))
            row["layers"]["policy"].update(status="no-input", sources={}, rules=[], comparisons=0)
            self.report["cases"][case] = row
        self.seed["request_controls"] = controls.profile(self.seed)
        self.report["pack_sha256"] = hashed(self.checks, "", self.seed)
        self.publish(self.report)
        view = self.snapshot()["layerReports"][self.sha]
        key = "advisory-" + script_id(controls.JIRA.removeprefix("advisory/"))
        self.assertEqual({"positive": 1, "benign": 2}, view["rows"][key]["ruleControls"])
        self.assertTrue(view["rows"][key]["setupOnly"])
        self.assertNotIn("detectsJira", json.dumps(view))
        row = self.report["cases"][controls.JIRA]
        for field, bad in (("replay_status", "equal"), ("request_rule_controls", {"rules": {}, "failed": []})):
            original, row[field] = row[field], bad
            self.publish(self.report)
            self.assertFalse(self.snapshot()["layerReports"])
            row[field] = original

    def test_runner_findings_are_bound_to_a_single_archived_case_and_policy_layer(self):
        fingerprint = "a" * 24
        self.seed["cases"][self.case].update(historical_runner=dict(fingerprint=fingerprint, jar_sha256="1" * 64),
                                             observations=["archive_traversal|"])
        self.seed["expected"] = {"archive_traversal|": {}}
        findings = {"archive_traversal|": {"block": 2}}
        receipt = dict(summary_sha256="2" * 64, log_sha256="3" * 64, fingerprint=fingerprint,
                       status="failed", decisions=findings)
        self.seed["runner_findings"] = dict(schema=1, archive_sha256="4" * 64, jar_sha256="1" * 64,
                                            shards=["2" * 64], cases={self.case: receipt})
        self.report["pack_sha256"] = hashed(self.checks, "", self.seed)
        row = self.report["cases"][self.case]
        row["runner_findings"] = findings
        policy = row["layers"]["policy"]
        policy.update(sources={"runner-finding": 8}, rules=["archive_traversal"], comparisons=8)
        self.publish(self.report)
        view = self.snapshot()["layerReports"][self.sha]
        key = "advisory-" + script_id("activemq/java11.sh")
        actual = view["rows"][key]
        self.assertEqual(2, actual["printed"]["actions"]["block"])
        self.assertEqual("failed", actual["referenceStatus"])
        self.assertEqual("unverified", actual["behavior"])
        self.assertNotIn(fingerprint, json.dumps(view))
        policy.update(sources={"runner-finding": 16}, comparisons=16)
        self.publish(self.report)
        self.assertFalse(self.snapshot()["layerReports"])
