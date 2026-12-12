"""Layer reports have their own source-bound scope and expose only public summaries."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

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
