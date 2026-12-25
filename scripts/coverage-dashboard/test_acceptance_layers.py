import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import acceptance_layers as layers
import detector_inputs
import detector_replay
import offline_acceptance as accept
import servlet_controls as servlet
from cohort_audit import digest, encode
from policy_comparison import SCENARIOS


class AcceptanceLayersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.jar = self.root / "agent.jar"
        self.jar.write_bytes(b"agent")
        self.app = "app/demo"
        self.advisory = "advisory/demo/check.sh"
        self.rule = "java8_file_sensitive_read"
        self.key = self.rule + "|"
        self.golden = {self.key: {n: [True, "file_sensitive_read", "LOG"] for n in SCENARIOS}}
        self.pack = dict(schema=1, smoke={}, reference_sha256=digest(b"agent"), expected=self.golden, cases={
            self.app: dict(observations=[], status="clean", paired=True, tests=1, blocked=0),
            self.advisory: dict(observations=[self.key], status="passed", shared_sources=False)})
        corpus = detector_inputs.Corpus(self.pack["cases"])
        corpus.add(self.app, "file_sensitive_read", "archive-read", "a" * 64, "read", "/private/path", "-")
        corpus.add(self.advisory, self.rule, "archived-event", "b" * 64, "read", "/fixture", "protected")
        self.pack["detectors"] = corpus.document()

    def check(self, mutate=None, **kwargs):
        data = encode(self.pack)
        pack = self.root / (digest(data) + ".json")
        pack.write_bytes(data)
        def evaluate(java, jar, table, classes=None):
            result = {k: row[-1] for k, row in table.items()}
            if mutate:
                mutate(result)
            return result
        args = dict(jar=self.jar, java="java", pack=pack, case=None, gate="replay", rule=None)
        with patch.object(detector_replay, "run", side_effect=evaluate), \
             patch.object(accept, "policy_table", side_effect=lambda _j, _p, keys: {k:self.golden[k] for k in keys}), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            code = accept.check(SimpleNamespace(**{**args, **kwargs}))
        self.assertNotIn("/private/path", out.getvalue())
        return code, json.loads(out.getvalue())

    def test_detector_layer_has_independent_gate_and_distinguishes_behavior(self):
        self.jar.write_bytes(b"other")
        code, doc = self.check(gate="detector")
        self.assertEqual(0, code)
        self.assertEqual({"equal": 2}, doc["layer_counts"]["detector"])
        self.assertEqual("unverified", doc["cases"][self.app]["behavior"])
        self.assertEqual("no-input", doc["cases"][self.app]["policy"])
        self.assertEqual(2, self.check(gate="hook")[0])
        self.assertEqual(2, self.check(gate="behavior")[0])

    def test_cohort_selection_cannot_be_passed_off_as_a_complete_publication(self):
        for option in ("publish", "seal", "compare_to"):
            with self.assertRaisesRegex(ValueError, "full layered|complete pack"):
                self.check(group="advisories", **{option: True})

    def test_missing_positive_and_spurious_detection_fail_with_unchanged_policy(self):
        for expected, changed, case in [("protected", "-", self.advisory), ("-", "protected", self.app)]:
            def mutate(result):
                key = next(k for k, v in result.items() if v == expected)
                result[key] = changed
            code, doc = self.check(mutate, case=[case])
            self.assertEqual(1, code)
            self.assertFalse(doc["changes"])
            self.assertEqual("changed", doc["cases"][case]["replay_status"])
            self.assertEqual(1, doc["cases"][case]["layers"]["detector"]["differences"])
            self.assertEqual(1, len(doc["classifiers"]["changes"]))

    def test_detached_input_is_checked_but_never_claims_a_scenario(self):
        corpus = detector_inputs.Corpus(["unassigned"])
        corpus.add("unassigned", self.rule, "archived-event", "f"*64, "read", "/separate", "protected")
        extra = corpus.document()
        self.pack["detectors"]["unassigned"] = extra["unassigned"]
        self.pack["detectors"]["inputs"].update(extra["inputs"])
        key = next(iter(extra["inputs"]))

        def mutate(result):
            result[key] = "-"

        code, doc = self.check(mutate, gate="detector")
        self.assertEqual(1, code)
        self.assertEqual(1, doc["classifiers"]["unassigned"]["differences"])
        self.assertNotIn("unassigned", doc["cases"])
        self.assertEqual({"equal": 2}, doc["layer_counts"]["detector"])
        code, scoped = self.check(case=[self.advisory])
        self.assertEqual(0, code)
        self.assertNotIn("unassigned", scoped["classifiers"])

    def test_partial_output_is_not_a_clean_run(self):
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.check(lambda outputs: outputs.clear())

    def test_controls_alone_cannot_certify_a_detection_or_erase_gaps(self):
        item = self.pack["detectors"]["cases"][self.advisory]
        item["gaps"].append([self.rule, "missing", 1])
        self.assertEqual(2, self.check(gate="detector")[0])
        item["gaps"].clear()
        item["checks"] = [entry for entry in item["checks"] if entry[2] == "control"]
        self.assertEqual(2, self.check(gate="detector")[0])

    def test_alias_selects_associated_negative_control_without_adding_policy_evidence(self):
        _, doc = self.check(rule="file_sensitive_read")
        self.assertEqual({self.app, self.advisory}, doc["cases"].keys())
        self.assertEqual("no-input", doc["cases"][self.app]["policy"])
        _, doc = self.check(rule=self.rule)
        self.assertEqual({self.advisory}, doc["cases"].keys())

    def test_change_hints_do_not_omit_unrelated_cases(self):
        with patch.object(layers, "changed_files", return_value=("a"*40, ["test/HostReadPath.java"])):
            _, doc = self.check(changed=True, base="HEAD")
        self.assertEqual(2, doc["impact"]["checked"])
        self.assertIn(self.app, doc["impact"]["priority"])
        self.assertEqual([], layers.impact(self.pack, ["unknown.java"]))

    def test_comparison_preserves_exit_status_and_rejects_a_partial_check(self):
        def mutate(result):
            key = next(k for k, v in result.items() if v == "protected")
            result[key] = "-"
        _, previous = self.check(mutate)
        data = encode(previous)
        report = self.root / ("layers-" + digest(data) + ".json")
        report.write_bytes(data)
        code, changed = self.check(mutate, compare_to=report)
        self.assertEqual(1, code)
        self.assertEqual({"persistent"}, changed["comparison"]["transitions"].keys())
        code, fixed = self.check(gate="detector", compare_to=report)
        self.assertEqual(0, code)
        self.assertEqual({"fixed"}, fixed["comparison"]["transitions"].keys())
        with self.assertRaisesRegex(ValueError, "complete"):
            self.check(case=[self.app], compare_to=report)

    def test_partial_selection_and_unsealed_jar_cannot_replace_dashboard_pointer(self):
        with self.assertRaisesRegex(ValueError, "full"):
            self.check(case=[self.app], publish=True)
        with self.assertRaisesRegex(ValueError, "content-addressed"):
            self.check(publish=True)
        self.assertFalse(list(self.root.rglob("latest-layers.json")))

    def test_report_pointer_hashes_exact_bytes_and_candidate(self):
        checksum = digest(b"agent")
        jar = self.root / ("sha256-" + checksum) / "ohmyrasp-agent-all.jar"
        jar.parent.mkdir()
        jar.write_bytes(b"agent")
        folder = jar.parent / "checks/offline-acceptance"
        folder.mkdir(parents=True)
        data = encode(self.pack)
        (folder / (digest(data) + ".json")).write_bytes(data)
        _, reference = self.check(jar=jar, seal=True)
        self.assertFalse((folder / "latest-layers.json").exists())
        self.assertFalse((self.root / "current-layers.json").exists())
        self.assertTrue((folder / ("layers-" + digest(encode(reference)) + ".json")).is_file())
        _, report = self.check(jar=jar, publish=True)
        pointer = json.loads((folder / "latest-layers.json").read_bytes())
        saved = (folder / ("layers-" + pointer["report_sha256"] + ".json")).read_bytes()
        self.assertEqual(digest(saved), pointer["report_sha256"])
        self.assertEqual(report, json.loads(saved))
        published = json.loads((self.root / "current-layers.json").read_bytes())
        self.assertEqual(checksum, published["candidate_sha256"])
        self.assertEqual(pointer["report_sha256"], published["report_sha256"])
        self.assertTrue(published["published_at"].endswith("+00:00"))
        layers.publish(report, jar, saved)
        self.assertEqual(published, json.loads((self.root / "current-layers.json").read_bytes()))


class ServletControlsTest(unittest.TestCase):
    def test_each_servlet_api_uses_its_own_baseline_before_the_agent(self):
        apis = {"javax": "old", "jakarta": "new"}
        fixture = {"apis": apis, "cases": {servlet.FORM: ["Lw=="]}}
        calls = {api: [] for api in apis.values()}

        def invoke(java, jar, folder, api, entries, policy):
            tag = api.read_text()
            calls[tag].append((folder, jar))
            return tag, []

        def compare(entries, baseline, candidate, actions):
            self.assertEqual(baseline, candidate)
            return {servlet.FORM: baseline}

        with patch.object(servlet, "api_hashes", return_value=apis), \
             patch.object(servlet, "api_bytes", side_effect=lambda _, tag: tag.encode()), \
             patch.object(servlet.shutil, "which", return_value="/example/bin/java"), \
             patch.object(servlet.subprocess, "run"), \
             patch.object(servlet, "invoke", invoke), patch.object(servlet, "compare", compare):
            result = servlet.replay("java", "agent", fixture, None, fixture["cases"], None)
        self.assertEqual(list(result[servlet.FORM]["namespaces"].items()), sorted(apis.items()))
        self.assertNotEqual(calls["old"][0][0].parent, calls["new"][0][0].parent)
        for pair in calls.values():
            folder = pair[0][0]
            self.assertEqual(pair, [(folder, None), (folder, "agent")])
            self.assertFalse(folder.exists())

    def test_compare_catches_double_read_lost_exception_and_missing_policy_event(self):
        entries = [(servlet.FORM, "uri", label) for label in ("plain", "error", "requires-review")]
        base = {0: [1, 1, "plain"], 1: [1, 1, "same-exception"], 2: [1, 1, "requires-review"]}
        correct = {**base, 2: [1, 1, "blocked"]}
        events = [[servlet.RULE, "block"]]
        self.assertEqual([], servlet.compare(entries, base, correct, events)[servlet.FORM]["differences"])
        wrong = {0: [1, 2, "plain"], 1: [1, 1, "unexpected-exception"], 2: base[2]}
        self.assertEqual(4, len(servlet.compare(entries, base, wrong, [])[servlet.FORM]["differences"]))
        with self.assertRaisesRegex(ValueError, "baseline"):
            servlet.compare(entries, wrong, wrong, events)

    def test_earlier_plain_return_cannot_substitute_for_a_changed_map(self):
        entries = [(servlet.FORM, "uri", "changing")]
        base = {0: [1, 2, "requires-review"]}
        result = servlet.compare(entries, base, base, [])[servlet.FORM]
        self.assertEqual(2, len(result["differences"]))
        correct = {0: [1, 2, "blocked"]}
        result = servlet.compare(entries, base, correct, [[servlet.RULE, "block"]])[servlet.FORM]
        self.assertEqual([], result["differences"])

    def test_previous_controller_uri_cannot_authorize_or_deny_the_next_dispatch(self):
        entries = [(servlet.HEALTH, "uri", label) for label in ("route-denied", "route-allowed")]
        events = [[servlet.ROUTE_RULE, "block"]]
        baseline = {0: [1, 1, "healthy"], 1: [1, 1, "healthy"]}
        candidate = {0: [0, 2, "redirected"], 1: [1, 2, "healthy"]}
        self.assertFalse(servlet.compare(entries, baseline, candidate, events)[servlet.HEALTH]["differences"])
        stale = {0: candidate[1], 1: candidate[0]}
        self.assertEqual(2, len(servlet.compare(entries, baseline, stale, events)[servlet.HEALTH]["differences"]))
        self.assertTrue(servlet.compare(entries, baseline, candidate, [])[servlet.HEALTH]["differences"])
        self.assertTrue(servlet.compare(entries, baseline, {**candidate, 0:[0, 2, "-"]}, events)[servlet.HEALTH]["differences"])

    def test_missing_or_duplicated_control_response_is_invalid(self):
        for text in ("", "CONTROL\t1\t1\t1\tplain", "CONTROL\t0\t1\t1\tplain\nCONTROL\t0\t1\t1\tplain"):
            with self.assertRaises(ValueError):
                servlet.parse(text, 1)
