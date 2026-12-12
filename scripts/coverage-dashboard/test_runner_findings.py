"""Only hash-bound runner records add policy inputs. They cannot prove end-to-end application outcomes."""
from copy import deepcopy
import json
from pathlib import PurePosixPath
import tempfile
import unittest

from cohort_audit import digest, encode
import acceptance_layers
import runner_findings as logs


class RunnerFindingTest(unittest.TestCase):
    def setUp(self):
        self.script = "sample/normal.sh"
        self.case = "advisory/" + self.script
        self.path = PurePosixPath("saved/run/summary.json")
        self.log = self.path.parent / "logs/sample__normal.sh.log"
        self.jar = "1" * 64
        self.mark = "a" * 24
        self.result = dict(script=self.script, status="failed", fingerprint=self.mark, log_file="/" + str(self.log))
        self.event = dict(event="ohmyrasp-detection", algorithm="ordinary", action="log", hook="file",
                          details=dict(decision_basis="local", operand="private-value"), timestamp=1)
        self.fixture = dict(cases={self.case: dict(status="failed", observations=["ordinary|local"],
                           historical_runner=dict(jar_sha256=self.jar, fingerprint=self.mark))},
                            expected={"ordinary|local": {}})

    def collect(self, *rows):
        summary = encode(dict(results=rows or [self.result]))
        shard = digest(summary)
        artifacts = {self.path: summary, self.log: encode(self.event)}
        recovery = dict(historical_jar_sha256=self.jar, cases={
            self.script: dict(fingerprint=self.mark, shard_sha256=shard)})
        return logs.collect(artifacts, [shard], recovery, self.fixture)

    def test_deduplicates_complete_record_and_never_stores_the_original_value(self):
        raw = b"diagnostic " + encode(self.event) + encode(self.event) + encode(dict(self.event, timestamp=2))
        raw += encode(dict(event="telemetry", algorithm="ordinary")) + encode(self.event)
        self.assertEqual({"ordinary|local": {"log": 2}}, logs.observations(raw))
        for patch in (dict(action="ok"), dict(details=[1]), dict(algorithm="bad value")):
            with self.assertRaises(ValueError):
                logs.observations(encode(self.event | patch))
        self.assertNotIn("private-value", json.dumps(self.collect()))

    def test_cli_archive_path_is_checked_before_decompression(self):
        with tempfile.NamedTemporaryFile() as archive, self.assertRaisesRegex(ValueError, "checksum"):
            logs.archive_members(archive.name, "a" * 64)

    def test_summary_does_not_allow_cross_case_output_or_changed_fingerprint(self):
        for patch in (dict(status="passed"), dict(log_file="/other/logs/sample__normal.sh.log"),
                      dict(log_file="/saved/run/logs/../logs/sample__normal.sh.log"), dict(fingerprint="b" * 24)):
            with self.assertRaises(ValueError):
                self.collect(self.result | patch)
        with self.assertRaises(ValueError):
            self.collect(self.result, self.result)
        with self.assertRaises(ValueError):
            logs.collect({}, ["a" * 64], {}, self.fixture)

    def test_sealed_labels_and_counts_are_still_bound_when_opening_a_pack(self):
        found = self.collect()
        self.fixture["runner_findings"] = dict(schema=1, archive_sha256="e" * 64, jar_sha256=self.jar,
                                               shards=[found[self.case]["summary_sha256"]], cases=found)
        self.assertEqual(found, logs.validate(self.fixture))
        for patch in (dict(status="passed"), dict(fingerprint="b" * 24), dict(decisions={"other|": {"log": 1}}),
                      dict(decisions={"ordinary|local": {"log": True}})):
            fixture = deepcopy(self.fixture)
            fixture["runner_findings"]["cases"][self.case].update(patch)
            with self.assertRaises(ValueError):
                logs.validate(fixture)

    def test_runner_input_is_counted_once_even_if_already_retained_in_an_inventory(self):
        row = dict(comparisons=16, rules=["ordinary", "another"], changed_pairs=[], replay_status="equal",
                   runner_findings={"ordinary|local": {"log": 3, "block": 2}})
        acceptance_layers.combine({self.case: row}, {}, {}, {})
        layer = row["layers"]["policy"]
        self.assertEqual(16, layer["comparisons"])
        self.assertEqual({"runner-finding": 8, "finding": 8}, layer["sources"])
        self.assertEqual("no-input", row["layers"]["detector"]["status"])
