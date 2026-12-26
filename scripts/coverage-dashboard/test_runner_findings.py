"""Only hash-bound runner records count. They cannot prove end-to-end application outcomes."""
from copy import deepcopy
import unittest

import runner_findings


class RunnerFindingTest(unittest.TestCase):
    def test_sealed_labels_and_counts_are_still_bound_when_opening_a_pack(self):
        case, jar, shard = "advisory/sample/normal.sh", "1" * 64, "2" * 64
        found = {case: dict(summary_sha256=shard, log_sha256="3" * 64, fingerprint="a" * 24, status="failed",
                            decisions={"ordinary|local": {"log": 2}})}
        saved = dict(cases={case: dict(status="failed", observations=["ordinary|local"],
                                       historical_runner=dict(jar_sha256=jar, fingerprint="a" * 24))},
                     expected={"ordinary|local": {}},
                     runner_findings=dict(schema=1, archive_sha256="e" * 64, jar_sha256=jar, shards=[shard], cases=found))
        self.assertEqual(found, runner_findings.validate(saved))
        for patch in (dict(status="passed"), dict(fingerprint="b" * 24), dict(decisions={"other|": {"log": 1}}),
                      dict(decisions={"ordinary|local": {"log": True}})):
            fixture = deepcopy(saved)
            fixture["runner_findings"]["cases"][case].update(patch)
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                runner_findings.validate(fixture)
