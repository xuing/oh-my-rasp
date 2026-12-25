import base64
import unittest

import hook_inputs
from cohort_audit import digest, encode


def inventory(case, source, origin, path):
    """A pack with one path that an application read."""
    value = ["21", "read", path, "-"]
    key = digest(encode(value[:3]))
    return {"inputs": {key: value}, "cases": {case: {"checks": [[key, "file_sensitive_read", source, origin, 1]]}}}


class HookInputTest(unittest.TestCase):
    def test_only_sealed_open_archives_are_accepted(self):
        case, manifest, origin, path = "app/demo", "a" * 64, "b" * 64, "/app/lib/private-report.jar"
        row = {"paired": True, "phase_sha256": {"baseline": manifest}}
        profile = {"java": 11, "baseline_sha256": manifest, "classpath_sha256": origin, "paths": 1}
        data = inventory(case, "archive-read", origin, path)
        self.assertEqual([path], list(hook_inputs.selected_paths(data, case, profile, row).values()))
        for key, other in (("baseline_sha256", "1" * 64), ("classpath_sha256", "1" * 64), ("paths", 2)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                hook_inputs.selected_paths(data, case, {**profile, key: other}, row)
        with self.assertRaises(ValueError):
            hook_inputs.selected_paths(data, case, profile, dict(row, paired=False))
        for value in ("/app/../other.jar", "relative.jar", "/app/lib/report.txt"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                hook_inputs.selected_paths(inventory(case, "archive-read", origin, value), case, profile, row)
        next(iter(data["inputs"].values()))[2] = "/app/renamed.jar"
        with self.assertRaises(ValueError):
            hook_inputs.selected_paths(data, case, profile, row)

    def test_a_test_resource_is_bound_to_the_values_of_both_arms(self):
        case, origin = hook_inputs.FILES, "a" * 64
        path = "src/test/resources/serialized/7.0.x/org.springframework.security.demo.Report.serialized"
        proof = {"baseline": origin, "block": "b" * 64, "archive": "c" * 64, "java": 17, "count": 1,
                 "values_sha256": digest(encode([path]))}
        row = {"historical_application": {"argument_proof": proof}}
        profile = {"java": 17, "paths": 1, "source": "test-resource", "tests_sha256": origin}
        data = inventory(case, "test-resource", origin, path)
        self.assertEqual([path], list(hook_inputs.selected_paths(data, case, profile, row).values()))
        proof["values_sha256"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "selection"):
            hook_inputs.selected_paths(data, case, profile, row)

    def test_multilingual_form_values_are_bound(self):
        values = sorted(["English", "Русский", "Ümläüt"])
        proof = {"baseline": "a" * 64, "block": "b" * 64, "archive": "c" * 64, "count": 3,
                 "values_sha256": digest(encode(values))}
        row = {"historical_application": {"argument_proof": proof}}
        encoded = [base64.b64encode(v.encode()).decode() for v in values]
        self.assertEqual(values, hook_inputs.form_values(encoded, row))
        for broken in (encoded[::-1], encoded[:-1], encoded + [encoded[0]], ["RmFrZQ==", *encoded[1:]]):
            with self.assertRaises(ValueError):
                hook_inputs.form_values(broken, row)


if __name__ == "__main__":
    unittest.main()
