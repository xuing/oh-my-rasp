import hashlib
import json
import unittest

from recover_advisory_inputs import decisions, fingerprint, NAMES, streams


class RecoveryTests(unittest.TestCase):
    def test_only_detection_records_enter_the_projection(self):
        raw = [dict(event="ohmyrasp-java8-agent-start"), dict(kind="telemetry", action="block", algorithm="other"),
               dict(event="ohmyrasp-detection", algorithm="rule_id", action="log", details={"decision_basis": "declared"})]
        rows = decisions(b"\n".join(json.dumps(r).encode() for r in [*raw, raw[-1]]))
        self.assertEqual(rows, [dict(algorithm="rule_id", decision_basis="declared", action="log", count=2)])

    def test_literal_call_arguments_bind_the_directory(self):
        example = ('run_case() {\n  local slug="$1"\n'
                   '  local protected_dir="logs/vulhub-example-${slug}-java17-protected"\n'
                   '  local protected_log="${protected_dir}/events.jsonl"\n}\n'
                   'run_case "one"\nrun_case "$dynamic"\nrun_case two\n')
        self.assertEqual(streams(example), [("logs", "vulhub-example-one-java17-protected/events.jsonl"),
                                            ("logs", "vulhub-example-two-java17-protected/events.jsonl")])
        self.assertEqual(streams(example.replace('slug="$1"', 'slug="$2"')), [])

    def test_fingerprint_matches_the_historical_wire_format(self):
        jars = {n: str(i) * 64 for i, n in enumerate(NAMES)}
        raw = b"script\0" + "".join(f"{n}={jars[n]}\n" for n in NAMES).encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest()[:24], fingerprint(b"script", jars))
        self.assertNotEqual(fingerprint(b"script", jars), fingerprint(b"script", dict(jars, **{NAMES[0]: "f" * 64})))
