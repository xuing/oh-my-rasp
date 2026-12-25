from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cohort_audit import digest, encode, evidence
import protocol_types as reader


class ProtocolTypeTests(unittest.TestCase):
    def setUp(self):
        self.inputs = {"yes": ["11", reader.KIND, "java.lang.String", reader.RECORDED],
                       "no": ["11", reader.KIND, "java.lang.IllegalArgumentException", "-"]}
        self.result = ["yes\tblock", "no\t-"]
        self.event = dict(kind="detection", action="block", algorithm=reader.RULE, hook="deserialization",
                          details={"class": "java.lang.String", "decision_basis": "non_throwable_constructor"})
        self.trace = b"Initializing 'java/lang/Object'"

    def test_rule_and_exception_must_agree(self):
        self.assertEqual(reader.results(self.inputs, self.result, [encode(self.event)], self.trace),
                         {"yes": reader.RULE, "no": "-"})
        for records in ([], [self.event, self.event], [dict(self.event, algorithm="other")],
                        [dict(self.event, details={"class": "other"})], [dict(self.event, action="log")]):
            with self.assertRaises(ValueError):
                reader.results(self.inputs, self.result, list(map(encode, records)), self.trace)

    def test_no_unobserved_or_initialized_classes(self):
        for trace in (b"", b"no init record", b"Initializing 'org/springframework/context/example/Report'"):
            with self.assertRaises(ValueError):
                reader.results(self.inputs, self.result, [encode(self.event)], trace)
        for rows in (self.result[:1], self.result + self.result, ["other\tblock"], ["no\tunknown"]):
            with self.assertRaises(ValueError):
                reader.results(self.inputs, rows, [encode(self.event)], self.trace)

    def test_library_bytes_verified_before_staging(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            key = digest(b"reviewed")
            path = evidence.object_path(root, key)
            path.parent.mkdir(parents=True)
            path.write_bytes(b"different")
            with patch.object(reader.project_storage, "project_path", return_value=root), \
                    patch.object(reader, "LIBRARIES", {"core": key}):
                with self.assertRaises(ValueError):
                    reader.stage(root)
                self.assertFalse((root / "core.jar").exists())
                path.write_bytes(b"reviewed")
                reader.stage(root)
                self.assertEqual((root / "core.jar").read_bytes(), b"reviewed")

    def test_untrusted_name_or_build_rejected_before_compilation(self):
        for line, name in (("8", "java.lang.String"), ("11", "other.Document"),
                           ("11", "org.springframework.context..Document"), ("11", "java.lang.Boolean")):
            row = [line, reader.KIND, name]
            with self.assertRaises(ValueError):
                reader.run("java", "missing", {digest(encode(row)): row + ["-"]})
