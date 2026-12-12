import base64
import json
import unittest

import archive_reads
import junit_inputs as fixtures
import servlet_controls
from cohort_audit import digest, encode
from detector_inputs import Corpus


class ArgumentProofTest(unittest.TestCase):
    def setUp(self):
        self.pack = {
            "application_history_archive_sha256": "d" * 64,
            "cases": {key: {"historical_application": {}} for key in (fixtures.FILES, fixtures.FORM)},
        }
        self.corpus = Corpus(self.pack["cases"])

    @staticmethod
    def record(resources, form, status="passed"):
        files = "org.springframework.security.SpringSecurityCoreVersionSerializableTests"
        inputs = "org.keycloak.http.simple.SimpleHttpTest$RequestConsideringEncodingTest"
        return encode(
            {
                **{f"{files}#[{i}] filePath = {value}": status for i, value in enumerate(resources)},
                **{
                    f"{inputs}#requestWithEncodingParam[{i}: requestWithEncoding({value})]": status
                    for i, value in enumerate(form)
                },
            }
        )

    def attach(self, app, before, after):
        return fixtures.attach(
            self.pack,
            self.corpus,
            {
                app: {
                    "baseline/tests.json": before,
                    "block/tests.json": after,
                    "java": 17 if app == fixtures.FILES else 21,
                }
            },
        )

    def test_resource_paths_must_be_present_and_pass_in_both_arms(self):
        name = fixtures.FILES
        path = "src/test/resources/serialized/7.0.x/org.springframework.security.demo.Report.serialized"
        unrelated = path.replace("Report", "Different")
        malformed = ["/tmp/Report.serialized", "../" + path, path + ".jar", path.replace("demo", "../demo")]
        raw = self.record([unrelated, path, *malformed], [])
        profile = self.attach(name, raw, self.record([path, *malformed], []))[name]
        self.assertEqual(1, profile["paths"])
        row = self.pack["cases"][name]
        self.assertEqual(digest(raw), row["historical_application"]["argument_proof"]["baseline"])
        data = self.corpus.document()
        self.assertEqual([path], list(archive_reads.selected_paths(data, name, profile, row).values()))
        row["historical_application"]["argument_proof"]["values_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "selection"):
            archive_reads.selected_paths(data, name, profile, row)

    def test_different_values_or_a_failed_test_never_supply_form_evidence(self):
        name = fixtures.FORM
        raw = self.record([], ["Example", "Unpaired"])
        self.attach(name, raw, self.record([], ["Example"], "failed"))
        self.assertNotIn("form_arguments", self.pack)
        self.assertNotIn("argument_proof", self.pack["cases"][name]["historical_application"])

    def test_identical_multilingual_form_arguments_are_bound_and_encoded(self):
        name = fixtures.FORM
        # The last value is short in codepoints but takes the non-form branch after URL encoding.
        values = ["English", "Русский", "Ümläüt", "private value", "x" * 1024, "東" * 120]
        self.attach(name, self.record([], ["First", *values]), self.record([], ["Second", *values]))
        accepted = sorted(values[:3])
        self.assertEqual(accepted, self.pack["form_arguments"])
        encoded = [base64.b64encode(v.encode()).decode() for v in accepted]
        row = self.pack["cases"][name]
        entries = servlet_controls.encoding_rows(encoded, row)
        self.assertEqual(4, len(entries))
        self.assertEqual("encoding-marker", entries[-1][2])
        for broken in (encoded[::-1], encoded[:-1], encoded + [encoded[0]], ["RmFrZQ==", *encoded[1:]]):
            with self.assertRaises(ValueError):
                servlet_controls.encoding_rows(broken, row)
        self.assertNotIn("English", json.dumps(row))

    def test_echo_result_checks_the_actual_utf8_encoding_and_the_marker(self):
        name = fixtures.FORM
        encoded = base64.b64encode("é".encode()).decode()
        marker = base64.b64encode(b"requires-review").decode()
        entries = [(name, encoded, "encoding-value"), (name, marker, "encoding-marker")]
        base = {0: [1, 1, digest(b"dummy=%C3%A9")], 1: [1, 1, digest(b"dummy=requires-review")]}
        expected = {**base, 1: [1, 1, "blocked"]}
        actions = [[servlet_controls.ENCODING_RULE, "block"]]
        self.assertEqual([], servlet_controls.compare(entries, base, expected, actions)[name]["differences"])
        changed = {**expected, 0: [1, 1, digest(b"dummy=e")]}
        self.assertEqual(1, len(servlet_controls.compare(entries, base, changed, actions)[name]["differences"]))
        self.assertEqual(2, len(servlet_controls.compare(entries, base, base, [])[name]["differences"]))
