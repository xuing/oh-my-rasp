"""Small synthetic reports exercise offline matching without a Gradle installation."""
import io
import json
import unittest
from zipfile import ZipFile

import gradle_output as gradle
from gradle_output import digest


def archive(items):
    data = io.BytesIO()
    with ZipFile(data, "w") as z:
        for name, value in items.items():
            z.writestr("example/build/test-results/test/" + name, value)
    return data.getvalue()


class GradleTest(unittest.TestCase):
    def setUp(self):
        self.rule = "request_default_credential"
        self.event = json.dumps(dict(timestamp="1970-01-01T00:00:01.005999Z", action="log",
                                     algorithm=self.rule, kind="detection", details=dict(mechanism="basic"),
                                     request=dict(method="GET", uri="/private-test-label"))).encode()
        self.token = digest(self.event)
        self.label, self.key, display = map(digest, (b"Sample", b"sample", b"sample()"))
        self.method = digest((self.label + self.key).encode())
        self.test = f"TEST\t{self.label}\t{self.key}\t{display}\tSUCCESS\t1000\t1005"
        self.binaries = archive({"binary/" + name: b"fixture" for name in ("results.bin", "output.bin", "output.bin.idx")})
        owners, stores, self.xml = {}, {}, {}
        for arm in gradle.ARMS:
            report = archive({"TEST-Sample.xml":
                              f'<testsuite name="Sample" tests="1" hostname="corpus-{arm}">'
                              '<testcase classname="Sample" name="sample()"/></testsuite>'})
            owners[arm], self.xml[arm], stores[arm] = gradle.read_reports(report, self.binaries, ["Sample"], arm)
        self.doc = dict(
            inputs=dict(xml=owners, stores=stores),
            rows=["STORE\t0", self.test, "STORE\t1", self.test, f"SUITE\t{self.label}\t-\t{self.token}",
                  f"METHOD\t{self.label}\t{self.key}\t{self.token}"],
            tests={self.method: dict(klass=self.label, method=self.key, direct_calls=1, response_checks={"OK": 1})},
            events=[dict(line=1, method=self.method, event=self.token, time_us=1005999,
                         start_ms=1000, end_ms=1005, observation="matched-target")])

    def test_end_millisecond_and_display_privacy(self):
        self.assertEqual(gradle.summary(self.doc, self.event, self.rule, self.xml),
                         dict(methods=1, alerts=1, error_paths=0, calls=1, matched=1, ok=1, not_found=0, unchecked=0))

    def test_missing_duplicate_and_changed_evidence(self):
        rows = self.doc["rows"]
        for other in (rows[:-1], rows + rows[-1:], rows[:4] + rows[5:],
                      [*rows[:1], self.test.replace("SUCCESS", "FAILURE"), *rows[2:]],
                      rows[:-1] + [rows[-1].replace("METHOD", "OUTSIDE")],
                      rows[:-1] + [rows[-1].replace(self.key, "0" * 64)]):
            with self.assertRaises((ValueError, KeyError)):
                gradle.summary(dict(self.doc, rows=other), self.event, self.rule, self.xml)
        for stream in (self.event + b" ", self.event + b"\n" + self.event):
            with self.assertRaises(ValueError):
                gradle.summary(self.doc, stream, self.rule, self.xml)
        for change in (dict(start_ms=999), dict(observation="error-path"), dict(time_us=1006000)):
            with self.assertRaises(ValueError):
                gradle.summary(dict(self.doc, events=[dict(self.doc["events"][0], **change)]),
                               self.event, self.rule, self.xml)

    def test_same_tick_is_ambiguous_even_with_one_output_owner(self):
        display = digest(b"second()")
        other = f"TEST\t{self.label}\t{digest(b'second')}\t{display}\tSUCCESS\t1005\t1010"
        for arm in gradle.ARMS:
            self.xml[arm][self.label][display] = "second()"
        self.doc["rows"].insert(2, other)
        self.doc["rows"].append(other)
        with self.assertRaises(ValueError):
            gradle.summary(self.doc, self.event, self.rule, self.xml)

    def test_foreign_or_failing_suite_cannot_confirm_a_method(self):
        for arm, status in (("baseline", ""), ("block", "<failure/>"), ("block", "<skipped/>")):
            report = archive({"TEST-Sample.xml": f'<testsuite name="Sample" tests="1" hostname="corpus-{arm}">'
                              f'<testcase classname="Sample" name="sample()">{status}</testcase></testsuite>'})
            with self.assertRaises(ValueError):
                gradle.read_reports(report, self.binaries, ["Sample"], "block")
