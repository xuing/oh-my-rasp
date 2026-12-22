"""Raw counts stay authoritative when a runner records a failed attempt as skipped."""
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET
import zipfile

from coverage_data import corpus_module, stamp
import junit_retries
from server import ROOT


def put(path, obj):
    path.write_bytes(json.dumps(obj).encode())
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RetryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.watch = set()
        self.reader = junit_retries.RetryReports()
        self.arm = corpus_module(ROOT).report_arm
        self.manifest = {"phases": {}}
        self.totals = {}
        self.write("baseline", ["retry", "pass"])
        self.write("block", ["pass"])

    def write(self, side, attempts, *, digest="a"*64, marker=None, extra=False, offset=0):
        owner = "org.example.PrivateTest"
        folder = self.directory / "app" / side
        folder.mkdir(exist_ok=True, parents=True)
        root = ET.Element("testsuite", hostname="corpus-" + (marker or side))
        for i, outcome in enumerate(attempts, 1):
            case = ET.SubElement(root, "testcase", classname=owner, name=f"privateExample()[{i+offset}]")
            if outcome in ("retry", "skipped"):
                node = ET.SubElement(case, "skipped", type="org.opentest4j.TestAbortedException")
                if outcome == "retry":
                    node.text = (f"Test execution #{i} (of up to 3) failed ~> will retry in 0 ms...\n"
                                 "at org.junitpioneer.jupiter.RetryingTestExtension$FailedTestRetrier.failed(Private.java:3)")
            elif outcome == "failure":
                ET.SubElement(case, "failure")
        if extra:
            ET.SubElement(root, "testcase", classname=owner, name="other")
        with zipfile.ZipFile(folder / "junit.zip", "w") as z:
            z.writestr("private.xml", ET.tostring(root))
        member = owner.replace(".", "/") + ".class"
        files = {"junit.zip": hashlib.sha256((folder / "junit.zip").read_bytes()).hexdigest(),
                 "classpath.json": put(folder / "classpath.json",
                                       {"entries": {"folder": {"test_class_sha256": {member: digest}}}})}
        self.manifest["phases"]["app/" + side] = {"junit_xml": 1, "files_sha256": put(folder / "files.json", files)}
        self.totals[side] = len(attempts) + int(extra)

    def read(self):
        return self.reader.read(self.directory, "app", self.manifest, self.totals,
                                self.watch, stamp, self.arm)

    def platform_run(self, side, retries, *, source="a", method="read", extra=False, marker=True):
        import platform_ids
        folder = self.directory / "app" / side
        owner = "org.example.Reports"
        root = ET.Element("testsuite", hostname="corpus-" + side)
        def encode(value):
            return base64.b64encode(value.encode()).decode()

        lines = ["plan\t1\t" + encode(side) + "\t" + encode(":reports:test")]
        # Two template methods in one class have the same XML display name.
        for name, count in (("list", 0), (method, retries)):
            for n in range(1, count + 2):
                display = f"[{n}]"
                node = ET.SubElement(root, "testcase", classname=owner, name=display)
                state = "SUCCESSFUL"
                if n <= count:
                    state = "ABORTED"
                    skip = ET.SubElement(node, "skipped", type="org.opentest4j.TestAbortedException")
                    if marker:
                        skip.text = (f"Test execution #{n} (of up to 5) failed ~> will retry in 0 ms...\n"
                                     "at org.junitpioneer.jupiter.RetryingTestExtension$FailedTestRetrier.failed(X.java:1)\n"
                                     f"at {owner}.{name}(Reports.java:2)")
                uid = (f"[engine:junit-jupiter]/[class:{owner}]/[test-template:{name}()]/"
                       f"[test-template-invocation:#{n}]")
                lines.append(f"event\t{encode(uid)}\ttest\t{state}\t{encode(display)}")
        if extra:
            lines.append(lines[-1])
        lines.append(f"end\t{len(lines) - 1}")
        archive = folder / "junit-platform.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("task.tsv", "\n".join(lines) + "\n")
        with zipfile.ZipFile(folder / "junit.zip", "w") as z:
            z.writestr("reports/build/test-results/test/TEST-reports.xml", ET.tostring(root))
        files = {name: hashlib.sha256((folder / name).read_bytes()).hexdigest()
                 for name in ("junit.zip", "junit-platform.zip")}
        files["source-tree.json"] = put(folder/"source-tree.json",
                                        dict(state="observed", commit=source*40, patch_sha256=None))
        files["summary.json"] = put(folder/"summary.json", dict(platform_ids=platform_ids.observe(folder, side)))
        self.manifest["phases"]["app/" + side] = dict(junit_xml=1, files_sha256=put(folder/"files.json", files))
        self.totals[side] = retries + 2

    def test_numbered_attempts_require_same_platform_method_source_and_retry_evidence(self):
        self.platform_run("baseline", 2)
        self.platform_run("block", 0)
        self.assertEqual({"methods": 1, "baseline": 2, "block": 0}, self.read())
        with (self.directory/"app/block/junit-platform.zip").open("ab") as f:
            f.write(b"changed")
        self.assertIsNone(self.read())
        for change in (dict(method="different"), dict(extra=True), dict(source="b")):
            self.platform_run("block", 0, **change)
            self.assertIsNone(self.read())
        self.platform_run("block", 0)
        self.platform_run("baseline", 2, marker=False)
        self.assertIsNone(self.read())

    def test_each_attempt_is_recorded_and_only_counts_leave_the_reader(self):
        self.assertEqual({"methods": 1, "baseline": 1, "block": 0}, self.read())
        for arm in ("baseline", "block"):
            for name in ("junit.zip", "files.json", "classpath.json"):
                self.assertIn(self.directory / "app" / arm / name, self.watch)
        self.write("block", ["retry", "retry", "pass"])
        self.assertEqual({"methods": 1, "baseline": 1, "block": 2}, self.read())
        (self.directory / "app/block/classpath.json").write_text("{}")
        self.assertIsNone(self.read())

    def test_a_name_or_a_skip_is_not_proof_of_a_retry(self):
        for attempts in (["skipped", "pass"], ["retry"], ["retry", "failure"], ["retry", "skipped", "pass"],
                         ["retry", "pass", "pass"], ["retry", "retry", "retry", "pass"]):
            with self.subTest(attempts=attempts):
                self.write("baseline", attempts)
                self.assertIsNone(self.read())

    def test_unrelated_differences_and_wrong_artifacts_are_never_explained_away(self):
        self.assertIsNotNone(self.read())
        for change in (dict(extra=True), dict(offset=1), dict(digest="b"*64), dict(marker="baseline")):
            self.write("block", ["pass"], **change)
            self.assertIsNone(self.read())
        self.write("block", ["pass"])
        self.totals["block"] += 1
        self.assertIsNone(self.read())
