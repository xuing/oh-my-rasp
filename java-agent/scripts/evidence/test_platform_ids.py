import base64
from collections import Counter
import tempfile
import unittest
import zipfile
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "acceptance" / "corpus"))
import platform_ids as ids


def encoded(value):
    return base64.b64encode(value.encode()).decode()


def recording(arm, events, footer=None, task=":reports:test", directory=None):
    lines = [f"plan\t1\t{encoded(arm)}\t{encoded(task)}"]
    if directory is not None:
        lines[0] = f"plan\t2\t{encoded(arm)}\t{encoded(task)}\t{encoded(directory)}"
    lines.extend(f"event\t{encoded(uid)}\ttest\t{state}\t{encoded(name)}" for uid, state, name in events)
    if footer is not None:
        lines.append(f"end\t{footer}")
    return ("\n".join(lines) + "\n").encode()


class PlatformTest(unittest.TestCase):
    def sample(self, arm, body, rows=None):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            with zipfile.ZipFile(out / "junit-platform.zip", "w") as z:
                z.writestr("platform-a.tsv", body)
            return ids.observe(out, arm, rows)

    def test_order_and_display_names_can_vary_but_identity_outcome_and_multiplicity_cannot(self):
        cases = [("method1", "SUCCESSFUL", "clock 1"), ("method2", "SKIPPED", "x")]
        a = self.sample("baseline", recording("baseline", cases, 2))
        self.assertEqual(a["state"], "observed")
        other = [cases[1], ("method1", "SUCCESSFUL", "clock 2")]
        b = self.sample("block", recording("block", other, 2))
        self.assertEqual(ids.compare(a, b), "equal")
        for events in (other + [other[0]], [other[0], ("method1", "FAILED", "clock 2")],
                       [other[0], ("method3", "SUCCESSFUL", "clock 2")]):
            self.assertEqual(ids.compare(a, self.sample("block", recording("block", events, len(events)))), "different")
        self.assertEqual(ids.compare(a, self.sample("block", recording("block", cases, 2, ":other:test"))), "different")

    def test_only_exclusive_matching_xml_and_platform_groups_can_resolve_names(self):
        task = ":reports:test"
        cls = "example.Report"
        path = "reports/build/test-results/test/TEST-example.Report.xml"
        unique = f"[engine:junit-jupiter]/[class:{cls}]/[method:"
        def sample(arm, display, rows):
            events = [(unique + method + "]", "SUCCESSFUL", display) for method in ("first", "second")]
            return self.sample(arm, recording(arm, events, 2, task), rows)

        one = (path, cls, cls, "instance one", "passed")
        two = (path, cls, cls, "instance two", "passed")
        a = sample("baseline", one[3], Counter({one: 2}))
        b = sample("block", two[3], Counter({two: 2}))
        self.assertEqual((a["linked_xml_cases"], b["linked_xml_cases"]), (2, 2))
        self.assertEqual(a["xml_identities_sha256"], b["xml_identities_sha256"])

        for changed in ((path, cls, cls, two[3], "failed"),
                        (path, "other.Report", "other.Report", two[3], "passed"),
                        (path.replace("reports/build/", "app/build/"), cls, cls, two[3], "passed")):
            other = sample("block", two[3], Counter({changed: 2}))
            self.assertEqual(other["linked_xml_cases"], 0)
            self.assertNotEqual(a["xml_identities_sha256"], other["xml_identities_sha256"])
        partial = sample("block", two[3], Counter({two: 1}))
        self.assertEqual(partial["linked_xml_cases"], 0)
        # A second report in the same task cannot reuse the very same platform events.
        duplicate = (path.replace("TEST-", "OTHER-"), *two[1:])
        ambiguous = sample("block", two[3], Counter({two: 2, duplicate: 2}))
        self.assertEqual(ambiguous["linked_xml_cases"], 0)

    def test_use_configured_directory_for_renamed_gradle_projects(self):
        task = ":billing-api:test"
        directory = "/work/src/web/out/junit"
        report = "web/out/junit/TEST-example.Invoice.xml"
        uid = "[engine:junit-jupiter]/[class:example.Invoice]/[method:total()]"
        event = [(uid, "SUCCESSFUL", "ordinary invoice")]
        def sample(location, path=report):
            return self.sample("block", recording("block", event, 1, task, location),
                               Counter({(path, "example.Invoice", "example.Invoice", "ordinary invoice", "passed"): 1}))
        self.assertEqual(sample(directory)["linked_xml_cases"], 1)
        self.assertEqual(sample(None)["linked_xml_cases"], 0)
        self.assertEqual(sample(directory, "billing-api/build/test-results/test/TEST-example.Invoice.xml")["linked_xml_cases"], 0)
        self.assertEqual(sample("../junit")["state"], "incomplete")

    def test_shared_or_disagreeing_gradle_output_paths_leave_xml_unlinked(self):
        key = ("web/build/test-results/test/TEST-example.Invoice.xml", "example.Invoice", "example.Invoice", "invoice", "passed")
        uid = "[class:example.Invoice]/[method:invoice()]"
        path = Path("/work/src/web/build/test-results/test")
        cases = {(":logical:test", "example.Invoice", "invoice"): {uid: 1}}
        ids_by_task = Counter({(":logical:test", uid, "test", "SUCCESSFUL"): 1})
        for dirs in ({":logical:test": {path}, ":other:test": {path}},
                     {":logical:test": {path, Path("/work/src/other")}},
                     {":logical:test": {path}, ":web:test": {None}},
                     {":logical:test": {path, None}}):
            result = ids.bind_xml(Counter({key: 1}), cases, ids_by_task, dirs)
            self.assertEqual(result["linked_xml_cases"], 0)

    def test_wrong_arm_truncation_and_inconsistent_footer_are_incomplete(self):
        case = [("m", "SUCCESSFUL", "name")]
        for raw in (recording("baseline", case, 1), recording("block", case), recording("block", case, 2),
                    recording("block", case, 1).rstrip(b"\n"), recording("block", case, 1) + b"extra"):
            self.assertEqual(self.sample("block", raw)["state"], "incomplete")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(ids.observe(Path(tmp), "block")["state"], "missing")
