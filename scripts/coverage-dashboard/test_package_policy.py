"""One agent JAR is checked on every Java version of the probes. No JVM starts here."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import package_policy as package
from policy_comparison import SCENARIOS


class PackagePolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.jar = Path(tmp.name) / "agent.jar"
        self.jar.write_bytes(b"agent")
        self.pack = dict(cases={"advisory/read": dict(observations=["rule|"]), "app/report": dict(observations=[])},
                         samples={"sample/orders": dict(observations=["rule|"])},
                         # Packs from December 2026 also hold the decisions 0 to 3 of an agent that no longer exists.
                         expected={"rule|": {str(i): [True, "rule", "LOG"] for i in range(8)}})

    def test_every_java_version_of_the_probes_is_checked(self):
        with patch.object(package.agent_jvm, "java_major", side_effect=lambda java: int(Path(java).parts[-3])):
            found = package.runtimes(Path("/jdks"))
        self.assertEqual([("java" + v, f"/jdks/{v}/bin/java") for v in ("8", "11", "17", "21", "25")],
                         [(line["id"], java) for line, java in found])
        with patch.object(package.agent_jvm, "java_major", return_value=8), \
                self.assertRaisesRegex(ValueError, "Expected JDK 11, observed 8"):
            package.runtimes(Path("/jdks"))

    def test_a_selection_is_never_silently_empty(self):
        def select(cohort="all", case=None):
            return set(package.selected_cases(self.pack, SimpleNamespace(cohort=cohort, case=case)))
        self.assertEqual({"advisory/read", "app/report"}, select())
        self.assertEqual({"advisory/read"}, select("advisories"))
        self.assertEqual({"app/report"}, select("applications"))
        self.assertEqual({"sample/orders"}, select(case=["sample/orders"]))
        with self.assertRaises(KeyError):
            select(case=["app/other"])
        del self.pack["cases"]["app/report"]
        with self.assertRaisesRegex(ValueError, "No selected"):
            select("applications")

    def compare(self, jdk="8", table=None, inputs=None, reads=None):
        table = {"rule|": {i: [True, "rule", "LOG"] for i in SCENARIOS}} if table is None else table
        with patch.object(package, "policy_table", return_value=table), \
                patch.object(package.detector_replay, "replay", return_value=(inputs or {}, dict(distinct_inputs=3))) as replay, \
                patch.object(package.archive_reads, "replay", return_value=reads or {}):
            row = package.compare(dict(id="java" + jdk, jdk=jdk), "java", self.jar, "classes", self.pack,
                                  self.pack["cases"], ["rule|"])
        return row, replay.call_args.kwargs["leave_out"]

    def test_each_kind_of_difference_names_its_case(self):
        row, _ = self.compare()
        self.assertEqual((4, 3, []), (row["comparisons"], row["inputs"], row["affected_cases"]))
        changed, _ = self.compare(table={"rule|": {i: [True, "rule", "BLOCK" if i == "6" else "LOG"] for i in SCENARIOS}})
        self.assertEqual(({"6"}, ["advisory/read"]), (set(changed["changes"]["rule|"]), changed["affected_cases"]))
        changed, _ = self.compare(inputs={"app/report": dict(changed=["key"]), "advisory/read": dict(changed=[])})
        self.assertEqual(["app/report"], changed["affected_cases"])
        path = dict(comparisons=1, differences={"key": dict(action="block", events=1)})
        changed, _ = self.compare(reads={"app/report": path})
        self.assertEqual((1, ["app/report"]), (changed["archive_reads"], changed["affected_cases"]))
        unknown, _ = self.compare(table={"rule|": {i: [False, "rule", "LOG"] for i in SCENARIOS}})
        self.assertEqual(["rule|"], unknown["unknown"])

    def test_types_of_a_library_for_java_11_are_left_out_below_it(self):
        self.assertEqual({package.protocol_types.KIND}, self.compare("8")[1])
        for jdk in ("11", "17", "21", "25"):
            self.assertFalse(self.compare(jdk)[1])
