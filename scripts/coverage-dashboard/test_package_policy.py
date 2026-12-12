import unittest

from package_policy import package_tracks, runtime_table


class PackagePolicyTests(unittest.TestCase):
    def output(self, indices):
        return "\n".join(["runtime\t1.8\t1.8.0_demo",
                          *(f"rule\t\t{i}\ttrue\trule\tLOG" for i in indices)])

    def test_line_runtime_family_and_all_contexts_must_match(self):
        version, table = runtime_table(self.output("0123"), "8", "backport", ["rule|"])
        self.assertEqual("1.8.0_demo", version)
        self.assertEqual({"0", "1", "2", "3"}, set(table["rule|"]))
        for indices, major, family in [("012", "8", "backport"), ("0122", "8", "backport"),
                                       ("0123", "11", "backport"), ("0123", "8", "primary")]:
            with self.subTest(indices=indices, major=major, family=family), self.assertRaises(ValueError):
                runtime_table(self.output(indices), major, family, ["rule|"])


    def test_cross_jdk_backport_uses_the_same_implementation(self):
        lines = [{"jar": "compiled/java17.jar", "family": "backport", "id": "java17"},
                 {"jar": "compiled/java17.jar", "family": "backport", "id": "java17-on-21"},
                 {"jar": "compiled/primary.jar", "family": "primary", "id": "java21"}]
        self.assertEqual({"java17.jar": {"17"}, "primary.jar": {"main"}, "all.jar": {"main", "17"}},
                         package_tracks(lines, "all.jar"))
