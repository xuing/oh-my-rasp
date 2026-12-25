"""Guards for java-agent/rules/cases: the schema, the rule ids it names, and the coverage list; and for the
catalogue of rules, which the sources must agree with.

Run: python3 -m unittest discover -s java-agent/scripts -p 'test_rule_cases.py'

The rule-cases probe checks that the agent does what the files declare; these tests check the files
themselves and need no agent build.
"""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "probes" / "common"))
import rule_cases  # noqa: E402
import rule_catalogue  # noqa: E402


def _rule_cases_probe():
    """probes/rule-cases/check.py as a module (its directory name is not an importable package name)."""
    import importlib.util
    path = Path(__file__).resolve().parent.parent / "probes" / "rule-cases" / "check.py"
    spec = importlib.util.spec_from_file_location("rule_cases_probe", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # its dataclasses look their module up while it runs
    spec.loader.exec_module(module)
    return module


class ClassLoadWindowTest(unittest.TestCase):
    """The probe judges the loads between exactly one start mark and one end mark, in that order."""

    START = "[0.512s][4101][info][class,load] RuleCaseDriver$OperationStart source: file:/w/classes/"
    END = "[0.733s][4101][info][class,load] RuleCaseDriver$OperationEnd source: file:/w/classes/"
    OURS = "[0.600s][4101][info][class,load] io.ohmyrasp.agent.detect.Late source: jrt:/agent"
    WORKER = "[0.610s][4200][info][class,load] io.ohmyrasp.agent.log.Other source: file:/agent.jar"
    LAMBDA = ("[0.620s][4101][info][class,load] io.ohmyrasp.agent.hook.OhMyRaspHooks$$Lambda/0x000071a4c8010a00"
              " source: io.ohmyrasp.agent.hook.OhMyRaspHooks")
    JDK = "[0.630s][4101][info][class,load] java.util.HexFormat source: jrt:/java.base"

    @classmethod
    def setUpClass(cls):
        cls.probe = _rule_cases_probe()

    def window(self, *lines):
        return self.probe.late_agent_classes("\n".join(lines))

    def test_the_loads_between_the_marks_are_late_with_their_thread(self):
        late = self.window(self.START, self.OURS, self.WORKER, self.LAMBDA, self.JDK, self.END)
        self.assertEqual(("io.ohmyrasp.agent.detect.Late", "io.ohmyrasp.agent.log.Other"), late.named)
        self.assertEqual(("io.ohmyrasp.agent.hook.OhMyRaspHooks",), late.hidden)
        self.assertEqual("thread 4101, from jrt:/agent", late.where["io.ohmyrasp.agent.detect.Late"])
        self.assertEqual("thread 4200 (not the driver's), from file:/agent.jar",
                         late.where["io.ohmyrasp.agent.log.Other"])

    def test_loads_outside_the_marks_are_not_judged(self):
        late = self.window(self.OURS, self.START, self.JDK, self.END, self.WORKER)
        self.assertEqual((), late.named)

    def test_reversed_repeated_or_missing_marks_leave_no_window(self):
        self.assertIsNone(self.window(self.END, self.OURS, self.START))
        self.assertIsNone(self.window(self.START, self.OURS, self.START, self.END))
        self.assertIsNone(self.window(self.START, self.OURS, self.END, self.END))
        self.assertIsNone(self.window(self.START, self.OURS))
        self.assertIsNone(self.window(self.OURS, self.END))

    def test_java_8_lines_have_no_thread(self):
        late = self.window("[Loaded RuleCaseDriver$OperationStart from file:/w/classes/]",
                           "[Loaded io.ohmyrasp.agent.detect.Late from file:/agent.jar]",
                           "[Loaded RuleCaseDriver$OperationEnd from file:/w/classes/]")
        self.assertEqual(("io.ohmyrasp.agent.detect.Late",), late.named)
        self.assertEqual("thread unknown, from file:/agent.jar", late.where["io.ohmyrasp.agent.detect.Late"])

    def test_the_log_is_one_file_per_case_that_is_never_rotated(self):
        options = self.probe.class_load_options(21, Path("/tmp/case"))
        self.assertEqual(["-Xlog:class+load:file=/tmp/case/class-load.log:uptime,tid,level,tags:filecount=0"], options)


class SchemaTest(unittest.TestCase):
    def test_every_case_file_follows_the_schema(self):
        try:
            rule_cases.load()
        except rule_cases.SchemaError as error:
            self.fail(f"case files do not follow the schema in probes/common/rule_cases.py:\n{error}")

    def test_the_scan_found_the_cases(self):
        # A loader that silently finds nothing would make every other check here pass.
        cases = rule_cases.load()
        self.assertGreaterEqual(len(cases), 100)
        self.assertGreaterEqual(len({case.rule for case in cases}), 20)

    def errors(self, text):
        return rule_cases.parse("read_private", "[[case]]\n" + text)[1]

    def test_an_attack_that_is_not_blocked_needs_a_reason(self):
        attack = 'name = "keys"\nkind = "attack"\nop = "file.read"\nargs = { path = "/etc/passwd" }\nexpect = "log"\n'
        self.assertEqual(["read_private::keys: an attack that is answered with log says why"], self.errors(attack))
        self.assertEqual([], self.errors(attack + 'why = "nobody asked for it"\n'))

    def test_a_benign_case_is_not_reported_and_every_case_does_something(self):
        self.assertEqual(["read_private::report: a case has an op, a request or both", "read_private::report: a benign case expects none"],
                         self.errors('name = "report"\nkind = "benign"\nexpect = "log"\n'))

    def test_an_operation_takes_what_it_knows(self):
        self.assertEqual(["read_private::report: file.read needs args path", "read_private::report: file.read takes no args file"],
                         self.errors('name = "report"\nkind = "benign"\nop = "file.read"\nargs = { file = "a" }\n'))

    def test_a_request_is_sent_as_a_browser_sends_it(self):
        form = rule_cases.sent({"method": "POST", "params": {"name": "a b"}})
        self.assertEqual(("name=a+b", None), (form.body, form.query))
        self.assertIn(("Content-Type", "application/x-www-form-urlencoded"), form.headers)
        self.assertEqual([("a", "1"), ("a", "2")], rule_cases.sent({"query": "a=1&a=2"}).params)
        self.assertIn(rule_cases.CANARY, rule_cases.sent({"json": {"name": "x"}}).body)


class OutcomeTest(unittest.TestCase):
    """What the probe makes of the driver's report and of the events that the agent wrote."""

    CASE = '''
[[case]]
name = "method-start"
kind = "attack"
op = "beans.decode"
args = { document = "<java/>", witness = "{tmp}/ran" }
rule_events = 1
'''

    @classmethod
    def setUpClass(cls):
        cls.probe = _rule_cases_probe()
        cases, errors = rule_cases.parse("create_type", cls.CASE)
        assert not errors, errors
        cls.case = cases[0]

    def actual(self, result, events=(("create_type", "block"),)):
        return self.probe.classify(self.case, {"op": "blocked", "ending": "blocked", **result}, list(events))

    def test_a_block_with_the_witness_absent_matches(self):
        self.assertTrue(self.probe.matches(self.case, self.actual({"witness": "absent"})))

    def test_a_block_by_another_rule_does_not_match(self):
        self.case = rule_cases.parse("create_type", self.CASE.replace("rule_events = 1", ""))[0][0]
        other = self.actual({"witness": "absent"}, [("start_program", "block")])
        self.assertEqual("block", other.effect)
        self.assertFalse(self.probe.matches(self.case, other))

    def test_a_block_that_left_the_witness_or_reported_none_is_broken(self):
        self.assertIn("exists", self.actual({"witness": "present"}).note)
        self.assertIn("no observation", self.actual({}).note)
        self.assertEqual("broken", self.actual({}).effect)

    def test_the_rule_must_have_the_expected_number_of_events(self):
        actual = self.actual({"witness": "absent"}, (("create_type", "log"), ("create_type", "block")))
        self.assertEqual("broken", actual.effect)
        self.assertIn("2 events of create_type", actual.note)


class CatalogueTest(unittest.TestCase):
    def test_a_case_names_rules_that_exist(self):
        for case in rule_cases.load():
            unknown = {case.rule, *case.also} - rule_catalogue.rule_ids()
            self.assertFalse(unknown, f"{case.id}: no rule {', '.join(sorted(unknown))} in rules/registry.json")


class CoverageTest(unittest.TestCase):
    """A rule id is covered, or listed in uncovered.toml with a reason; the list only shrinks."""

    def test_every_rule_is_covered_or_listed(self):
        listed = rule_cases.load_uncovered()
        missing = rule_catalogue.rule_ids() - rule_cases.covered(rule_cases.load()) - set(listed)
        self.assertFalse(missing, "rules with no file that holds both an attack that is stopped or recorded and a "
                         f"look-alike, and not listed in rules/cases/uncovered.toml: {', '.join(sorted(missing))}")

    def test_no_listed_rule_is_covered(self):
        stale = set(rule_cases.load_uncovered()) & rule_cases.covered(rule_cases.load())
        self.assertFalse(stale, "rule ids now covered by cases; take them off rules/cases/uncovered.toml: "
                         f"{', '.join(sorted(stale))}")

    def test_every_listed_rule_exists_and_has_a_reason(self):
        listed = rule_cases.load_uncovered()
        unknown = set(listed) - rule_catalogue.rule_ids()
        self.assertFalse(unknown, f"uncovered.toml lists ids not in rules/*.json: {', '.join(sorted(unknown))}")
        for rule, reason in listed.items():
            self.assertTrue(reason.strip(), f"uncovered.toml: {rule} needs a reason")


class SourcesTest(unittest.TestCase):
    def test_the_agent_reports_every_rule_and_no_other(self):
        self.assertEqual(rule_catalogue.reported_ids(), rule_catalogue.rule_ids())


class RuleRegistryTest(unittest.TestCase):
    """Single-source rule registry (rules/registry.json) completeness, alias safety, and RuleIds freshness."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        path = HERE / "gen-rule-registry.py"
        spec = importlib.util.spec_from_file_location("gen_rule_registry", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        cls.gen = module

    def test_registry_is_complete_and_valid(self):
        rules = self.gen.load_registry()
        lookup = self.gen.validate_registry(rules)
        for rule in rule_catalogue.rule_ids():
            self.assertEqual(lookup[rule.lower()], rule)
        for old in rule_catalogue.older_ids():
            self.assertIn(old.lower(), lookup)
        # Curated default_policy subset (not blindly every rule).
        default_count = sum(1 for r in rules if r["default_policy"])
        self.assertGreater(default_count, 0)
        self.assertLess(default_count, len(rules))

    def test_an_alias_of_the_older_agents_cannot_be_dropped(self):
        rules = self.gen.load_registry()
        for dropped in ("file_script_write", "java11_file_script_write"):
            thinned = [dict(r, aliases=[a for a in r["aliases"] if a != dropped]) for r in rules]
            with self.assertRaisesRegex(ValueError, "file_script_write"):
                self.gen.validate_registry(thinned)

    def test_an_old_name_belongs_to_one_rule(self):
        rules = self.gen.load_registry()
        lookup = self.gen.validate_registry(rules)
        self.assertEqual("query_grammar", lookup["sql_userinput"])
        self.assertEqual("command_grammar", lookup["java8_command_execution_exploit_primitive"])
        twice = [dict(r, aliases=[*r["aliases"], "sql_userinput"]) if r["canonical_id"] == "run_script" else r for r in rules]
        with self.assertRaisesRegex(ValueError, "sql_userinput"):
            self.gen.validate_registry(twice)

    def test_a_title_is_a_unique_phrase_in_words(self):
        self.assertIsNone(self.gen.title_problem("SQL changed by request input"))
        for title in (None, "", " Padded", "lower case", "Ends with a period.", "Names query_grammar", "Long " * 20):
            self.assertIsNotNone(self.gen.title_problem(title), title)
        rules = self.gen.load_registry()
        repeated = [dict(rules[0]), dict(rules[1], title=rules[0]["title"].upper()), *rules[2:]]
        with self.assertRaisesRegex(ValueError, "is also the title of"):
            self.gen.validate_registry(repeated)

    def test_generated_java_rule_ids_is_fresh(self):
        self.assertEqual(0, self.gen.main(["--check"]))


class PreloadVerifyScriptTest(unittest.TestCase):
    """deploy/shirudo/lib/verify-preload.sh matches Preload.java strict binary-name validation."""

    SCRIPT = HERE.parent.parent / "deploy" / "shirudo" / "lib" / "verify-preload.sh"

    def _run_with_preload(self, preload_text: str, entries: list[str]):
        import subprocess
        import tempfile
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            jar = Path(tmp) / "agent.jar"
            with zipfile.ZipFile(jar, "w") as zf:
                zf.writestr("META-INF/ohmyrasp/preload/java21.txt", preload_text)
                for entry in entries:
                    zf.writestr(entry, b"")
            return subprocess.run(
                ["bash", str(self.SCRIPT), str(jar), "java21"],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_accepts_valid_preload_list(self):
        res = self._run_with_preload(
            "io.ohmyrasp.agent.Foo\n\nio.ohmyrasp.agent.Bar$Inner\n",
            ["io/ohmyrasp/agent/Foo.class", "io/ohmyrasp/agent/Bar$Inner.class"],
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_rejects_leading_trailing_whitespace_and_whitespace_only_lines(self):
        for bad_line in [
            " io.ohmyrasp.agent.Foo\n",
            "io.ohmyrasp.agent.Foo \n",
            "   \nio.ohmyrasp.agent.Foo\n",
            "io/ohmyrasp/agent/Foo\n",
        ]:
            res = self._run_with_preload(bad_line, ["io/ohmyrasp/agent/Foo.class"])
            self.assertNotEqual(res.returncode, 0, f"expected failure for {bad_line!r}")


if __name__ == "__main__":
    unittest.main()
