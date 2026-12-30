"""Guards for scripts/gates.py: the gate table must keep describing what CI runs.

Run: python3 -m unittest discover -s scripts -p 'test_gates.py'
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gates  # noqa: E402

WORKFLOWS = gates.ROOT / ".github" / "workflows"


def in_workflow(command: str, text: str) -> bool:
    """A gate command is in a workflow when its last `&&` step appears there (CI sets the directory separately)."""
    return command.split("&&")[-1].strip() in text


class GatesTest(unittest.TestCase):
    def test_every_gate_names_where_ci_runs_it(self):
        for gate in gates.GATES:
            self.assertTrue(bool(gate.ci) != bool(gate.local), f"{gate.id}: give exactly one of ci or local")
            if gate.ci:
                text = (WORKFLOWS / gate.ci).read_text()
                for command in gate.commands:
                    self.assertTrue(in_workflow(command, text),
                                    f"{gate.id}: `{command}` is not in .github/workflows/{gate.ci}; "
                                    "update the gate or the workflow so they run the same thing")

    def test_every_python_test_is_run_by_a_gate(self):
        # test_cve_loop.py and test_import_feedback.py ran nowhere until 2026-12-30.
        runs = [match.groups() for gate in gates.GATES for command in gate.commands
                for match in [re.search(r"unittest discover -s (\S+) -p '([^']+)'", command)] if match]
        files = subprocess.run(["git", "ls-files", "*test_*.py"], cwd=gates.ROOT, check=True, capture_output=True, text=True).stdout.split()
        self.assertGreater(len(files), 50)
        for file in files:
            path = Path(file)
            if path.name.startswith("test_"):
                self.assertTrue(any(path.parent.as_posix() == start and path.match(pattern) for start, pattern in runs),
                                f"no gate runs {file}; add `python3 -m unittest discover -s {path.parent.as_posix()} -p '{path.name}'` to scripts/gates.py and its workflow")

    def test_the_api_tests_get_their_services_from_one_script(self):
        # A test whose service variable is unset fails, so every caller goes through the script that sets them.
        self.assertIn(f"run: {gates.WITH_TEST_SERVICES} go -C api test ./...", (WORKFLOWS / "control.yml").read_text())
        exported = re.findall(r"^export (\w+)=", (gates.ROOT / gates.WITH_TEST_SERVICES).read_text(), re.M)
        self.assertEqual(sorted(re.findall(r"-e (OHMYRASP_\w+)", gates.API_TEST_FLAGS)), sorted(exported))

    def test_every_gate_script_exists(self):
        for gate in gates.GATES:
            for command in gate.commands:
                for word in command.replace("&&", " ").split():
                    if word.endswith((".py", ".sh")) and "/" in word:
                        base = gates.ROOT / "java-agent" if command.startswith("cd java-agent") else gates.ROOT
                        self.assertTrue((base / word).is_file(), f"{gate.id}: {word} does not exist")

    def test_workflows_run_when_only_the_contract_examples_change(self):
        # agent.yml filters on java-agent/**; daemon.yml needs the examples listed because they live there.
        fixture = "java-agent/contracts/agent-daemon/control/mode-block.json"
        for name, patterns in (("agent.yml", ("java-agent/**",)), ("daemon.yml", ("java-agent/contracts/**",))):
            text = (WORKFLOWS / name).read_text()
            block = re.search(r"^  push:\n((?:    .*\n)+)", text, re.M).group(1)
            for pattern in patterns:
                self.assertIn(f'- "{pattern}"', block, f"{name} must include {fixture}")
            self.assertIn("  workflow_call:", text)
            self.assertIn(f"uses: ./.github/workflows/{name}", (WORKFLOWS / "pr-compatibility.yml").read_text())

    def test_only_example_builds_are_excluded_from_agent_and_live(self):
        builds = {f"java-agent/playgrounds/{kind}/build.gradle.kts" for kind in ("javax", "jakarta")}
        for suite in ("agent", "live"):
            workflow = (WORKFLOWS / f"{suite}.yml").read_text()
            paths = re.search(r"^    paths:\n((?:      .*\n)+)", workflow, re.M).group(1)
            filters = re.findall(r'^      - "([^"]+)"$', paths, re.M)
            self.assertIn("java-agent/**", filters)
            self.assertEqual({p for p in filters if p.startswith("!")}, {"!" + path for path in builds})
            self.assertTrue(all(p.startswith("!") for p in filters[-len(builds):]))
        paths = re.findall(r'^      - "([^"]+)"$', (WORKFLOWS / "playground.yml").read_text(), re.M)
        self.assertEqual(tuple(p.removesuffix("**") for p in paths), gates.BY_ID["playground-examples"].paths)

        def chosen(*paths):
            return {g.id for g, _ in gates.select(list(paths), slow=False)}

        for build in builds:
            self.assertIn("playground-examples", chosen(build))
            self.assertNotIn("judgement", chosen(build))
            self.assertIn("judgement", chosen(build, "java-agent/core/src/main/java/Example.java"))

    def test_every_source_directory_has_a_gate_beyond_docs(self):
        # A new top-level component with no gate would get only the docs check.
        tracked = subprocess.run(["git", "-C", str(gates.ROOT), "ls-files"], capture_output=True, text=True, check=True)
        top = {line.split("/")[0] for line in tracked.stdout.splitlines() if "/" in line}
        self.assertGreaterEqual(len(top), 6)  # the scan found the repo
        # .claude and .agents hold set-up for coding sessions, not a component of the product.
        for directory in sorted(top - {"docs", ".claude", ".agents"}):
            sample = next(p for p in tracked.stdout.splitlines() if p.startswith(directory + "/"))
            covered = [g.id for g in gates.GATES if g.paths and any(
                p.startswith(directory + "/") or directory + "/" == p[:len(directory) + 1] for p in g.paths)]
            self.assertTrue(covered, f"no gate lists a path under {directory}/ (for example {sample})")

    def test_mutation_decision_compares_the_committed_inputs(self):
        with tempfile.TemporaryDirectory() as directory, unittest.mock.patch.object(gates, "ROOT", Path(directory)):
            env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}

            def git(*args):
                return subprocess.check_output(["git", "-C", directory, *args], env=env, text=True).strip()

            def tree(*files):
                git("read-tree", "--empty")
                for name in files:
                    path = Path(directory) / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("sample")
                    git("add", "--", name)
                return git("write-tree")

            git("init", "-q")
            base = tree("java-agent/core/test.txt")
            release = ("CHANGELOG.md", "deploy/shirudo/fixes.toml", "deploy/shirudo/ohmyrasp/README.md")
            self.assertFalse(gates.mutation_needed(base, tree("java-agent/core/test.txt", *release)))
            self.assertTrue(gates.mutation_needed(base, tree(*release)), "deleting a core input must trigger the check")
            self.assertTrue(gates.mutation_needed("", base), "manual and scheduled runs have no base")
            for name in ("java-agent/corpus/summary.txt", "java-agent/core/src/test/A.java",
                         "java-agent/gradle.properties", "java-agent/gradle/libs.versions.toml",
                         "java-agent/build.gradle.kts", "java-agent/settings.gradle.kts",
                         "java-agent/Dockerfile", "java-agent/acceptance/lib/agent-build.sh",
                         ".github/workflows/agent.yml", "scripts/gates.py"):
                with self.subTest(name=name):
                    self.assertTrue(gates.mutation_needed(base, tree("java-agent/core/test.txt", name, *release)))

    def test_a_missing_push_base_keeps_all_mutation_workers(self):
        with unittest.mock.patch.object(gates.subprocess, "run", return_value=subprocess.CompletedProcess([], 128)):
            self.assertTrue(gates.mutation_needed("unknown"))

    def test_mutation_shares_cover_the_entire_judgement_once(self):
        workflow = (WORKFLOWS / "agent.yml").read_text().split("  mutation-check:", 1)[1]
        matrix = re.search(r"^        share: \[(.*)\]", workflow, re.M).group(1)
        shares = re.findall(r'"(\d+/\d+)"', matrix)
        self.assertTrue(shares)
        self.assertCountEqual(shares, [f"{i + 1}/{len(shares)}" for i in range(len(shares))])
        self.assertIn('"-Pshare=${{ matrix.share }}"', workflow)

    def test_the_probe_sweep_covers_every_jdk_of_the_ci_matrix(self):
        rows = re.findall(r'^ +- line: (\S+)$', (WORKFLOWS / "agent.yml").read_text(), re.M)
        self.assertEqual(gates.BY_ID["agent-probes"].commands,
                         (f"java-agent/scripts/check-agent.sh --line {','.join(rows)} all",))

    def test_ratchet_command_is_augmented_with_a_valid_base_ref(self):
        command = "python3 scripts/ratchet_baseline.py --check"
        with unittest.mock.patch.object(gates, "valid_git_ref", side_effect=lambda ref: ref == "origin/main"):
            self.assertEqual(gates._augment_command(command, "origin/main"),
                             command + " --against-git-ref origin/main")

    def test_ratchet_command_falls_back_to_default_base_then_head(self):
        command = "python3 scripts/ratchet_baseline.py --check"
        with unittest.mock.patch.object(gates, "valid_git_ref", side_effect=lambda ref: ref == "origin/main"):
            self.assertEqual(gates._augment_command(command, "missing-ref"),
                             command + " --against-git-ref origin/main")
        with unittest.mock.patch.object(gates, "valid_git_ref", side_effect=lambda ref: ref == "HEAD"):
            self.assertEqual(gates._augment_command(command, None),
                             command + " --against-git-ref HEAD")

    def test_command_augmentation_leaves_other_commands_untouched(self):
        command = "python3 scripts/check-docs.py"
        with unittest.mock.patch.object(gates, "valid_git_ref", return_value=True):
            self.assertEqual(gates._augment_command(command, "origin/main"), command)

    def test_changed_paths_pick_the_expected_gates(self):
        def ids(paths, slow=False):
            return [gate.id for gate, _ in gates.select(paths, slow)]
        self.assertEqual(ids(["README.md"]), ["docs"])
        self.assertEqual(ids(["daemon/src/main.rs"]), ["docs", "daemon"])
        for module in ("agents/java21", "shared"):
            self.assertEqual(ids([f"java-agent/{module}/src/main/java/X.java"]),
                             ["docs", "agent", "agent-tooling"])
        self.assertEqual(ids(["java-agent/core/src/main/java/X.java"]), ["docs", "agent", "judgement", "agent-tooling"])
        self.assertIn("agent-probes", ids(["java-agent/shared/src/main/java/X.java"], slow=True))
        # The agent-daemon contract examples are read by the agent's tests and by the daemon's tests.
        self.assertEqual(ids(["java-agent/contracts/agent-daemon/control/mode-block.json"]), ["docs", "agent", "daemon"])
        self.assertEqual(ids(["java-agent/probes/linkage/check.py"]), ["docs", "probe-registry", "probe:linkage"])
        # The library list and the recorded hook maps are inputs of the hook-targets probe and of a generated doc.
        for path in ("java-agent/probes/hook-targets/libraries.toml", "java-agent/probes/hook-targets/recorded/primary.txt"):
            self.assertEqual(ids([path]), ["docs", "probe-registry", "probe:hook-targets"])


if __name__ == "__main__":
    unittest.main()
