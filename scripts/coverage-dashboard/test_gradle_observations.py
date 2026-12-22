"""A retained Gradle comparison enriches only the matching measured pair."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile

import gradle_identities as native
from coverage_data import stamp
from gradle_observations import project
from handoff_outcomes import Handoff
from offline_acceptance import sha


def put(path, data):
    if not isinstance(data, bytes):
        data = json.dumps(data).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha(data)


class GradleObservationTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.arc = Path(temp.name) / "evidence"
        self.sha = sha(b"candidate")
        self.c = self.arc / "candidates" / ("sha256-" + self.sha)
        put(self.c / "ohmyrasp-agent-all.jar", b"candidate")
        run = "20261211T000000Z-aaaaaaaaaaaa"
        self.dir = self.arc / "jvm-evidence" / run
        put(self.dir / "agent.jar", b"candidate")
        self.meta = dict(
            agent_sha256=self.sha,
            selected_apps=["demo"],
            selected_arms=["baseline", "block"],
            phases={},
        )
        reader_hash = sha(b"library")
        self.report = dict(
            schema=1,
            app="demo",
            run=run,
            candidate_sha256=self.sha,
            matcher_sha256=sha(Path(native.__file__).read_bytes()),
            reader_sha256=sha(
                Path(native.__file__).with_name("NativeGradleResults.java").read_bytes()
            ),
            reader_gradle_version="9.8.0",
            reader_jar_sha256=reader_hash,
            arms={},
        )
        self.path = self.c / "checks/gradle-native-identities/demo" / (run + ".json")
        for arm in ("baseline", "block"):
            folder = self.dir / "demo" / arm
            folder.mkdir(parents=True)
            for file, name, content in (
                (
                    "junit.zip",
                    "PRIVATE/TEST-demo.xml",
                    f'<testsuite hostname="corpus-{arm}"><testcase classname="PRIVATE" name="PRIVATE-{arm}"/></testsuite>',
                ),
                (
                    "gradle-test-results.zip",
                    "PRIVATE/binary/results-generic.bin",
                    "PRIVATE BINARY",
                ),
            ):
                with zipfile.ZipFile(folder / file, "w") as archive:
                    archive.writestr(name, content)
            put(
                folder / "classpath.json",
                {"entries": {"gradle-testing-base-9.8.0.jar": {"sha256": reader_hash}}},
            )
            put(
                folder / "summary.json",
                dict(
                    arm=arm,
                    app="demo",
                    identity=dict(sha256=self.sha) if arm == "block" else None,
                    agent_changed=False,
                    agent={"starts": {"java21": 1} if arm == "block" else {}},
                    tests={"total": 1},
                    timed_out=False,
                    exit_code=0,
                    test_fork_crashed=False,
                ),
            )
            put(folder / "test.console.log", b"> Task :PRIVATE:test\n")
            files = {f.name: sha(f.read_bytes()) for f in folder.iterdir()}
            seal = put(folder / "files.json", files)
            self.meta["phases"]["demo/" + arm] = {"files_sha256": seal}
            with TemporaryDirectory() as scratch:
                _, proof, _ = native.inputs(
                    self.dir, "demo", arm, self.meta, Path(scratch), {}
                )
            self.report["arms"][arm] = dict(
                proof,
                test_tasks={"PRIVATE": dict(task=":PRIVATE:test", states=["executed"])},
            )
        put(self.dir / "run.json", self.meta)
        self.report.update(
            status="different-display-labels",
            occurrences=dict(baseline=1, block=1),
            matching_native_occurrences=1,
            outcome_counts={s: {"SUCCESS": 1} for s in ("baseline", "block")},
            baseline_only=0,
            block_only=0,
            leaves_with_nonpassing_ancestors={"baseline": 0, "block": 0},
            changed_labels=[{"uniquely_passing": True, "native_name": "PRIVATE"}],
            matching_gradle_version=True,
            executed_tasks_confirmed=True,
        )
        phases = {a: v["phase_sha256"] for a, v in self.report["arms"].items()}
        pack = dict(
            schema=1,
            reference_sha256=self.sha,
            cases={
                "app/demo": dict(
                    run=run,
                    paired=True,
                    status="matched-tests-different-labels",
                    blocked=0,
                    tests=1,
                    phase_sha256=phases,
                    gradle_identities=dict(self.report),
                )
            },
        )
        raw = json.dumps(pack).encode()
        self.pack = self.c / "checks/offline-acceptance" / (sha(raw) + ".json")
        put(self.pack, raw)
        self.report["output_pack"] = str(self.pack)
        put(self.path, self.report)
        self.reader = Handoff(project)

    def view(self):
        return self.reader.collect([self.path], self.arc, stamp)

    def test_aggregate_counts_preserve_binding_and_private_identities(self):
        views, bad = self.view()
        self.assertEqual(bad, 0)
        v = views[self.sha, self.dir.name, "demo"]
        self.assertEqual((v["matched"], v["changed"], v["explains"]), (1, 1, True))
        self.assertEqual(
            v["arms"]["baseline"], dict(tests=1, tasks=1, executed=1, writers=["9.8.0"])
        )
        self.assertNotIn("PRIVATE", json.dumps(v))
        self.assertNotIn(str(self.arc), json.dumps(v))
        self.assertEqual(self.view()[0], views)
        self.pack.write_bytes(b"modified")
        self.assertEqual(self.view(), ({}, 1))

    def test_stale_or_different_phase_cannot_relabel_the_result(self):
        self.report["arms"]["block"]["phase_sha256"] = "e" * 64
        put(self.path, self.report)
        self.assertEqual(self.view(), ({}, 1))

    def test_native_identities_do_not_override_incorrect_test_worker_options(self):
        pack = json.loads(self.pack.read_bytes())
        pack["cases"]["app/demo"]["worker_options"] = {
            "baseline": {"mismatched_workers": 0}, "block": {"mismatched_workers": 1}}
        raw = json.dumps(pack).encode()
        changed = self.pack.with_name(sha(raw) + ".json")
        put(changed, raw)
        self.report["output_pack"] = str(changed)
        put(self.path, self.report)
        views, bad = self.view()
        self.assertEqual(bad, 0)
        self.assertFalse(views[self.sha, self.dir.name, "demo"]["explains"])

    def test_missing_task_confirmation_or_writer_version_prevents_explanation(self):
        self.report.pop("output_pack")
        self.report.update(
            status="unconfirmed-writer-or-task",
            matching_gradle_version=False,
            reader_gradle_version="8.0",
        )
        put(self.path, self.report)
        views, bad = self.view()
        self.assertEqual(bad, 0)
        self.assertFalse(next(iter(views.values()))["explains"])
        self.report["arms"]["block"]["test_tasks"]["PRIVATE"]["states"] = ["FROM-CACHE"]
        put(self.path, self.report)
        self.assertEqual(self.view(), ({}, 1))
