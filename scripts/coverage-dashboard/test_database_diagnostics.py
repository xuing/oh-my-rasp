"""Database fixture diagnostics cannot change or substitute for the original suite."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import application_diagnostics as controls
import database_diagnostics
import progress_store
from test_progress_store import BUILD, RUN, pair

LATER = "20261211T123000Z-000000000002"


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(data).encode()
    path.write_bytes(body)
    return hashlib.sha256(body).hexdigest()


class DatabaseTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Path(temp.name)
        self.pointer = controls.pointers(self.store, BUILD)[0]
        self.base = self.pointer.parents[1] / "quartz-database-fixture/original"
        self.focused = self.pointer.parents[1] / "quartz-sql-classes/isolated"
        self.phases, self.stamps = {}, {}
        for run, order in [(RUN, controls.ARMS), (LATER, list(reversed(controls.ARMS)))]:
            phases = {a: hashlib.sha256((run + a).encode()).hexdigest() for a in order}
            self.phases[run] = phases
            self.stamps[run] = put(self.store / "jvm-evidence" / run / "run.json", dict(
                state="complete", selected_apps=["quartz"], selected_arms=order, agent_sha256=BUILD,
                apps_sha256=phases["block"], phases={"quartz/" + a: dict(files_sha256=h) for a, h in phases.items()}))
        crash = dict(exit=1, ready=False, oom=False, same_trace_in_junit=True)
        self.checks = {a: dict(phase=self.phases[RUN][a], failed=0 if i else 3, native=[] if i else [crash])
                       for i, a in enumerate(controls.ARMS)}
        self.row = dict(run=RUN, observations=dict(
            baseline=dict(failed=3, confirmed_startup_traces=1,
                          causes={"mapped-port-before-start": 2, "sql-server-startup-exit-1": 1}),
            block=dict(failed=0)))
        self.sequence = dict(agent=BUILD, run=RUN, phases=self.phases[RUN], driver="4"*64, control="5"*64,
                             lines=dict(put=1, start=3, connect=4), tests=[
                                 dict(position=i, test=str(i)*64, status=state, ms=ms)
                                 for i, (state, ms) in enumerate([("start", 900), ("port", 2), ("port", 5)])])
        self.trial = dict(run=LATER, original=RUN, build=BUILD, order=["block", "baseline"], manifests=self.stamps,
                          changes={a: dict(same_tests=True, missing=0, added=0) for a in controls.ARMS},
                          totals={run: {a: dict(phase=self.phases[run][a], tests=5, skipped=1, events=0,
                                               passed=4-f, failed=f, agent_starts=int(a == "block"))
                                        for a, f in zip(controls.ARMS, counts)}
                                  for run, counts in [(RUN, [3, 0]), (LATER, [0, 0])]})

    def collect(self):
        def sealed(folder, prefix, data):
            tmp = folder / "pending"
            key = put(tmp, data)
            tmp.replace(folder / (prefix + key + ".json"))
            return key
        self.row["receipt"] = sealed(self.base / "verified-startup", "", dict(
            agent=BUILD, full=dict(run=RUN, checks=self.checks)))
        self.sequence["startup"] = self.row["receipt"]
        self.row["jdbc_sequence"] = put(self.base / "jdbc-sequence.json", self.sequence)
        self.row["sql_recheck"] = sealed(self.focused, "recheck-", self.trial)
        key = sealed(self.pointer.parent, "", dict(schema=2, candidate_sha256=BUILD,
                     applications=dict(quartz=self.row), manifests=dict(quartz=self.stamps[RUN])))
        self.pointer.write_text(key)
        return controls.read(self.pointer, self.store, lambda p: None)[1]

    def test_both_scopes_and_status_are_preserved(self):
        original = pair(verdict="command-failed", baseline=10, protected=10, baseFailed=3,
                        commandExits=dict(baseline=1, block=0),
                        failureCounts={"baseline": {"sql-server-startup": 1, "port-before-start": 2}})
        view = dict(updated="2026-12-11T13:05:00Z", default=BUILD, apps=["quartz"],
                    builds={BUILD: dict(quartz=[original])}, supplemental={BUILD: dict(quartz=[pair(LATER)])})
        phases = [(run, "quartz", a, 4, n, n-f-1, f, 1, int(a=="block"), 0, 0, 1, 1, None, self.stamps[run])
                  for run, n, counts in [(RUN, 10, [3, 0]), (LATER, 5, [0, 0])]
                  for a, f in zip(controls.ARMS, counts)]
        for subset, expected in [(phases, 2), (phases[:3], 1), (phases[1:], 0)]:
            with closing(progress_store.build_database(view, phases=subset, diagnostics=[self.collect()])) as db:
                row = progress_store.project(db)["scenarios"]["app-quartz"]
                self.assertEqual(("baseline", 10, 3, 0), (row["status"], row["tests"], row["baseline_failed"], row["protected_failed"]))
                self.assertEqual(expected, len(row["limitations"]))
                if expected:
                    self.assertIn("合计耗时 7 毫秒", "".join(row["limitations"]))
                if expected == 2:
                    self.assertIn("先开启防护", "".join(row["limitations"]))

    def test_wrong_phase_order_cache_sequence_and_unmatched_selection_are_rejected(self):
        for row, field, replacement in [
                (self.checks["baseline"]["native"][0], "ready", True),
                (self.sequence["lines"], "put", 4), (self.sequence["tests"][2], "position", 5),
                (self.sequence["tests"][1], "ms", True), (self.trial, "order", ["baseline", "block"]),
                (self.trial["changes"]["block"], "same_tests", False),
                (self.trial["totals"][LATER]["block"], "phase", "3"*64),
                (self.trial["totals"][LATER]["baseline"], "agent_starts", 1)]:
            previous, row[field] = row[field], replacement
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.collect()
            row[field] = previous

    def test_only_single_thread_nonoverlapping_reads_within_the_scheduler_window(self):
        folder = self.pointer.parents[1] / "quartz-reversed-full"
        source = self.store / "jvm-evidence" / LATER
        meta = json.loads((source / "run.json").read_bytes())
        data = dict(run=LATER, build=BUILD, sql_tests=3, threshold_ms=20, arms={})
        for arm in controls.ARMS:
            index = {"junit.zip": "1"*64, "jvm/jfr/worker.jfr": "2"*64}
            phase = put(source / "quartz" / arm / "files.json", index)
            meta["phases"]["quartz/"+arm]["files_sha256"] = phase
            data["arms"][arm] = dict(phase=phase, junit=index["junit.zip"], jfr="2"*64,
                                     start=1, stop=100001, reads=[dict(begin=0, end=40000, thread=1)])
        before = data["arms"]["baseline"]
        before.update(observed=2, expected=3)
        before["reads"].append(dict(begin=60000, end=99000, thread=1))

        def metrics():
            key = put(folder / "new", data)
            (folder / "new").replace(folder / ("derby-"+key+".json"))
            return database_diagnostics.scheduler(dict(run=LATER, derby_waits=key), self.pointer.parents[1],
                                                  self.store, meta, Path.read_bytes)

        result = metrics()
        self.assertEqual((79, 40, 100), (result["baseline_ms"], result["block_ms"], result["baseline_span_ms"]))
        for target, field, change in [(before, "jfr", "a"*64), (before, "observed", 3),
                                      (before["reads"][1], "begin", 39000), (before["reads"][1], "end", 101000),
                                      (before["reads"][1], "thread", 2), (data, "threshold_ms", 500)]:
            old, target[field] = target[field], change
            with self.subTest(field=field), self.assertRaises(ValueError):
                metrics()
            target[field] = old
