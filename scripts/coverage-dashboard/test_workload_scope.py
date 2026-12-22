"""Formal recipe selection and strictly source-bound supplementary measurements."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from coverage_data import DashboardData, WorkloadScope
from stages import workload_identity
from server import ROOT

SHA = "a" * 64


def toml(definitions):
    return "".join(
        "[[app]]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in a.items())
        for a in definitions
    ).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return digest(path.read_bytes())


class WorkloadTests(unittest.TestCase):
    def test_retry_identity_belongs_to_one_application_and_its_runtime(self):
        definition = {"name": "a", "test": "test reports", "java": 17, "ref": "a"*40}
        manifest = dict(apps_sha256="b"*64, host_budget={"corpusCpus": 2}, runtime_images={"image": "v1"})
        key = workload_identity(definition, manifest)
        self.assertEqual(key, workload_identity(definition, dict(manifest, apps_sha256="c"*64)))
        for changed in (dict(test="run all"), dict(java=21), dict(prepare="other"), dict(ref="d"*40)):
            self.assertNotEqual(key, workload_identity(definition | changed, manifest))
        for changed in (dict(host_budget={"corpusCpus": 1}), dict(runtime_images={"image": "v2"})):
            self.assertNotEqual(key, workload_identity(definition, manifest | changed))

    def test_standalone_probe_control_does_not_claim_a_rule_catalogue(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "candidates" / ("sha256-" + SHA) / "checks/handoff-rule-cases"
            write(folder / "tika-local-dtd/comparison.json", {})
            data = DashboardData(ROOT, root, [])
            ordinary = data.build(data.inputs()[1])
            self.assertFalse(any("规则测试清单" in w for w in ordinary["warnings"]))
            # A partial catalogue or CI claim must still reach the verifier.
            for name in ("catalogue-incomplete.json", "hosted-rule-cases-1.json"):
                claim = folder / name
                write(claim, {})
                partial = data.build(data.inputs()[1])
                self.assertTrue(any("规则测试清单" in w for w in partial["warnings"]))
                claim.unlink()

    def test_candidate_pin_and_supplemental_rule_evidence_are_separate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pin = root / "candidates/checkpoint/checks/workloads.toml"
            pin.parent.mkdir(parents=True)

            def app(name, ref):
                return {
                    "name": name,
                    "repo": "https://example.invalid/" + name,
                    "ref": ref * 40,
                    "what": "DO-NOT-PUBLISH",
                    "prepare": "private recipe",
                    "test": "private suite",
                    "image": "image",
                    "java": 17,
                    "min_tests": 1,
                }

            z = app("zeppelin", "1")
            j = app("javalin", "2")
            nominal = toml([z, j])
            pin.write_bytes(nominal)

            def run(
                index,
                definition,
                state="complete",
                sides=("baseline", "block"),
                events=False,
            ):
                name = definition["name"]
                run_id = f"20261211T00000{index}Z-aaaaaaaaaaaa"
                folder = root / "jvm-evidence" / run_id
                folder.mkdir(parents=True)
                raw = toml([definition])
                (folder / "apps.toml").write_bytes(raw)
                phases = {}
                for side in sides:
                    if state == "collecting" and side == "block":
                        continue
                    phase = folder / name / side
                    groups = (
                        [
                            {
                                "rule": "archive_traversal",
                                "action": "log",
                                "count": 2,
                                "algorithms": ["archive_traversal"],
                            }
                        ]
                        if events and side == "block"
                        else []
                    )
                    summary = {
                        "tests": {"total": 7, "failed": 0},
                        "agent": {"starts": {"java17": 1} if side == "block" else {}},
                        "identity": {"sha256": SHA} if side == "block" else None,
                        "detections": groups,
                    }
                    files = {"summary.json": write(phase / "summary.json", summary)}
                    if side == "block":
                        (phase / "events.jsonl").write_text("")
                        files["events.jsonl"] = digest(b"")
                    phases[name + "/" + side] = {
                        "summary_present": True,
                        "files_sha256": write(phase / "files.json", files),
                    }
                write(
                    folder / "run.json",
                    {
                        "agent_sha256": SHA,
                        "apps_sha256": digest(raw),
                        "selected_apps": [name],
                        "selected_arms": sides,
                        "state": state,
                        "phases": phases,
                    },
                )
                return run_id

            selected = run(0, z)
            more = run(1, z)
            changed = run(2, {**z, "prepare": "private alternate recipe"}, "collecting")
            extra = run(
                3,
                {**j, "name": "javalin-ordinary-files", "test": "private subset"},
                events=True,
            )
            run(4, {**j, "name": "unrelated-ref", "ref": "f" * 40}, events=True)
            run(
                5,
                {
                    **j,
                    "name": "unrelated-repo",
                    "repo": "https://example.invalid/other",
                },
                events=True,
            )
            ledger = {
                "candidate_sha256": SHA,
                "workload_manifest_sha256": digest(nominal),
                "applications": {
                    "zeppelin": {"verdict": "clean", "run": selected},
                    "javalin": {"verdict": "not-run"},
                },
            }
            audit = pin.with_name("application-set.json")
            write(audit, ledger)
            data = DashboardData(ROOT, root, [], None)
            data.corpus.compare = lambda *_: {"agent_sha256": SHA, "verdict": "clean"}
            signature, sources = data.inputs()
            result = data.build(sources)
            self.assertEqual(result["apps"], ["javalin", "zeppelin"])
            b = result["builds"][SHA]
            e = result["supplemental"][SHA]
            self.assertEqual([v["run"] for v in b["zeppelin"]], [selected, more])
            self.assertTrue(b["zeppelin"][0]["selectedByLedger"])
            self.assertEqual(b["zeppelin"][0]["workloadBasis"], "candidate")
            self.assertNotIn("javalin", b)
            self.assertEqual([v["run"] for v in e["zeppelin"]], [changed])
            self.assertEqual(e["zeppelin"][0]["kind"], "variant")
            self.assertEqual(e["zeppelin"][0]["baseline"], 7)
            self.assertEqual(len(e["javalin"]), 1)
            row = e["javalin"][0]
            self.assertEqual(
                (row["run"], row["measurement"], row["protected"], row["events"]),
                (extra, "javalin-ordinary-files", 7, 2),
            )
            self.assertFalse(row["sameWorkload"])
            self.assertEqual(row["rules"][0]["id"], "archive_traversal")
            for private in (
                "unrelated-ref",
                "unrelated-repo",
                "private suite",
                "private recipe",
                "DO-NOT-PUBLISH",
                "example.invalid",
            ):
                self.assertNotIn(private, json.dumps(result))
            # A changed file must trigger a refresh and cannot silently select the live checkout instead.
            pin.write_bytes(nominal + b"\n")
            signature2, sources = data.inputs()
            self.assertNotEqual(signature, signature2)
            broken = data.build(sources)
            self.assertFalse(broken["builds"][SHA])
            self.assertFalse(broken["supplemental"].get(SHA))
            self.assertTrue(any("测试配置缺失或内容已变化" in w for w in broken["warnings"]))

            archived = root / "jvm-evidence" / selected
            run_meta = json.loads((archived / "run.json").read_bytes())
            run_meta["apps_sha256"] = digest(nominal)
            (archived / "apps.toml").write_bytes(nominal)
            write(archived / "run.json", run_meta)
            recovered = data.build(data.inputs()[1])
            self.assertEqual(recovered["builds"][SHA], result["builds"][SHA])
            self.assertEqual(
                recovered["supplemental"][SHA], result["supplemental"][SHA]
            )

    def test_ambiguous_repository_and_exact_single_arm_are_not_formal(self):
        a = {"name": "a", "repo": "https://example.invalid/repo", "ref": "2" * 40}
        b = {**a, "name": "b"}
        scope = WorkloadScope({"a": a, "b": b}, {"a", "b"}, {}, "candidate")
        self.assertEqual(
            scope.classify("unknown", {**a, "name": "unknown"}, True), (None, None)
        )
        self.assertEqual(scope.classify("a", a, False), ("a", "single-arm"))
