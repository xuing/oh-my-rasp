"""Unit tests for scripts/vulhub_runner.py and scripts/test-suite.py."""
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import vulhub_runner  # noqa: E402


def load_test_suite():
    spec = importlib.util.spec_from_file_location("test_suite_mod", SCRIPTS_DIR / "test-suite.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class VulhubRunnerTest(unittest.TestCase):
    def test_extract_referenced_images_ignores_urls_and_protected_bases(self):
        sample = """
        image="${OHMYRASP_VULHUB_WEBLOGIC_IMAGE:-vulhub/weblogic:12.2.1.3-2018}"
        helper_image="postgis/postgis:14-3.3-alpine"
        base="gradle:9.9.2-jdk25"
        url="http://127.0.0.1:7001/console"
        jndi="ldap://evil.test:1389/Exploit"
        docker run -d "$image"
        """
        refs = vulhub_runner.extract_referenced_images(sample)
        self.assertEqual(refs, ["vulhub/weblogic:12.2.1.3-2018", "postgis/postgis:14-3.3-alpine"])

    def test_sharding_partitions_all_targets_without_overlap_or_loss(self):
        all_targets = vulhub_runner.discover_scripts()
        self.assertGreaterEqual(len(all_targets), 130)
        seen: list[str] = []
        for idx in range(1, 9):
            shard_items = vulhub_runner.apply_shard(all_targets, f"{idx}/8")
            self.assertGreater(len(shard_items), 0)
            seen.extend(shard_items)
        self.assertEqual(sorted(seen), sorted(all_targets))
        self.assertEqual(len(seen), len(set(seen)))

    def test_smoke_targets_all_exist_and_cover_java_8_11_and_17(self):
        smoke = vulhub_runner.discover_scripts(smoke=True)
        self.assertEqual(len(smoke), 5)
        self.assertTrue(any("java8" in s for s in smoke))
        self.assertTrue(any("java11" in s for s in smoke))
        self.assertTrue(any("java17" in s for s in smoke))

    def test_resume_requires_matching_fingerprint(self):
        fp = vulhub_runner.target_fingerprint("fastjson/java8.sh")
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.json"
            summary.write_text(
                json.dumps(
                    {
                        "results": [
                            {"script": "fastjson/java8.sh", "status": "passed", "fingerprint": fp},
                            {"script": "spring/java11.sh", "status": "passed", "fingerprint": "stale-digest"},
                            {"script": "struts2/s2045-java8.sh", "status": "timeout", "fingerprint": fp},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            passed = vulhub_runner.load_passed_from_resume(summary)
            self.assertTrue(vulhub_runner.is_resumable_pass("fastjson/java8.sh", passed))
            self.assertFalse(vulhub_runner.is_resumable_pass("spring/java11.sh", passed))
            self.assertFalse(vulhub_runner.is_resumable_pass("struts2/s2045-java8.sh", passed))

    def test_unmatched_explicit_filter_returns_error(self):
        self.assertEqual(vulhub_runner.main(["--filter", "definitely-no-such-target", "--list"]), 2)

    def test_shared_daemon_cleanup_only_owns_target_images(self):
        refs = {"mysql:5.7", "vulhub/metersphere:1.15.4"}
        self.assertTrue(vulhub_runner.is_owned_target_image("mysql:5.7", refs, set()))
        self.assertTrue(vulhub_runner.is_owned_target_image("vulhub/anything:1.0", set(), set()))
        self.assertFalse(vulhub_runner.is_owned_target_image("unrelated/other-user:latest", refs, set()))
        self.assertFalse(vulhub_runner.is_owned_target_image("gradle:9.9.2-jdk25", refs, set()))

    def test_sanitize_image_filename_is_safe(self):
        self.assertEqual(
            vulhub_runner.sanitize_image_filename("docker.elastic.co/elasticsearch/elasticsearch:7.6.2"),
            "docker.elastic.co__elasticsearch__elasticsearch__7.6.2",
        )

    def test_invalid_shard_specs_raise(self):
        for bad in ("0/4", "5/4", "1/0", "abc", "1/2/3"):
            with self.assertRaises(ValueError):
                vulhub_runner.parse_shard(bad)

    def test_image_clustering_keeps_shared_image_scripts_adjacent_in_same_shard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, img in (
                ("a/one-java8.sh", "vulhub/shared:1.0"),
                ("b/two-java8.sh", "vulhub/other:2.0"),
                ("c/three-java8.sh", "vulhub/shared:1.0"),
                ("d/four-java8.sh", "vulhub/third:3.0"),
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(f'image="{img}"\ndocker run -d "$image"\n', encoding="utf-8")
            items = ["a/one-java8.sh", "b/two-java8.sh", "c/three-java8.sh", "d/four-java8.sh"]
            ordered = vulhub_runner.cluster_scripts_by_image(items, scripts_root=root)
            self.assertEqual(ordered[:2], ["a/one-java8.sh", "c/three-java8.sh"])
            shard1 = vulhub_runner.apply_shard(items, "1/2", scripts_root=root)
            shard2 = vulhub_runner.apply_shard(items, "2/2", scripts_root=root)
            self.assertEqual(sorted(shard1 + shard2), sorted(items))
            # Shared-image scripts land together in the same shard and adjacent.
            containing = shard1 if "a/one-java8.sh" in shard1 else shard2
            self.assertIn("c/three-java8.sh", containing)
            idx1 = containing.index("a/one-java8.sh")
            idx2 = containing.index("c/three-java8.sh")
            self.assertEqual(abs(idx1 - idx2), 1)

    def test_compute_future_image_needs_lookahead(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, imgs in (
                ("s1.sh", ["vulhub/a:1", "mysql:5.7"]),
                ("s2.sh", ["vulhub/a:1"]),
                ("s3.sh", ["mysql:5.7", "vulhub/b:1"]),
            ):
                body = "\n".join(f'image="{i}"' for i in imgs) + "\n"
                (root / rel).write_text(body, encoding="utf-8")
            future = vulhub_runner.compute_future_image_needs(["s1.sh", "s2.sh", "s3.sh"], scripts_root=root)
            self.assertEqual(future[0], {"vulhub/a:1", "mysql:5.7", "vulhub/b:1"})
            self.assertEqual(future[1], {"mysql:5.7", "vulhub/b:1"})
            self.assertEqual(future[2], set())

    def test_verified_state_tracks_freshness_and_staleness(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            res = vulhub_runner.TargetResult(
                script="fastjson/java8.sh",
                status="passed",
                exit_code=0,
                duration_sec=12.5,
                images_loaded=[],
                images_archived=[],
                images_removed=[],
                root_free_gb_after=30.0,
                log_file="",
                fingerprint="abc",
            )
            state: dict[str, dict] = {}
            vulhub_runner.record_verified_result(state, res, "run-1", "deadbeef")
            vulhub_runner.save_verified_state(cache, state)
            reloaded = vulhub_runner.load_verified_state(cache)
            self.assertEqual(vulhub_runner.target_freshness("fastjson/java8.sh", reloaded), "fresh_passed")
            self.assertEqual(vulhub_runner.target_freshness("spring/java11.sh", reloaded), "never_run")
            # Simulate agent source drift -> stale!
            reloaded["fastjson/java8.sh"]["agent_source_sha256"] = "outdated"
            self.assertEqual(vulhub_runner.target_freshness("fastjson/java8.sh", reloaded), "stale")
            # Simulate failed run -> failed!
            reloaded["fastjson/java8.sh"]["status"] = "failed"
            self.assertEqual(vulhub_runner.target_freshness("fastjson/java8.sh", reloaded), "failed")

    def test_a_changed_operation_runs_the_scripts_that_expect_its_rules(self):
        scripts = vulhub_runner.discover_scripts(skip_legacy=True)
        core = "java-agent/core/src/main/java/io/ohmyrasp/agent/core/"

        def impacted(*paths):
            return vulhub_runner.impacted_scripts_from_paths(list(paths), scripts)

        evaluated = impacted(core + "Evaluate.java")
        self.assertIn("spring/gateway-java8.sh", evaluated)
        self.assertNotIn("weblogic/21839-java8.sh", evaluated)
        self.assertIn("weblogic/21839-java8.sh", impacted(core + "Load.java"))
        # The judge and the hooks serve every operation.
        self.assertEqual(scripts, impacted(core + "Judge.java"))
        self.assertEqual(scripts, impacted("java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/hook/X.java"))
        script = "geoserver/24816-java17.sh"
        self.assertEqual([script], impacted("java-agent/acceptance/vulhub/" + script, "java-agent/README.md",
                                            "java-agent/core/src/test/java/X.java"))

    def test_jdk_tag_comes_from_the_script_name(self):
        for script, jdk in (
            ("fastjson/java8.sh", "java8"),
            ("dataease/32966-java21.sh", "java21"),
            ("weblogic/2628-java6-legacy.sh", "legacy"),
            ("confluence/setup-boundaries.sh", None),
        ):
            self.assertEqual(vulhub_runner.target_jdk(script), jdk)
        self.assertIn("java21", vulhub_runner.infer_script_tags("dataease/32966-java21.sh", ""))

    def test_only_a_container_that_docker_did_not_start_is_tried_again(self):
        """An attack that got through is never tried again. What Docker says may have gone to a file of the script."""
        for ending, runs, status in (("exit 125", 3, "failed"), ('[ "$(wc -l < "$count")" -ge 2 ] || exit 125', 2, "passed"),
                                     ("echo net/http: TLS handshake timeout; exit 1", 3, "failed"), ("echo the attack got through; exit 1", 1, "failed")):
            with self.subTest(ending=ending), tempfile.TemporaryDirectory() as work:
                work = Path(work)
                (work / "scripts").mkdir()
                (work / "scripts" / "shop.sh").write_text(f"count={work}/count; echo run >> \"$count\"; {ending}\n")
                with mock.patch.object(vulhub_runner, "VULHUB_SCRIPTS_DIR", work / "scripts"), mock.patch.object(vulhub_runner.time, "sleep"), \
                        mock.patch.object(vulhub_runner, "docker_image_tags", return_value=set()), contextlib.redirect_stderr(io.StringIO()):
                    result = vulhub_runner.run_single_target("shop.sh", cache_dir=work, run_dir=work, min_root_free_gb=0, timeout_sec=60,
                                                             archive_images=False, keep_images=True)
                self.assertEqual((runs, status), (len((work / "count").read_text().splitlines()), result.status))

    def test_the_attacks_are_done_when_each_scenario_was_stopped(self):
        """On 2026-12-29 a skipped scenario still counted as stopped, and nobody asked whether the shards had all of them."""
        sys.path.insert(0, str(vulhub_runner.ROOT / "java-agent" / "acceptance"))
        import live
        every = vulhub_runner.discover_scripts(skip_legacy=True)
        self.assertGreater(len(every), 100)
        for name, statuses, good in (("all", {}, True), ("one was skipped", {every[3]: "skipped"}, False), ("one got through", {every[3]: "failed"}, False), ("one is in no shard", {every[3]: None}, False)):
            with self.subTest(name), tempfile.TemporaryDirectory() as work:
                for shard in range(2):
                    report = Path(work) / f"vulhub-report-shard-{shard}" / "run" / "summary.json"
                    report.parent.mkdir(parents=True)
                    report.write_text(json.dumps({"results": [{"script": script, "status": statuses.get(script, "passed")} for script in every[shard::2] if statuses.get(script, "") is not None]}))
                lines, is_good = live.attacks_done(Path(work))
                self.assertEqual(good, is_good, lines)
                if not good:
                    self.assertIn(every[3], "\n".join(lines))
        with tempfile.TemporaryDirectory() as empty:
            self.assertFalse(live.attacks_done(Path(empty))[1])

    def test_what_a_shard_said_last_counts(self):
        """2026-12-30: h2database/42392 failed, was stopped when its shard ran again, and the summary still had the first report."""
        sys.path.insert(0, str(vulhub_runner.ROOT / "java-agent" / "acceptance"))
        import live
        every = sorted(vulhub_runner.discover_scripts(skip_legacy=True))
        for first, second, good in (("failed", "passed", True), ("passed", "failed", False)):
            with self.subTest(second=second), tempfile.TemporaryDirectory() as work:
                for shard, attempt, scripts, status in ((1, 1, every[1:], "passed"), (2, 1, every[:1], first), (2, 2, every[:1], second)):
                    report = Path(work) / f"vulhub-report-shard-{shard}-attempt-{attempt}" / "run" / "summary.json"
                    report.parent.mkdir(parents=True)
                    report.write_text(json.dumps({"results": [{"script": script, "status": status} for script in scripts]}))
                lines, is_good = live.attacks_done(Path(work))
                self.assertEqual(good, is_good, lines)
                self.assertIn(f"{len(every) - (not good)} of {len(every)} attack", lines[0])

    def test_a_number_is_only_said_when_it_was_measured(self):
        """2026-12-30: 2.3 ms stood in the documents after one run, and the next gave 3.3."""
        sys.path.insert(0, str(vulhub_runner.ROOT / "java-agent" / "acceptance" / "load"))
        import load
        names = ("without", "with")

        def sides(one, other, busy=0.97):
            return tuple([load.Cost(each, 1000, busy) for each in side] for side in (one, other))

        said, good = load.verdict(names, sides([1000, 1010, 990, 1020, 980], [2300, 3300, 2500, 2400, 2600]))
        self.assertTrue(good and said.startswith("with takes 2.50 times as much as without: without 1,000 us (980 to 1,020); with 2,500 us (2,300 to 3,300)"), said)
        self.assertIn("10,000 answers", said)
        self.assertEqual((True, True), tuple(part in load.verdict(names, sides([970], [3310]))[0] for part in ("no verdict", "too few")))
        self.assertFalse(load.verdict(names, sides([970] * 4, [3310] * 4))[1])
        # Two runs of each once said that a page had become 6 % cheaper.
        said, good = load.verdict(names, sides([1193, 1229, 1181, 1196, 1239], [1124, 1201, 1144, 1230, 1190]))
        self.assertTrue(good and said.startswith("no difference"), said)
        self.assertFalse(load.verdict(names, sides([1000] * 5, [2000] * 5, busy=0.4))[1])
        self.assertAlmostEqual(2 / 252, load.chance([1, 2, 3, 4, 5], [6, 7, 8, 9, 10]))
        self.assertEqual(1, load.chance([1, 1, 1], [1, 1, 1]))

    def test_status_cli_and_tag_filtering(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(vulhub_runner.main(["--cache-dir", tmp, "--status", "--skip-legacy"]), 0)
            self.assertEqual(vulhub_runner.main(["--cache-dir", tmp, "--tag", "load_code", "--list"]), 0)


class TestSuiteDryRunTest(unittest.TestCase):
    def test_dry_run_all_tiers(self):
        mod = load_test_suite()
        with tempfile.TemporaryDirectory() as tmp:
            for tier in ("fast", "standard", "full"):
                rc = mod.main([tier, "--dry-run", "--cache-dir", tmp])
                self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
