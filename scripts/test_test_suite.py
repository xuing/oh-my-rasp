"""Unit tests for scripts/vulhub_runner.py and scripts/test-suite.py."""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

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

    def test_smoke_targets_all_exist_and_cover_all_lts_lines(self):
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


class TestSuiteDryRunTest(unittest.TestCase):
    def test_dry_run_all_tiers(self):
        mod = load_test_suite()
        with tempfile.TemporaryDirectory() as tmp:
            for tier in ("fast", "standard", "full"):
                rc = mod.main([tier, "--dry-run", "--cache-dir", tmp])
                self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
