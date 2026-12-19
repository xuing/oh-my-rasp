"""Exercise the Javalin workload without a browser or network."""
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest


class BrowserSetupTest(unittest.TestCase):
    def test_driver_cache_is_local_versioned_and_private_to_each_arm(self):
        path = Path(__file__).resolve().parents[2] / "acceptance/corpus/apps.toml"
        app, = (a for a in tomllib.loads(path.read_text())["app"] if a["name"] == "javalin")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, body in {
                "chromium": 'echo "Chromium $BROWSER_VERSION (Debian)"',
                "chromedriver": 'echo "ChromeDriver 123.4.56.7 (build)"',
                "mvnw": 'printf "%s\\n" "$@"',
            }.items():
                tool = root / name
                tool.write_text("#!/bin/sh\n" + body + "\n")
                tool.chmod(0o700)

            def launch(version):
                env = dict(os.environ, TMPDIR=temp, PATH=temp + os.pathsep + os.environ["PATH"], BROWSER_VERSION=version)
                return subprocess.run(["bash", "-c", app["test"]], cwd=root, env=env, text=True, capture_output=True)

            caches = set()
            for _ in range(2):
                result = launch("123.4.56.7")
                self.assertEqual(0, result.returncode, result.stderr)
                args = result.stdout.splitlines()
                self.assertIn("-Dwdm.avoidExternalConnections=true", args)
                self.assertIn("-Dwdm.chromeDriverVersion=123.4.56.7", args)
                self.assertIn("-DRunningOnCi=true", args)
                self.assertEqual(["-pl", "javalin", "test"], args[-3:])
                cache, = (Path(arg.split("=", 1)[1]) for arg in args if arg.startswith("-Dwdm.cachePath="))
                self.assertEqual(root, cache.parent)
                link = cache / "chromedriver/linux64/123.4.56.7/chromedriver"
                self.assertEqual(Path("/usr/bin/chromedriver"), link.readlink())
                caches.add(cache)
            self.assertEqual(2, len(caches))
            mismatch = launch("123.4.56.8")
            self.assertNotEqual(0, mismatch.returncode)
            self.assertIn("matching Chromium", mismatch.stderr)
            self.assertFalse(mismatch.stdout)
