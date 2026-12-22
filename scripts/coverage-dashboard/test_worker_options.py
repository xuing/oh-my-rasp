"""Test process classification and timing using local recordings only."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from application_measurements import worker_options


class WorkerTimingTest(unittest.TestCase):
    def test_launches_must_match_the_arm(self):
        for role in ("junit-platform", "ant-test"):
            with self.subTest(role=role):
                row = f"17\t1234\t{role}\ttrue\tfalse\ttrue"
                workers = worker_options.summarize("block", [row, row])
                self.assertEqual(1, workers["worker_jvms"])
                self.assertEqual(1234, workers["first_worker_ms"])
                self.assertEqual(0, workers["mismatched_workers"])
                wrong = worker_options.summarize("baseline", [row])
                self.assertEqual(1, wrong["mismatched_workers"])
                self.assertIsNone(worker_options.alert_timing([], wrong))

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "Requires a JDK with JFR")
    def test_direct_junit_launch_is_distinct_from_a_helper_or_command_argument(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            launcher = root / "ExampleLauncher.java"
            launcher.write_text("""package org.junit.platform.launcher.core;
public class ExampleLauncher {
    public static void execute() {
        java.util.concurrent.locks.LockSupport.parkNanos(20000000L);
    }
}
""")
            main = root / "Runner.java"
            main.write_text("""import java.nio.file.Path;
import org.junit.platform.launcher.core.ExampleLauncher;
public class Runner {
    static void helper() { ExampleLauncher.execute(); }
    public static void main(String[] args) throws Exception {
        String ant = "org.apache.tools.ant.taskdefs.optional.junit.JUnitTestRunner";
        if (!WorkerOptions.role(ant + " Suite", java.util.Set.of()).equals("ant-test")
            || !WorkerOptions.role("Example " + ant, java.util.Set.of()).equals("other"))
            throw new AssertionError();
        try (var recording = new jdk.jfr.Recording()) {
            recording.enable("jdk.JVMInformation").with("period", "beginChunk");
            recording.enable("jdk.ThreadPark").withStackTrace().withoutThreshold();
            recording.start();
            if (args[0].equals("direct")) ExampleLauncher.execute();
            else helper();
            recording.stop();
            recording.dump(Path.of(args[0] + ".jfr"));
        }
    }
}
""")
            def invoke(*cmd):
                return subprocess.check_output(cmd, cwd=root, text=True, timeout=30)
            invoke("javac", "-proc:none", "-d", root, worker_options.DRIVER, launcher, main)
            for mode in ("direct", "helper"):
                invoke("java", "-Dohmyrasp.corpus.arm=baseline", "-cp", root, "Runner", mode, "PRIVATE")
            output = invoke("java", "-cp", root, "WorkerOptions", "direct.jfr", "helper.jfr")
            self.assertNotIn("PRIVATE", output)
            self.assertEqual(["junit-platform", "other"], [line.split("\t")[3] for line in output.splitlines()])
