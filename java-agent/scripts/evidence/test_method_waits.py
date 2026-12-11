"""Method attribution keeps JFR intervals local to one recording and raw XML attempts distinct."""
import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "acceptance/corpus"))
from method_waits import CGROUP_FIELDS, analyze, cgroup_window, junit_cases, overlap, read_cgroup_samples, summarize


class MethodWaitTest(unittest.TestCase):
    def test_clips_unions_and_does_not_count_touching_or_empty_intervals(self):
        self.assertEqual(overlap([(0, 12), (11, 17), (18, 30), (13, 13), (20, 21)], 10, 20), (3, 9))
        self.assertEqual(overlap([(1, 3), (5, 8)], 3, 5), (0, 0))

    def test_clock_window_and_source_frame_keep_their_recording_and_thread(self):
        method = base64.b64encode(b"awaitReport").decode()
        result = summarize([("gc", ["1", "12"]), ("cpu", ["12", "0.2", "0.4"]),
                            ("cpu", ["20", "0.9", "0.9"]), ("jvm", ["37", "1200"]),
                            ("wait", ["jdk.ThreadPark", "10", "20", "4", method + ":123"])])
        wait = result["waits"][0]
        self.assertEqual((result["jvm_pid"], result["jvm_start_ms"], wait["java_thread_id"]), (37, 1200, 4))
        self.assertEqual(wait["source_frames"], [{"method":"awaitReport","line":123}])
        self.assertEqual(wait["recorded_gc_overlap_ms"], 2e-6)
        self.assertEqual((wait["max_jvm_cpu"], wait["cpu_samples"]), (0.2, 1))
        with self.assertRaisesRegex(ValueError, "conflicting JVM"):
            summarize([("jvm", ["37", "1200"]), ("jvm", ["37", "1300"])])
        self.assertIsNone(summarize([("jvm", ["-", "1200"])])["jvm_pid"])

    def test_only_fully_contained_cgroup_samples_contribute(self):
        text = "\t".join(CGROUP_FIELDS) + "\n"
        for begin, end, periods, throttle, oom in [(2, 4, 2, 100, "-"), (5, 7, 4, 160, 0), (8, 9, 6, 180, 0)]:
            text += f"{begin}\t{end}\t50\t{periods}\t1\t{throttle}\t5000\t{oom}\n"
        rows = read_cgroup_samples(io.StringIO(text))
        self.assertEqual(cgroup_window(rows, 3, 8), {"samples": 1, "max_sampled_memory_bytes": 5000})
        inside = cgroup_window(rows, 2, 9)
        self.assertEqual((inside["nr_periods_delta"], inside["throttled_usec_delta"]), (4, 80))
        self.assertIsNone(inside["oom_kill_delta"])
        reset = [(2, 4, 50, 2, 1, 160, 5000, 0), (5, 7, 51, 3, 1, 10, 5000, 0)]
        self.assertIsNone(cgroup_window(reset, 2, 7)["throttled_usec_delta"])

    def test_socket_waits_preserve_counts_and_unknown_fields(self):
        method = base64.b64encode(b"readReport").decode()
        frames = method + ":41"
        result = summarize([("wait", ["jdk.SocketRead", "1", "9", "5", frames, "17", "750", "false"]),
                            ("wait", ["jdk.SocketWrite", "10", "20", "5", frames, "19", "-", "-"])])
        read, write = result["waits"]
        self.assertEqual((read["socket_bytes"], read["socket_timeout_ms"], read["end_of_stream"]), (17, 750, False))
        self.assertEqual((write["socket_bytes"], write["socket_timeout_ms"], write["end_of_stream"]), (19, None, None))

    def test_junit_display_name_is_exact_and_repeated_attempts_are_retained(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "junit.zip"
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("report.xml", '<testsuite><testcase classname="Report" name="run[1]" time="1"><flakyFailure type="Retry"/></testcase>'
                           '<testcase classname="Report" name="run[1]" time="2"><error type="Timeout"/></testcase>'
                           '<testcase classname="Other" name="run[1]"/></testsuite>')
            self.assertEqual(junit_cases(path, "Report", "run"), [])
            matches = junit_cases(path, "Report", "run[1]")
            self.assertEqual([(r["outcome"], r["exception_type"]) for r in matches], [("passed", None), ("error", "Timeout")])
            self.assertEqual(matches[0]["retry_elements"], [{"element":"flakyFailure", "exception_type":"Retry"}])

    def test_wrong_jar_or_changed_recording_is_rejected_before_the_reader_starts(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            phase = folder / "sample/block"
            recording = phase / "jvm/jfr/vm.jfr"
            recording.parent.mkdir(parents=True)
            def put(file, data):
                file.write_bytes(data)
                return hashlib.sha256(data).hexdigest()
            agent = put(folder / "agent.jar", b"candidate")
            manifest = put(folder / "apps.toml", b'[[app]]\nname="sample"\nref="ref"\n')
            recorded = put(recording, b"saved JFR")
            def seal(jar):
                summary = put(phase / "summary.json", json.dumps({
                    "app":"sample", "arm":"block", "identity":{"sha256":jar}}).encode())
                files = put(phase / "files.json", json.dumps({"summary.json":summary, "jvm/jfr/vm.jfr":recorded}).encode())
                (folder / "run.json").write_text(json.dumps({"schema":1, "agent_sha256":agent, "apps_sha256":manifest,
                    "selected_apps":["sample"], "selected_arms":["block"], "phases":{"sample/block":{"files_sha256":files}}}))
            with patch("method_waits.subprocess.run") as reader:
                seal("another")
                with self.assertRaisesRegex(ValueError, "agent identity"):
                    analyze(folder, "sample", "block", "Report", "run", "run", "java")
                seal(agent)
                recording.write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                    analyze(folder, "sample", "block", "Report", "run", "run", "java")
                reader.assert_not_called()
