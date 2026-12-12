"""Compare application callbacks during ordinary compilation when its detector is inactive."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def compile_report(work, arm, flags, *args):
    output = work / arm
    output.mkdir()
    process = subprocess.run(["java", "-Xverify:all", *flags, "-cp", str(work), "ReportCompiler", str(output), *args],
                             check=True, text=True, stdout=subprocess.PIPE, timeout=60)
    observations = [line for line in process.stdout.splitlines() if line.startswith("Report compiler calls ")]
    if len(observations) != 1:
        raise ValueError(f"{arm}: missing compiler observation")
    counts = tuple(map(int, observations[0].split()[-2:]))
    if len(counts) != 2 or min(counts) < 1:
        raise ValueError(f"{arm}: no source read or iteration")
    return counts, (output / "MonthlyReport.class").read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    agent = parser.parse_args().agent.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        subprocess.run(["javac", "-proc:none", "-d", tmp, str(Path(__file__).with_name("ReportCompiler.java")),
                        str(Path(__file__).with_name("OtherReportCompiler.java"))],
                       check=True)
        baseline, baseline_product = compile_report(work, "baseline", [])
        # Cover the canonical managed switch and a historical alias accepted by the shared registry.
        for rule in ("java_compile_runtime", "java8_java_compile_runtime_execution"):
            control, events = work / "control.json", work / (rule + ".jsonl")
            control.write_text(json.dumps({"mode": "block", "algorithms": {rule: False}, "revision": 7}))
            control.chmod(0o600)
            observed, product = compile_report(work, rule, [
                f"-javaagent:{agent}", "-Dohmyrasp.standalone=false", "-Dohmyrasp.mode=block", f"-Dohmyrasp.control={control}",
                "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={events}"])
            starts = [e for e in map(json.loads, events.read_text().splitlines())
                      if e.get("event", "").endswith("-agent-start")]
            if len(starts) != 1 or starts[0].get("startup_mode") != "block":
                raise AssertionError(f"{rule}: missing managed agent startup in block mode")
            if product != baseline_product or observed != baseline:
                raise AssertionError(f"{rule}: compiler callbacks {observed}, baseline {baseline}, "
                                     f"byte-identical output {product == baseline_product}")
            print(f"{rule}: callbacks {observed} and class output match the baseline")

        events = work / "active.jsonl"
        control.write_text(json.dumps({"mode": "monitor", "algorithms": {"java_compile_runtime": True}}))
        compile_report(work, "active", [
            f"-javaagent:{agent}", "-Dohmyrasp.standalone=false", "-Dohmyrasp.mode=monitor",
            f"-Dohmyrasp.control={control}", "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={events}"], "version")
        rows = [e for e in map(json.loads, events.read_text().splitlines())
                if e.get("algorithm") in {"java_compile_runtime", "java8_java_compile_runtime_execution",
                                          "java11_java_compile_runtime_execution", "java17_java_compile_runtime_execution"}]
        if not rows or any(e.get("action") != "log" for e in rows):
            raise AssertionError("Missing active compilation detector observation")
        print("Enabled compiler detector observed the compiled version checker")

        enabled = ["-javaagent:" + str(agent), "-Dohmyrasp.standalone=true", "-Dohmyrasp.mode=block",
                   "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={work / 'stream.jsonl'}"]
        original, expected_class = compile_report(work, "baseline-stream", [], "single", "revision")
        measured, measured_class = compile_report(work, "protected-stream", enabled, "single", "revision")
        if original[1] != 1 or measured != original or measured_class != expected_class:
            raise AssertionError(f"Single-pass reports differed: baseline {original}, block {measured}")

        # The task was submitted outside HTTP, even though the submitting thread later starts an unrelated request.
        compile_report(work, "later-request", enabled, "version", "later-request")
        later = [json.loads(line) for line in (work / "stream.jsonl").read_text().splitlines()]
        actions = [e["action"] for e in later if "java_compile" in e.get("algorithm", "")]
        if actions != ["log"]:
            raise AssertionError(f"Background compilation on a request thread produced {actions}")

        for scenario, expected_reads in (("unused", 0), ("failed-read", 1)):
            for arm, flags in (("baseline", []), ("protected", enabled)):
                dest = work / (arm + "-" + scenario)
                dest.mkdir()
                result = subprocess.run(["java", "-Xverify:all", *flags, "-cp", tmp, "ReportCompiler", str(dest), scenario],
                                        check=True, capture_output=True, text=True, timeout=60)
                if (f"Report task source reads {expected_reads}" not in result.stdout
                        or (dest / "MonthlyReport.class").exists()):
                    raise AssertionError(f"{arm} {scenario} changed the compiler outcome")

        submitted, submitted_class = compile_report(work, "request-revision", enabled, "single", "revision", "from-request")
        if submitted != original or submitted_class != expected_class:
            raise AssertionError(f"Report submitted within HTTP differed: baseline {original}, protected {submitted}")
        carried = work / "carried-denial"
        carried.mkdir()
        reply = subprocess.run(["java", "-Xverify:all", *enabled, "-cp", tmp, "ReportCompiler", str(carried),
                                "version", "expect-denial", "after-request", "worker-request"], check=True, capture_output=True, text=True, timeout=60)
        if ("Submitted before dispatch exit" not in reply.stdout or "Report compilation denied" not in reply.stdout
                or (carried / "MonthlyReport.class").exists()):
            raise AssertionError("Submission lost its originating request after dispatch exit")

        carried_events = [e for e in map(json.loads, (work / "stream.jsonl").read_text().splitlines())
                          if "java_compile" in e.get("algorithm", "") and e.get("action") == "block"]
        if len(carried_events) != 1 or "/inventory/unrelated" in json.dumps(carried_events):
            raise AssertionError("A detached compilation used the worker's request")
        if starts[0].get("agent_line") == "java21" and carried_events[0]["request"]["uri"] != "/billing/compile":
            raise AssertionError("A detached compilation lost the original primary request route")

        denied = work / "denied"
        denied.mkdir()
        reply = subprocess.run(["java", "-Xverify:all", *enabled, "-cp", tmp, "ReportCompiler", str(denied),
                                "single", "version", "expect-denial"], check=True, capture_output=True, text=True, timeout=60)
        events = [json.loads(s) for s in (work / "stream.jsonl").read_text().splitlines()]
        if ("Report compilation denied" not in reply.stdout or (denied / "MonthlyReport.class").exists()
                or not any((e.get("algorithm") == "java_compile_runtime" or e.get("algorithm", "").endswith("java_compile_runtime_execution"))
                           and e.get("action") == "block" for e in events)):
            raise AssertionError("Missing request-scoped compilation denial")
        print("Single-pass report compiled identically; request-scoped policy stopped the version checker")

        provider_log = work / "provider.jsonl"
        subprocess.run(["java", "-Xverify:all", f"-javaagent:{agent}", "-Dohmyrasp.standalone=true",
                        "-Dohmyrasp.mode=monitor", "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={provider_log}",
                        "-cp", tmp, "OtherReportCompiler"], check=True, timeout=60)
        provider_rows = [e for e in map(json.loads, provider_log.read_text().splitlines())
                         if "java_compile" in e.get("algorithm", "")]
        primary = starts[0].get("agent_line") == "java21"
        if [row.get("action") for row in provider_rows] != (["log"] if primary else []):
            raise AssertionError("Independent JavaCompiler provider coverage changed")
        print("Independent provider received its original arguments and retained its expected decision")



if __name__ == "__main__":
    main()
