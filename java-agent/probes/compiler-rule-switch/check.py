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
        subprocess.run(["javac", "-proc:none", "-d", tmp, str(Path(__file__).with_name("ReportCompiler.java"))],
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


if __name__ == "__main__":
    main()
