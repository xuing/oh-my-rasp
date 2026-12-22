"""Verify WebFlux request attribution and cleanup with interleaved real HTTP requests."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("agent", type=Path)
    p.add_argument("--libs", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="webflux-") as directory:
        work = Path(directory)
        cp = os.pathsep.join([directory, str(args.libs.resolve() / "*")])
        source = Path(__file__).with_name("ReactiveReports.java")
        subprocess.run(["javac", "-cp", cp, "-d", directory, str(source)], check=True)
        control = work / "control.json"
        rule = "report-reactive-attribution"
        control.write_text(json.dumps({"mode": "block", "custom_rules": [{
            "id": rule, "hook": "command", "action": "log", "arg_contains": "reactive-report-marker",
            "when": [{"field": "request.param.label", "op": "equals", "value": "alpha"}]}]}))
        log = work / "events.jsonl"
        subprocess.run(["java", "-cp", cp, "ReactiveReports", "baseline"], check=True, timeout=60)
        subprocess.run(["java", "-Xverify:all", f"-javaagent:{args.agent.resolve()}", f"-Dohmyrasp.control={control}",
                        f"-Dohmyrasp.log={log}", "-Dohmyrasp.log.sync=true", "-cp", cp,
                        "ReactiveReports", "attributed"], check=True, timeout=60)
        events = [json.loads(line) for line in log.read_text().splitlines() if line]
        if "test-only-reactive-header" in log.read_text():
            raise AssertionError("authorization header in agent spool")
        detections = [e for e in events if e.get("algorithm")]
        if [(e["algorithm"], e["action"], e["request"]["uri"], e["request"].get("remote_addr"))
                for e in detections] != [(rule, "log", "/a", "127.0.0.1")]:
            raise AssertionError(detections)
        limited_log = work / "limited.jsonl"
        limited_cp = os.pathsep.join([directory, *(str(jar) for jar in args.libs.resolve().glob("*.jar")
                                                    if not jar.name.startswith("context-propagation-"))])
        subprocess.run(["java", "-Xverify:all", f"-javaagent:{args.agent.resolve()}", f"-Dohmyrasp.control={control}",
                        f"-Dohmyrasp.log={limited_log}", "-Dohmyrasp.log.sync=true", "-cp", limited_cp,
                        "ReactiveReports", "limited"], check=True, timeout=60)
        if any(json.loads(line).get("algorithm") for line in limited_log.read_text().splitlines() if line):
            raise AssertionError("unattributed traffic unexpectedly matched a request rule")
        print("isolated concurrent requests, retry, cancellation and subsequent worker tasks verified")


if __name__ == "__main__":
    main()
