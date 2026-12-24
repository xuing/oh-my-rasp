#!/usr/bin/env python3
"""Check class-definition origin policy and local RMI resolution with the packaged agent."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlsplit

COMMON = Path(__file__).resolve().parent.parent / "common"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    jar = parser.parse_args().agent.resolve(strict=True)
    rule = "classloader_remote"
    src = Path(__file__).parent
    with tempfile.TemporaryDirectory(prefix="rmi-codebase-") as tmp:
        subprocess.run(["javac", "-d", tmp, COMMON / "HttpTransportCheck.java", src / "ClassDefinitionCheck.java", src / "RmiCodebaseCheck.java"], check=True)
        for mode in ("block", "monitor"):
            log = Path(tmp) / f"{mode}.jsonl"
            run = subprocess.run(["java", "-Xverify:all", f"-javaagent:{jar}", "-Dohmyrasp.standalone=true",
                                  "-Dohmyrasp.control=none", f"-Dohmyrasp.mode={mode}", "-Dohmyrasp.log.sync=true",
                                  f"-Dohmyrasp.log={log}", "-cp", tmp, "RmiCodebaseCheck", mode],
                                 capture_output=True, text=True, timeout=45)
            if run.returncode:
                raise SystemExit(run.stdout + run.stderr)
            events = [e for line in log.read_text().splitlines() if (e := json.loads(line)).get("algorithm")]
            transport = [e for e in events if e["algorithm"] != rule]
            if not transport or any("ssrf" not in e["algorithm"] or "/selected.jar" not in e["details"].get("url", "")
                                    or not e["details"].get("decision_basis", "").startswith("http_")
                                    or (e["action"] == "block") != (mode == "block") for e in transport):
                raise SystemExit(f"wrong archive HTTP decisions in {mode}: {transport}")
            observed = []
            for event in (e for e in events if e["algorithm"] == rule):
                if (event["action"] == "block") != (mode == "block"):
                    raise SystemExit(f"wrong policy decision in {mode}: {event}")
                details = event["details"]
                if details.get("decision_basis") != "url_class_definition":
                    raise SystemExit(f"wrong operation in {mode}: {event}")
                observed.append(urlsplit(details["url"]).path)
            if sorted(observed) != sorted(["/reports/fixture/reports/Weekly.class", "/report.jar", "/reports/weekly.txt"]):
                raise SystemExit(f"unexpected class origins in {mode}: {observed}")


if __name__ == "__main__":
    main()
