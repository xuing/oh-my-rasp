"""Verify servlet-entry enforcement and ordinary callback delivery with the packaged agent."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys

COMMON = Path(__file__).resolve().parent.parent / "common"
sys.path.insert(0, str(COMMON))
from servlet_fixture import APIS, api_jar  # noqa: E402


def check_deferred(work, cp, namespace, agent, mode):
    control = Path(work) / "reports.json"
    control.write_text(json.dumps({"mode": mode, "custom_rules": [{"id": "report_label", "hook": "request",
        "when": [{"field": "request.param.label", "op": "equals", "value": "sample"}], "action": "block"}]}))
    evidence = Path(work) / f"reports-{mode}.jsonl"
    # Explicit block mode suffices on its own. Monitor mode wins even with the legacy flag set.
    flags = ["-Dohmyrasp.block=true"] if mode == "monitor" else []
    subprocess.run(["java", "-Xverify:all", f"-javaagent:{agent}", f"-Dohmyrasp.control={control}",
                    f"-Dohmyrasp.mode={mode}", f"-Dohmyrasp.log={evidence}", "-Dohmyrasp.log.sync=true", *flags,
                    "-cp", cp, "DeferredServletCheck", mode], check=True, timeout=45)
    events = [json.loads(line) for line in evidence.read_text().splitlines()]
    actions = [e["action"] for e in events if e.get("algorithm") == "report_label"]
    expected = "block" if mode == "block" else "log"
    if actions != [expected] * 12:
        raise SystemExit(f"unexpected {namespace} {mode} declarative actions: {actions}")
    if not any(e.get("algorithm") == "request_default_credential" and e.get("action") == "log" for e in events):
        raise SystemExit(f"missing {namespace} credential advisory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--api-dir", type=Path, required=True)
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    source = Path(__file__).with_name("ServletAdmissionCheck.java")
    for namespace in APIS:
        with tempfile.TemporaryDirectory() as work:
            api = api_jar(namespace, Path(work), args.api_dir)
            cp = os.pathsep.join(map(str, (work, api, agent)))
            fixture = Path(work) / source.name
            fixture.write_text(source.read_text().replace("import javax.servlet", f"import {namespace}.servlet"))
            subprocess.run(["javac", "-cp", cp, "-d", work, fixture], check=True)
            deferred = Path(work) / "DeferredServletCheck.java"
            deferred.write_text(source.with_name(deferred.name).read_text().replace("import javax.servlet", f"import {namespace}.servlet"))
            subprocess.run(["javac", "-cp", cp, "-d", work, deferred], check=True)
            for mode in ("monitor", "block"):
                check_deferred(work, cp, namespace, agent, mode)
            for mode in ("block", "monitor"):
                log = Path(work) / f"{mode}.jsonl"
                subprocess.run(["java", "-Xverify:all", f"-javaagent:{agent}", "-Dohmyrasp.control=none",
                                "-Dohmyrasp.standalone=true", f"-Dohmyrasp.mode={mode}", f"-Dohmyrasp.log={log}",
                                "-Dohmyrasp.log.sync=true", "-cp", cp, "ServletAdmissionCheck", mode], check=True)
                events = [e for line in log.read_text().splitlines() if (e := json.loads(line)).get("algorithm")]
                response_events = events[:2]
                expected_rules = ["response_dataLeak", "xss_echo"]
                evidence = [{"kind": "Bank Card"}, {"decision_basis": "verbatim_request_markup"}]
                if ([(e["algorithm"], e["action"]) for e in response_events] != [(rule, mode) for rule in expected_rules]
                        or [e["details"] for e in response_events] != evidence
                        or any(any(e["request"].values()) for e in response_events)):
                    raise SystemExit(f"unexpected {namespace} {mode} response policy receipts")
                events = events[2:]
                markup = events[:2]
                if [(e["algorithm"], e["action"]) for e in markup] != [("xss_userinput", "log"), ("xss_userinput", mode)]:
                    raise SystemExit(f"unexpected {namespace} {mode} input policy receipts: {markup}")
                events = events[2:]
                expected = [(mode, "/reports")] * 3 + [("log", "/reports"), ("log", "/error"),
                            ("log", "/reports"), ("log", "/reports")]
                if ([(e["action"], e["request"]["uri"]) for e in events] != expected
                        or any(e["algorithm"] != "request_scanner" for e in events)):
                    raise SystemExit(f"unexpected {namespace} {mode} receipts: {events}")


if __name__ == "__main__":
    main()
