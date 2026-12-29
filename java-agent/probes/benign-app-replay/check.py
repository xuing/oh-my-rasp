"""Replay realistic benign multi-endpoint application traffic under the packaged agent in BLOCK mode.

Verifies zero false positives, zero application errors, and bounded overhead on both javax.servlet
and jakarta.servlet.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

COMMON = Path(__file__).resolve().parent.parent / "common"
sys.path.insert(0, str(COMMON))
from servlet_fixture import APIS, api_jar  # noqa: E402


def parse_summary(stdout: str) -> dict:
    for line in stdout.splitlines():
        if line.startswith("BENIGN_REPLAY_SUMMARY "):
            return json.loads(line[len("BENIGN_REPLAY_SUMMARY "):])
    raise SystemExit(f"missing BENIGN_REPLAY_SUMMARY in output:\n{stdout}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--api-dir", type=Path, required=True)
    parser.add_argument("--jdbc-dir", type=Path, required=True)
    args = parser.parse_args()
    jdbc, = args.jdbc_dir.glob("h2-*.jar")
    agent = args.agent.resolve(strict=True)
    source = Path(__file__).with_name("BenignAppReplay.java")

    for namespace in APIS:
        with tempfile.TemporaryDirectory() as work:
            api = api_jar(namespace, Path(work), args.api_dir)
            cp = os.pathsep.join(map(str, (work, api, jdbc.resolve())))
            fixture = Path(work) / source.name
            (Path(work) / "reports.sql").write_bytes(source.with_name("reports.sql").read_bytes())
            fixture.write_text(
                source.read_text(encoding="utf-8").replace(
                    "import javax.servlet", f"import {namespace}.servlet"
                ),
                encoding="utf-8",
            )
            subprocess.run(["javac", "-cp", cp, "-d", work, str(fixture)], check=True)

            # 1. Baseline run without agent to anchor latency budget.
            base_proc = subprocess.run(
                ["java", "-cp", cp, "BenignAppReplay"],
                check=True,
                capture_output=True,
                text=True,
            )
            base_summary = parse_summary(base_proc.stdout)

            if base_summary["app_errors"] or base_summary["operations"] < 75:
                raise SystemExit(f"invalid baseline: {base_summary}")
            control = Path(work) / "control.json"
            for action in ("log", "block"):
                marker = "benign_replay_marker"
                notes = "benign_note_request"
                control.write_text('{"mode":"block"}')
                pending = control.with_suffix(".pending")
                # Both saves must run inside an observed request. Successful JDBC alone cannot prove this.
                pending.write_text(json.dumps({"mode": "block", "custom_rules": [{
                    "id": notes, "hook": "request", "action": "log",
                    "when": [{"field": "request.uri", "op": "equals", "value": "/reports/notes"}]
                }, {
                    "id": marker, "hook": "request", "action": action,
                    "when": [{"field": "request.uri", "op": "equals", "value": "/reports/replay-marker"}]
                }]}))
                log = Path(work) / (action + ".jsonl")
                proc = subprocess.run([
                    "java", "-Xverify:all", f"-javaagent:{agent}", f"-Dohmyrasp.control={control}",
                    "-Dohmyrasp.standalone=false", "-Dohmyrasp.control.poll_ms=200", "-Dohmyrasp.mode=block", "-Dohmyrasp.block=true",
                    f"-Dohmyrasp.log={log}", "-Dohmyrasp.log.sync=true", "-cp", cp, "BenignAppReplay", action, str(pending), str(control)
                ], capture_output=True, text=True)
                if proc.returncode:
                    raise SystemExit(proc.stdout + proc.stderr)
                summary = parse_summary(proc.stdout)
                if summary["operations"] != base_summary["operations"] or summary["app_errors"]:
                    raise SystemExit(f"{namespace}: application outcome changed: {summary}")
                events = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
                decisions = [(e["algorithm"], e["action"]) for e in events if e.get("algorithm")]
                if decisions != [(notes, "log"), (notes, "log"), (marker, action)]:
                    raise SystemExit(f"{namespace}: unexpected detections: {decisions}; {proc.stderr}")
                if summary["elapsed_ms"] > max(base_summary["elapsed_ms"] * 10 + 5000, 20000):
                    raise SystemExit(f"{namespace}: elapsed time exceeded baseline budget: {summary}")
                print(f"benign-app-replay ({namespace}, {action}): {summary['operations']} ops, "
                      f"0 FP, 0 app errors, marker={action}, elapsed={summary['elapsed_ms']}ms")


if __name__ == "__main__":
    main()
