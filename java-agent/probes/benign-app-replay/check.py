"""Replay realistic benign multi-endpoint application traffic under packaged agents in BLOCK mode.

Verifies zero false positives, zero application errors, and bounded overhead on both javax.servlet
and jakarta.servlet across all JDK lines and the universal agent JAR.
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
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    source = Path(__file__).with_name("BenignAppReplay.java")

    for namespace in APIS:
        with tempfile.TemporaryDirectory() as work:
            api = api_jar(namespace, Path(work), args.api_dir)
            cp = os.pathsep.join(map(str, (work, api)))
            fixture = Path(work) / source.name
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

            # 2. Live agent run in strict BLOCK mode with synchronous event logging.
            log = Path(work) / "block.jsonl"
            agent_proc = subprocess.run(
                [
                    "java",
                    "-Xverify:all",
                    f"-javaagent:{agent}",
                    "-Dohmyrasp.control=none",
                    "-Dohmyrasp.standalone=true",
                    "-Dohmyrasp.mode=block",
                    f"-Dohmyrasp.log={log}",
                    "-Dohmyrasp.log.sync=true",
                    "-cp",
                    cp,
                    "BenignAppReplay",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            agent_summary = parse_summary(agent_proc.stdout)

            if agent_summary.get("app_errors") != 0:
                raise SystemExit(f"{namespace}: benign replay reported app errors: {agent_summary}")
            if agent_summary.get("operations", 0) < 60:
                raise SystemExit(f"{namespace}: expected >= 60 benign operations, got {agent_summary}")

            detections = []
            if log.is_file():
                for line in log.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    event = json.loads(line)
                    if event.get("algorithm"):
                        detections.append(event)
            if detections:
                raise SystemExit(
                    f"{namespace}: benign replay triggered {len(detections)} false positive(s): {detections}"
                )

            budget_ms = max(base_summary["elapsed_ms"] * 10 + 5000, 20000)
            if agent_summary["elapsed_ms"] > budget_ms:
                raise SystemExit(
                    f"{namespace}: benign replay exceeded overhead budget "
                    f"({agent_summary['elapsed_ms']}ms > {budget_ms}ms; baseline={base_summary['elapsed_ms']}ms)"
                )
            print(
                f"benign-app-replay ({namespace}): {agent_summary['operations']} ops, "
                f"0 FP, 0 app errors, agent={agent_summary['elapsed_ms']}ms (base={base_summary['elapsed_ms']}ms)"
            )


if __name__ == "__main__":
    main()
