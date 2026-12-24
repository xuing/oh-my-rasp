#!/usr/bin/env python3
"""Check host write decisions against ZIP members and descriptor-relative Linux opens."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import sys

COMMON = Path(__file__).resolve().parent.parent / "common"
sys.path.insert(0, str(COMMON))
import agent_jvm  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    jar = parser.parse_args().agent.resolve(strict=True)
    source = Path(__file__).parent
    with tempfile.TemporaryDirectory(prefix="write-namespace-") as tmp:
        subprocess.run(["javac", "-d", tmp, COMMON / "HttpTransportCheck.java", source / "WriteNamespaceCheck.java"], check=True)
        for mode in ("block", "monitor"):
            log = Path(tmp) / f"{mode}.jsonl"
            log.touch()
            run = subprocess.run(["java", "-Xverify:all", f"-javaagent:{jar}", "-Dohmyrasp.standalone=true",
                                  f"-Dohmyrasp.mode={mode}", "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={log}",
                                  "-cp", tmp, "WriteNamespaceCheck", mode], text=True, capture_output=True, timeout=45)
            if run.returncode:
                raise SystemExit(run.stdout + run.stderr)
            validate(run.stdout, log.read_bytes(), mode)


def validate(stdout, log, mode):
    host_write, copied = ("writeFile_script", None), ("writeFile_script", "deployment_artifact")
    channel = ("archive_traversal", "archive_channel_open")
    # The finding each row expects, as its rule and decision basis (None when the row does not check the basis).
    expected = {"zip-bytes": None, "zip-copy": None, "virtual-member": None, "old-directory": None,
                "host-bytes": host_write, "host-replace": host_write, "host-channel": channel,
                "bound-directory": ("archive_traversal", "archive_descriptor_open"),
                "plain-copy": None, "self-copy": None, "equal-path-copy": None, "zip-path-copy": None,
                "request-copy": copied, "background-copy": copied,
                "missing-lookup": None, "closed-reader": None, "closed-during-nested-request": None, "resolved-lookup": channel,
                "host-generated-bytes": ("writeFile_generated_script", None),
                "zip-generated-bytes": None, "zip-generated-lines": None}
    if agent_jvm.java_major() >= 11:  # written with Files.writeString, which is Java 11
        expected["zip-generated-text"] = None
    action = "block" if mode == "block" else "log"
    def detections(data):
        return [e for line in data.splitlines() if (e := json.loads(line)).get("kind") == "detection"]
    total = 0
    for line in stdout.splitlines():
        if not line.startswith("row,"):
            continue
        _, case, denied, start, end = line.split(",")
        finding = expected.pop(case)
        events = detections(log[int(start):int(end)])
        total += len(events)
        selected = "log" if case == "background-copy" else action
        if ((denied == "true") != (finding is not None and selected == "block") or
                bool(events) != bool(finding) or any(e["algorithm"] != finding[0] or e["action"] != selected for e in events)):
            raise SystemExit(f"incorrect {mode} decisions for {case}")
        if finding and finding[1] and (len(events) != 1 or events[0]["details"].get("decision_basis") != finding[1]):
            raise SystemExit(f"incorrect write-open evidence for {case}")
        if case in ("request-copy", "background-copy") and events[0]["details"].get("file_operation") != "Files.copy":
            raise SystemExit(f"missing operation for {case}")
    if expected or len(detections(log)) != total:
        raise SystemExit(f"incomplete receipts or detections outside the tested calls in {mode}")


if __name__ == "__main__":
    main()
