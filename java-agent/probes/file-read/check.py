#!/usr/bin/env python3
"""Check file-read, directory-list and delete decisions of the packaged agent."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import tempfile

COMMON = Path(__file__).resolve().parent.parent / "common"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--delete-only", action="store_true", help="Run only file removal and its policy controls")
    parser.add_argument("--rounds", type=int, default=1, help="Repetitions of each scenario")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    agent = args.agent.resolve(strict=True)
    src = Path(__file__).parent
    with tempfile.TemporaryDirectory(prefix="file-read-") as tmp:
        checks = ["FileReadCheck", "LinkedReadCheck", "DirectoryCheck", "DirectoryWalkCheck", "DeleteEntryCheck"]
        if args.delete_only:
            checks = ["DeleteEntryCheck"]
        programs = checks if args.delete_only else [*checks, "DirectoryPolicyCheck", "FileCallbackCheck"]
        subprocess.run(["javac", "-d", tmp, COMMON / "HttpTransportCheck.java", *(src / (c + ".java") for c in programs)], check=True)
        for name in checks:
            # carried: block mode with outside_request=log, the walk consumed on a thread that serves no request.
            modes = ("block", "monitor", "carried") if name == "DirectoryWalkCheck" else ("block", "monitor")
            for mode in modes:
                log = Path(tmp) / f"{name}-{mode}.jsonl"
                directory_check = name in ("DirectoryCheck", "DirectoryWalkCheck")
                rounds = args.rounds
                delete_check = name == "DeleteEntryCheck"
                fixture = Path(tmp) / f"reports-{mode}"
                scope = [f"-Dohmyrasp.file.delete_root={fixture}/tenant-reports"] if delete_check else []
                agent_mode = ["-Dohmyrasp.mode=block", "-Dohmyrasp.outside_request=log"] if mode == "carried" \
                    else [f"-Dohmyrasp.mode={mode}"]
                run = subprocess.run(["java", "-Xverify:all", *scope, f"-javaagent:{agent}", "-Dohmyrasp.standalone=true",
                                      *agent_mode, "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={log}",
                                      "-cp", tmp, name, mode, str(rounds), *([str(fixture)] if delete_check else [])], capture_output=True, text=True, timeout=45)
                if run.returncode:
                    raise SystemExit(run.stdout + run.stderr)
                rows = [json.loads(line) for line in log.read_text().splitlines()]
                events = [e for e in rows if e.get("kind") == "detection"]
                if name == "DeleteEntryCheck":
                    if (len(events) != 7 * rounds or any(e["algorithm"] != "deleteFile_userinput"
                            or e["details"].get("decision_basis") != "escaping_entry"
                            or (e["action"] == "block") != (mode == "block") for e in events)
                            or sum(e["details"].get("file_operation", e["hook"]) == "descriptor_relative_unlink" for e in events) != rounds):
                        raise SystemExit(f"unexpected host removal evidence in {mode}")
                    cases = [line.split(",")[1] for line in run.stdout.splitlines() if line.startswith("row,")]
                    if not cases or any(n != rounds for n in Counter(cases).values()):
                        raise SystemExit(f"incomplete removal checks in {mode}")
                    print(f"{mode}: {len(set(cases))} delete scenarios x {rounds} round(s)")
                    continue
                if directory_check:
                    walk = name == "DirectoryWalkCheck"
                    basis = "selected_directory_walk" if walk else "selected_directory"
                    if len(events) != rounds * (1 if walk else 5) or any(
                        e["algorithm"] != "directory_userinput" or e["details"]["path"] != "/etc"
                        or e["details"].get("decision_basis") != basis
                        or (e["action"] == "block") != (mode in ("block", "carried")) for e in events
                    ):
                        raise SystemExit(f"unexpected {name} decisions in {mode}")
                    if walk and any(e["request"]["uri"] != "/origin" for e in events):
                        raise SystemExit("deferred listing attributed to the consumer request")
                    continue
                paths = [e["details"]["path"] for e in events]
                template_count = int(name == "LinkedReadCheck")
                if (paths.count("/etc/hosts") != 4 * rounds or len(paths) != (4 + template_count) * rounds
                        or sum(p.endswith("/WEB-INF/weekly.txt") for p in paths) != template_count * rounds):
                    raise SystemExit(f"unexpected {name} destinations in {mode}")
                if any(e["algorithm"] != "readFile_userinput" or (e["action"] == "block") != (mode == "block") for e in events):
                    raise SystemExit(f"unexpected {name} decisions in {mode}")
                if name == "LinkedReadCheck" and any(e["details"].get("decision_basis") != "resolved_request_file"
                                                     for e in events):
                    raise SystemExit("linked read missing target evidence")

        log = Path(tmp) / "unscoped.jsonl"
        subprocess.run(["java", "-Xverify:all", f"-javaagent:{agent}", "-Dohmyrasp.standalone=true",
                        "-Dohmyrasp.mode=block", "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={log}",
                        "-cp", tmp, "DeleteEntryCheck", "unscoped"], check=True, timeout=45,
                       stdout=subprocess.DEVNULL)
        if log.exists() and any(json.loads(line).get("kind") == "detection" for line in log.read_text().splitlines()):
            raise SystemExit("unexpected finding without a deletion boundary")

        log = Path(tmp) / "delete-policy.jsonl"
        subprocess.run(["java", "-Xverify:all", f"-javaagent:{agent}", "-Dohmyrasp.standalone=true",
                        "-Dohmyrasp.mode=block", "-Dohmyrasp.force_block=true", "-Dohmyrasp.log.sync=true",
                        f"-Dohmyrasp.log={log}", "-cp", tmp, "DeleteEntryCheck", "policy"], check=True, timeout=45)
        events = [e for line in log.read_text().splitlines() if (e := json.loads(line)).get("kind") == "detection"]
        if [(e["algorithm"], e["action"], e["details"]["decision_basis"]) for e in events] != [
            ("deleteFile_userinput", "log", "requested_path_only")
        ]:
            raise SystemExit("unexpected managed delete decisions")

        if args.delete_only:
            return
        for mode in ("block", "monitor"):
            log = Path(tmp) / f"file-callback-{mode}.jsonl"
            subprocess.run(["java", "-Xverify:all", f"-javaagent:{agent}", "-Dohmyrasp.standalone=true",
                            "-Dohmyrasp.control=none", f"-Dohmyrasp.mode={mode}", "-Dohmyrasp.log.sync=true",
                            f"-Dohmyrasp.log={log}", "-cp", tmp, "FileCallbackCheck", mode], check=True, timeout=45)
            events = [e for line in log.read_text().splitlines() if (e := json.loads(line)).get("algorithm")]
            if [(e["algorithm"], e["action"] == "block") for e in events] != [
                (rule, mode == "block") for rule in ("readFile_userinput_http", "readFile_userinput_unwanted")]:
                raise SystemExit(f"unexpected file callback decisions in {mode}: {events}")
        log = Path(tmp) / "directory-policy.jsonl"
        subprocess.run(["java", "-Xverify:all", f"-javaagent:{agent}", "-Dohmyrasp.standalone=true",
                        "-Dohmyrasp.mode=block", "-Dohmyrasp.force_block=true", "-Dohmyrasp.log.sync=true",
                        f"-Dohmyrasp.log={log}", "-cp", tmp, "DirectoryPolicyCheck"], check=True, timeout=45)
        events = [e for line in log.read_text().splitlines() if (e := json.loads(line)).get("kind") == "detection"]
        if [(e["algorithm"], e["action"]) for e in events] != [
            ("directory_unwanted", "log"), ("directory_userinput", "log"), ("directory_reflect", "block")
        ]:
            raise SystemExit("unexpected managed directory decisions")


if __name__ == "__main__":
    main()
