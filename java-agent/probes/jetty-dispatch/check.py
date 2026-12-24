"""Check scoped Jetty servlet observations and explicit wrapper admission with the packaged agent."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--ee10", type=Path, required=True)
    parser.add_argument("--ee11", type=Path, required=True)
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    source = Path(__file__).with_name("DispatchView.java").read_text()
    for edition, libs in (("ee10", args.ee10), ("ee11", args.ee11)):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            test = root / "DispatchView.java"
            test.write_text(source.replace("org.eclipse.jetty.ee10.", "org.eclipse.jetty." + edition + "."))
            cp = os.pathsep.join((str(root), str(libs.resolve(strict=True) / "*")))
            subprocess.run(["javac", "-cp", cp, "-d", tmp, str(test)], check=True)
            for mode in ("baseline", "default", "wrapper", "attach"):
                case = root / mode
                case.mkdir(mode=0o700)
                rules = [{"id":"review_hold", "type":"declarative", "hook":"request", "action":"block",
                          "when":[{"field":"request.uri", "op":"equals", "value":"/reports/approval"}]}]
                control = case / "control.json"
                control.write_text(json.dumps({"mode":"block", "custom_rules":rules if mode == "wrapper" else []}))
                events = case / "events.jsonl"
                vm = []
                if mode != "baseline":
                    vm = ["-Xverify:all", "-Dohmyrasp.standalone=false", "-Dohmyrasp.mode=block",
                          "-Dohmyrasp.control=" + str(control), "-Dohmyrasp.log=" + str(events),
                          "-Dohmyrasp.log.sync=true"]
                    if mode == "attach":
                        vm.extend(["--add-modules=jdk.attach", "-Djdk.attach.allowAttachSelf=true",
                                   "-XX:+EnableDynamicAgentLoading"])
                    else:
                        vm.append("-javaagent:" + str(agent))
                print(f"{edition}: checking {mode}", flush=True)
                subprocess.run(["java", *vm, "-cp", cp, "DispatchView", mode, str(agent)], check=True, timeout=45)
                if mode != "baseline":
                    rows = [json.loads(line) for line in events.read_text().splitlines()]
                    starts = [r.get("startup_mode") for r in rows if r.get("event", "").endswith("-agent-start")]
                    blocks = [r.get("algorithm") for r in rows if r.get("action") == "block"]
                    if starts != ["block"] or blocks != (["review_hold"] if mode == "wrapper" else []):
                        raise SystemExit(f"{edition}/{mode}: unexpected starts or blocks: {starts}, {blocks}")
            print(f"{edition}: initial, include, forward, exceptional exit, async, error, concurrent requests and wrapper admission passed")


if __name__ == "__main__":
    main()
