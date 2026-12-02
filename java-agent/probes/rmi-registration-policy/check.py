"""Verify that ordinary remote registrations succeed by default and follow an explicitly selected policy."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    jar = parser.parse_args().agent.resolve(strict=True)
    fixture = Path(__file__).resolve().parent.parent / "rule-cases/RegistryReports.java"
    rule = "deserialization_rmi_registry_bind"
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        subprocess.run(["javac", "-d", tmp, str(fixture)], check=True)
        for label, mode, selector, action, expected in [
            ("default", "block", None, None, []), ("wildcard", "block", "", "block", []),
            ("selected-log", "block", rule, "log", ["log"]),
            ("selected-block", "block", rule, "block", ["block"]),
            ("monitor", "monitor", rule, "block", ["monitor"]),
        ]:
            control = {"mode": mode}
            if selector is not None:
                control["policy"] = json.dumps({"status":"active","rules":[
                    {"id":"registry-policy","hook":"deserialization","algorithm":selector,"action":action}]})
            path, log = work / "control.json", work / f"{label}.jsonl"
            path.write_text(json.dumps(control))
            subprocess.run(["java", "-Xverify:all", f"-javaagent:{jar}", "-Dohmyrasp.standalone=false",
                            f"-Dohmyrasp.control={path}", "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={log}",
                            "-cp", tmp, "RegistryReports", "deny" if expected == ["block"] else "allow"],
                           check=True, timeout=45)
            events = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
            decisions = [(e.get("algorithm"), e.get("action"), e["details"].get("operation"))
                         for e in events if e.get("algorithm")]
            if decisions != [(rule, value, op) for value in expected for op in ("bind", "rebind")]:
                raise AssertionError(f"{label}: {decisions}")
            print(f"{label}: correct registry contents and receipts")

        subprocess.run(["java", "-cp", tmp, "RegistryReports", "schema-allow"], check=True, timeout=45)
        for mode, action in [("block", "block"), ("monitor", "log")]:
            log = work / f"schema-{mode}.jsonl"
            subprocess.run(["java", "-Xverify:all", f"-javaagent:{jar}", "-Dohmyrasp.standalone=true",
                            f"-Dohmyrasp.mode={mode}", "-Dohmyrasp.control=none", "-Dohmyrasp.log.sync=true",
                            f"-Dohmyrasp.log={log}", "-cp", tmp, "RegistryReports",
                            "schema-deny" if mode == "block" else "schema-allow"], check=True, timeout=45)
            events = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
            receipts = [(e["algorithm"], e["action"], e["details"].get("class"))
                        for e in events if e.get("algorithm")]
            if receipts != [("deserialization_rmi_transport", action, "java.lang.ClassLoader")]:
                raise AssertionError(receipts)
            print(f"schema descriptor: {mode} receiver count and transport receipt verified")


if __name__ == "__main__":
    main()
