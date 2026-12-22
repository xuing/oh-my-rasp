#!/usr/bin/env python3
"""Check the JDK naming router with in-process default and URL providers."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import tempfile
import sys

COMMON = Path(__file__).resolve().parent.parent / "common"
sys.path.insert(0, str(COMMON))
import agent_track  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    agent = parser.parse_args().agent.resolve(strict=True)
    src = Path(__file__).parent
    track = agent_track.track(agent) or "main"
    version = subprocess.run(["javac", "-version"], capture_output=True, text=True, check=True)
    exports = [] if "javac 1.8" in version.stdout + version.stderr else [
        "--add-exports", "java.naming/com.sun.jndi.toolkit.url=ALL-UNNAMED"]
    with tempfile.TemporaryDirectory(prefix="jndi-route-") as tmp:
        subprocess.run(["javac", *exports, "-d", tmp, COMMON / "HttpTransportCheck.java",
                        src / "JndiRouteCheck.java", src / "JaasDirectoryCheck.java", src / "jndi/ldapURLContextFactory.java"], check=True)
        control = Path(tmp) / "control.json"
        control.write_text(json.dumps({"mode": "block", "revision": 1, "algorithms": {"jndi_disable_all": True}}))
        control.chmod(0o600)
        for mode, explicit in (("block", False), ("monitor", False), ("block", True)):
            log = Path(tmp) / f"{mode}-{explicit}.jsonl"
            run = subprocess.run(["java", *exports, "-Xverify:all", f"-javaagent:{agent}",
                                  f"-Dohmyrasp.standalone={str(not explicit).lower()}",
                                  f"-Dohmyrasp.control={control if explicit else 'none'}",
                                  f"-Dohmyrasp.mode={mode}", "-Dohmyrasp.log.sync=true",
                                  f"-Dohmyrasp.log={log}", "-cp", tmp, "JndiRouteCheck", track, mode],
                                 capture_output=True, text=True, timeout=45)
            if run.returncode:
                raise SystemExit(run.stdout + run.stderr)
            events = [r for l in log.read_text().splitlines() if (r := json.loads(l)).get("kind") == "detection"
                      or r.get("event") == "ohmyrasp-detection"]
            rule = "jndi_disable_all" if track == "main" else f"java{track}_jndi_remote_lookup"
            login_rule = "jndi_jaas_config" if track == "main" else f"java{track}_jaas_jndi_remote_provider"
            observed = Counter((e["algorithm"], e["details"].get("operation", e["hook"]),
                                e["details"].get("decision_basis")) for e in events)
            if any(e["details"].get("requestControlled") == "true" for e in events):
                raise SystemExit("shared report name was treated as control over the directory URL")
            expected = {(rule, "InitialContext.lookup", "url_scheme_selection"): 3,
                        (rule, "InitialContext.lookupLink", "url_scheme_selection"): 1,
                        (rule, "URLContext.lookup", "provider_root_lookup"): 1,
                        (login_rule, "JndiLoginModule.lookup", "url_scheme_selection"): 1}
            if track == "main" and mode == "block":
                expected[(rule, "InitialContext.lookup", "url_scheme_selection")] += 1
            connector = [e for e in events if e["details"].get("decision_basis") == "jmx_connector_lookup"]
            if explicit:
                expected[(rule, "InitialContext.lookup", "jmx_connector_lookup")] = 1
            if len(connector) != int(explicit) or any(e["action"] != "log" for e in connector):
                raise SystemExit(f"unexpected loopback JMX lookup in {mode}, explicit={explicit}: {dict(observed)}")
            rest = [e for e in events if e["details"].get("decision_basis") != "jmx_connector_lookup"]
            if observed != expected or any((e["action"] == "block") != (mode == "block") for e in rest):
                raise SystemExit(f"unexpected JNDI decisions in {mode}: {dict(observed)}")


if __name__ == "__main__":
    main()
