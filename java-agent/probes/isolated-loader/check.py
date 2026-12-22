#!/usr/bin/env python3
"""An instrumentable class in a loader that cannot see the agent must still link and run."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    jar = parser.parse_args().agent.resolve(strict=True)
    source = Path(__file__).parent
    with tempfile.TemporaryDirectory(prefix="isolated-loader-") as tmp:
        subprocess.run(["javac", "-d", tmp, source / "BaseXPath.java", source / "IsolatedLoaderCheck.java"], check=True)
        log = Path(tmp) / "events.jsonl"
        log.touch()
        run = subprocess.run(["java", "-Xverify:all", f"-javaagent:{jar}", "-Dohmyrasp.standalone=true",
                              "-Dohmyrasp.mode=block", "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={log}",
                              "-cp", tmp, "IsolatedLoaderCheck", str(Path(tmp) / "org/jaxen/BaseXPath.class")],
                             capture_output=True, text=True, timeout=45)
        if run.returncode or "both constructors ran" not in run.stdout:
            raise SystemExit(f"isolated loader check failed\n--- stdout\n{run.stdout}\n--- stderr\n{run.stderr}")
        if "NoClassDefFoundError" in run.stdout + run.stderr:
            raise SystemExit("the agent left an unresolvable direct hook reference")


if __name__ == "__main__":
    main()
