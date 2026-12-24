#!/usr/bin/env python3
"""Resolve every JDK and agent class, method and field the agent JAR names, on the JDK it runs on.

The agent is written for a new Java and its bytecode is lowered at build time, so one JAR runs on Java 8 and every
later Java. Lowering rewrites the calls it has a stand-in for and leaves the others alone without a word: a call of a
method Java 8 does not have would fail only when a hook first reaches it. This probe finds it at once. It reads every
class file of the JAR that loads on the running JDK (the platform package's implementation for the other JDK range is
left out, as the agent leaves it out) and looks up, by reflection and without initialising anything, each class the
file names under java, javax, jdk, sun, com.sun and io.ohmyrasp, and each method and field with its exact descriptor.

absent.toml lists the few names that are meant to be absent on some JDKs, each with the reason and the code that
guards the use. A listed name that resolves on a JDK it is listed for fails the probe too, so the list cannot rot.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
import agent_track  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    major = agent_track.java_major()
    absent = [row["name"] for row in tomllib.loads((HERE / "absent.toml").read_text()).get("absent", ())
              if row.get("from", 0) <= major <= row.get("to", 10 ** 6)]
    with tempfile.TemporaryDirectory(prefix="linkage-") as tmp:
        subprocess.run(["javac", "-nowarn", "-cp", str(agent), "-d", tmp, str(HERE / "LinkageCheck.java")], check=True)
        run = subprocess.run(["java", f"-Dlinkage.feature={major}", "-cp", f"{agent}{':' if sys.platform != 'win32' else ';'}{tmp}",
                              "LinkageCheck", str(agent), *absent], capture_output=True, text=True, timeout=300)
    print(run.stdout, end="")
    if run.returncode:
        raise SystemExit(run.stderr + f"the agent JAR names what Java {major} does not have (see MISSING above), "
                         "or absent.toml lists what it has (STALE)")


if __name__ == "__main__":
    main()
