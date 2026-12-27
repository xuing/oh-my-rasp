#!/usr/bin/env python3
"""Resolve what the agent JAR names in the JDK, and verify the classes of the platform it rewrites, on the JDK it runs on.

The agent is written for a new Java and its bytecode is lowered at build time, so one JAR runs on Java 8 and every
later Java. Lowering rewrites the calls it has a stand-in for and leaves the others alone without a word: a call of a
method Java 8 does not have would fail only when a hook first reaches it. This probe finds it at once. It reads every
class file of the JAR that loads on the running JDK (the platform package's implementation for the other JDK range is
left out, as the agent leaves it out) and looks up, by reflection and without initialising anything, each class the
file names under java, javax, jdk, sun, com.sun and io.ohmyrasp, and each method and field with its exact descriptor.

absent.toml lists the few names that are meant to be absent on some JDKs, each with the reason and the code that
guards the use. A listed name that resolves on a JDK it is listed for fails the probe too, so the list cannot rot.

Then the classes of the platform that the hook tables name. The JVM does not verify them, so a wrong method that the
agent writes into one says nothing until the JVM crashes. The agent starts in four JVMs: with the classes there before it
or not, and with the JVM's own verification off, as in production, or on. RewrittenClasses.java writes down what it made
of each class, and VerifyRewritten.java verifies that. Both ways of verifying are needed. Where verification is off, Java
8 to 17 hand classes to the agent without the frames of the verifier, and what the agent makes of those has no other
check. Where it is on, the JVM also checks the frames, which VerifyRewritten.java does not read.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
import agent_jvm  # noqa: E402


def resolve_names(agent: Path, classes: Path, major: int):
    absent = [row["name"] for row in tomllib.loads((HERE / "absent.toml").read_text()).get("absent", ())
              if row.get("from", 0) <= major <= row.get("to", 10 ** 6)]
    run = subprocess.run(["java", f"-Dlinkage.feature={major}", "-cp", os.pathsep.join((str(agent), str(classes))),
                          "LinkageCheck", str(agent), *absent], capture_output=True, text=True, timeout=300)
    print(run.stdout, end="", flush=True)
    if run.returncode:
        raise SystemExit(run.stderr + f"the agent JAR names what Java {major} does not have (see MISSING above), "
                         "or absent.toml lists what it has (STALE)")


def verify_rewritten(agent: Path, asm: str, classes: Path, work: Path):
    tools = Path(shutil.which("java")).resolve().parent.parent / "lib" / "tools.jar"  # the compiler of JDK 8, which is a module later
    programs = os.pathsep.join((str(classes), *([str(tools)] if tools.is_file() else [])))
    names = work / "names.txt"
    subprocess.run(["java", "-cp", os.pathsep.join((programs, str(agent))), "RewrittenClasses", str(names)], check=True, timeout=120)
    (work / "manifest").write_text("Premain-Class: RewrittenClasses\nCan-Retransform-Classes: true\n")
    second = work / "second.jar"
    subprocess.run(["jar", "cfm", str(second), str(work / "manifest"), "-C", str(classes), "."], check=True)

    def collect(way: tuple[str, bool, bool]) -> str:
        name, there_before, verified = way
        run = subprocess.run(["java", *(["-Xverify:all"] if verified else []), *([f"-javaagent:{second}=before={names}"] if there_before else []),
                              f"-javaagent:{agent}", f"-javaagent:{second}=after={names}={work / name}",
                              "-Dohmyrasp.standalone=true", "-Dohmyrasp.control=none", "-Dohmyrasp.log=none", "-Dohmyrasp.debug=true",
                              "-cp", programs, "-version"], capture_output=True, text=True, timeout=300, cwd=work)
        return f"WRONG the JVM did not start ({name}), exit {run.returncode}\n{run.stdout}{run.stderr}" if run.returncode else ""

    ways = [("there before", True, False), ("loaded later", False, False),
            ("there before and JVM verifies", True, True), ("loaded later and JVM verifies", False, True)]
    with ThreadPoolExecutor() as pool:
        failures = list(pool.map(collect, ways))
    # A JVM that needs a wrong class to start does not start. The others still tell which classes are wrong.
    print("".join(failures), end="", flush=True)
    started = [str(work / way[0]) for way, failure in zip(ways, failures) if not failure]
    verified = started and subprocess.run(["java", "-cp", os.pathsep.join((programs, asm)), "VerifyRewritten", str(names), *started], timeout=300)
    if any(failures) or verified.returncode:
        raise SystemExit("what the agent makes of the classes of the platform did not verify (see WRONG above). A JVM in production does not "
                         "say so and may crash. When the JVM refuses a class of which no method is listed, its frames are wrong")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--asm", type=Path, required=True, help="directory with asm-analysis and what it needs (:stageLinkageProbe)")
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    asm = str(args.asm.resolve(strict=True) / "*")
    with tempfile.TemporaryDirectory(prefix="linkage-") as tmp:
        classes = Path(tmp) / "classes"
        classes.mkdir()
        subprocess.run(["javac", "-nowarn", "-cp", os.pathsep.join((str(agent), asm)), "-d", str(classes),
                        *map(str, sorted(HERE.glob("*.java")))], check=True)
        resolve_names(agent, classes, agent_jvm.java_major())
        verify_rewritten(agent, asm, classes, Path(tmp))


if __name__ == "__main__":
    main()
