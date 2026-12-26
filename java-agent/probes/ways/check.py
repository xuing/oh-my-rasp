#!/usr/bin/env python3
"""Find the public methods of the JDK that reach the operating system without passing a hook of the agent.

Ways.java reads the class files of the JDK it runs on and goes back from the methods that open files, connect, start
programs and so on to everything that calls them. A hook of the agent stops it. What a program can still call is a way
around the agent. ways.toml says which methods are the end of a way, which hook counts for them, and which ways need none.

For a JDK that lines.toml does not know yet: check.py <agent.jar> --jdk <its directory>. When it says "Unsupported class file
major version", the ASM in the agent has to be updated first. Without that the agent has no hooks there either.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
import agent_jvm  # noqa: E402

ADVICE = """The agent and ways.toml do not fit this Java:
  WAY         a public method gets there without a hook. Give the agent a hook, as deep as the path or the address is known, or
              say under `harmless` why nobody has to see it.
  NATIVE      a native method that ways.toml does not know. It is the end of a kind, or it goes to `native` with the reason.
  GONE        look for the new name of the method, and write behind the old one until which Java it was there.
  NOT NEEDED  delete the entry, or write behind it for which Java it is.
  BLIND       nothing leads on from the method with the hook, so Ways.java misses a call."""


def on(java: int, names):
    """Those of `names` that are for this Java, without what says so."""
    for each in names:
        name, _, versions = each.partition(" @")
        first, last = re.fullmatch(r"(\d*)-?(\d*)", versions).groups()
        last = last or ("" if versions.endswith("-") else first)
        if int(first or 0) <= java <= int(last or java):
            yield name


def records(java: int):
    data = tomllib.loads((HERE / "ways.toml").read_text())
    yield from (("exported", each) for each in data["exported_on_8"])
    yield from (("native", each) for names in data["native"].values() for each in names)
    yield from (("hidden", each) for names in data["hidden"].values() for each in on(java, names))
    for kind in data["kind"]:
        yield from (("hook", kind["name"], each) for each in on(java, kind["hooks"]))
        yield from (("end", kind["name"], each) for each in on(java, kind["ends"]))
        yield from (("harmless", kind["name"], each) for names in kind.get("harmless", {}).values() for each in on(java, names))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--jdk", type=Path, help="the JDK to look at, instead of the one on PATH")
    args = parser.parse_args()
    agent = str(args.agent.resolve(strict=True))
    java, javac = (str(args.jdk / "bin" / name) if args.jdk else name for name in ("java", "javac"))
    given = "".join("\t".join(each) + "\n" for each in records(agent_jvm.java_major(java)))
    with tempfile.TemporaryDirectory(prefix="ways-") as tmp:
        subprocess.run([javac, "-nowarn", "-cp", agent, "-d", tmp, str(HERE / "Ways.java"), str(HERE.parent / "hook-targets" / "HookMap.java")], check=True)
        # The agent is where it is in production, because it leaves alone what could not reach it.
        run = subprocess.run([java, "-Xmx2g", f"-Xbootclasspath/a:{agent}", "-cp", tmp, "Ways"], input=given, text=True, timeout=600)
    if run.returncode == 2:
        raise SystemExit(ADVICE)
    run.check_returncode()


if __name__ == "__main__":
    main()
