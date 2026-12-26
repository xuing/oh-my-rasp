#!/usr/bin/env python3
"""Compare the library methods the packaged agent hooks, on real library versions, with the recorded hook map.

Every class of every staged library JAR goes through the agent's own transformer, and the methods that come out calling
the agent are compared with recorded/primary.txt (HookMap.java).

Then the report of missed hooks (docs/agent.md): HookMissCheck.java runs the same transformer with the report on, and
what it reports must be exactly what the recorded map shows the module not hooking on that version, less what
hook-miss.toml exempts. Such a gap is itself a failure until it is explained there or the hook is fixed.

Last, HookVerify.java has this JVM link every class the transformer wrote, and looks for every method and field that the
added code uses: one that this version of the library does not have would only show when the program gets there. A class
whose original cannot be linked here either, for want of another library, is counted as skipped.
"""
import argparse
import difflib
import os
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hookmap  # noqa: E402

UPDATE = "java-agent/scripts/check-agent.sh hook-targets --update"
MAX_DIFF_LINES = 120


def staged_problems(libs: Path, libraries) -> list[str]:
    """The staged tree must hold exactly the JARs libraries.toml lists, one folder per group/artifact/version."""
    expected = {f"{lib.group}/{lib.artifact}/{version}" for lib in libraries for version in lib.versions}
    staged = set()
    for jar in libs.glob("*/*/*/*.jar"):
        staged.add("/".join(jar.relative_to(libs).parts[:3]))
    problems = [f"not staged: {name}" for name in sorted(expected - staged)]
    problems += [f"staged but not in libraries.toml: {name}" for name in sorted(staged - expected)]
    return problems


def verify(classes: str, agent: Path, libs: Path) -> list[str]:
    """Run HookVerify in a JVM of its own; print its counts and return its failures."""
    start = time.monotonic()
    run = subprocess.run(["java", "-Xmx3g", "-cp", os.pathsep.join((classes, str(agent))), "HookVerify", str(libs)],
                         capture_output=True, text=True, timeout=900)
    sys.stderr.write(run.stderr)
    if run.returncode:
        raise SystemExit(f"HookVerify failed:\n{run.stdout[-2000:]}\n{run.stderr[-4000:]}")
    failures = []
    for line in run.stdout.splitlines():
        if line.startswith("fail\t"):
            unit, library, version, cls, message = line.split("\t", 5)[1:]
            failures.append(f"{unit} rewrote {cls} of {library} {version} into a class this JVM rejects: {message}")
        else:
            print(line)
    print(f"rewritten classes verified by this JVM in {time.monotonic() - start:.1f}s")
    return failures


def generate(agent: Path, libs: Path, misses: bool) -> tuple[str, str, list[str]]:
    """The hook map, (unless `misses` is false) the hook-miss harness's output, and the classes the JVM rejects."""
    here = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="hook-targets-") as tmp:
        subprocess.run(["javac", "-cp", str(agent), "-d", tmp, str(here / "HookMap.java"),
                        str(here / "HookMissCheck.java"), str(here / "HookVerify.java"), str(here / "BodyReadShapes.java")], check=True)
        run = subprocess.run(["java", "-Xmx3g", "-cp", os.pathsep.join((tmp, str(agent))), "HookMap", str(libs)],
                             capture_output=True, text=True, timeout=900)
        sys.stderr.write(run.stderr)
        if run.returncode:
            raise SystemExit(f"HookMap failed:\n{run.stdout[-2000:]}\n{run.stderr[-4000:]}")
        miss = None
        if misses:
            miss = subprocess.run(["java", "-Xmx2g", "-cp", os.pathsep.join((tmp, str(agent))), "HookMissCheck", str(libs)],
                                  capture_output=True, text=True, timeout=900)
            sys.stderr.write(miss.stderr)
            if miss.returncode:
                raise SystemExit(f"HookMissCheck failed:\n{miss.stdout[-2000:]}\n{miss.stderr[-4000:]}")
        rejected = verify(tmp, agent, libs)
    return run.stdout, miss.stdout if miss else "", rejected


def hook_miss_problems(agent: Path, libs: Path, hook_map, run_output: str) -> list[str]:
    """The run-time report against the recorded map: the same pairs, none unexplained, no entry of hook-miss.toml unused."""
    hook_miss = hookmap.load_hook_miss()
    problems = hookmap.hook_miss_entry_problems(hook_map, hook_miss)
    with zipfile.ZipFile(agent) as jar:
        shipped = jar.read(hookmap.TABLE).decode() if hookmap.TABLE in jar.namelist() else None
    if shipped != hookmap.expectation_table(hook_map, hook_miss):
        return problems + [f"the agent JAR's {hookmap.TABLE} is not the table of recorded/primary.txt and hook-miss.toml: "
                           "run `python3 java-agent/scripts/gen-hook-targets.py` and rebuild the agent"]
    claims, reports = hookmap.parse_miss_run(run_output)
    expected, exempted = hookmap.derived_misses(claims, hook_map, hook_miss)
    reported = {report[:4] for report in reports}
    for unit, cls, library, version in sorted(reported - expected):
        problems.append(f"the run-time report names {unit} on {cls} of {library} {version}, which the recorded map shows hooked")
    for unit, cls, library, version in sorted(expected - reported):
        problems.append(f"the run-time report misses {unit} on {cls} of {library} {version}, which the recorded map shows not hooked")
    for unit, cls, library, version in sorted(expected & reported):
        problems.append(f"{unit} hooks {cls} on other versions but not on {library} {version}: fix the hook, or explain the gap "
                        "in probes/hook-targets/hook-miss.toml")
    jars = {}
    for jar in libs.glob("*/*/*/*.jar"):
        group, artifact, version = jar.relative_to(libs).parts[:3]
        with zipfile.ZipFile(jar) as archive:
            jars[(f"{group}:{artifact}", version)] = {hookmap.runtime_class(n[:-6]) for n in archive.namelist() if n.endswith(".class")}
    hooked = {(unit, hookmap.runtime_class(row.cls), row.library, row.version) for row in hook_map.rows for unit in row.units}
    for (unit, cls), pair in sorted(hook_miss.items()):
        needed = ((unit, cls) in exempted if pair.check == "absent"
                  else any(cls in classes and (unit, cls, library, version) not in hooked for (library, version), classes in jars.items()))
        if not needed:
            problems.append(f"hook-miss.toml: no recorded version needs the {pair.check} entry for {unit} on {cls}; remove it")
    print(f"hook-miss report checked on {len(claims)} claimed (unit, class, version) triples; "
          f"{len(reports)} reported, {len(exempted)} pairs exempted by hook-miss.toml")
    return problems


def write_update(path: Path, text: str):
    """Write the recorded map, or hand it to check-agent.sh, which copies PROBE_UPDATE_ROOT back into java-agent/."""
    root = os.environ.get("PROBE_UPDATE_ROOT")
    target = Path(root) / path.relative_to(hookmap.HERE.parent.parent) if root else path
    if target.exists() and root and target.read_text() != text:
        raise SystemExit(f"{path.name}: this JDK gives another map than the one just recorded on another JDK; fix that before recording")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    print(f"recorded {path.relative_to(hookmap.HERE.parent.parent)}" + (" (copied back by check-agent.sh)" if root else ""))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path, nargs="?")
    parser.add_argument("--libs", type=Path, help="staged library tree (:stageHookTargets)")
    parser.add_argument("--update", action="store_true", help="record the map this agent produces instead of comparing")
    args = parser.parse_args()
    if not args.agent or not args.libs:
        parser.error("provide the agent JAR and --libs")
    agent = args.agent.resolve(strict=True)
    libraries = hookmap.load_libraries()
    problems = staged_problems(args.libs, libraries)
    if problems:
        raise SystemExit("staged libraries differ from libraries.toml (run :stageHookTargets):\n  " + "\n  ".join(problems))

    map_text, miss_text, rejected = generate(agent, args.libs, not args.update)
    produced = hookmap.banner(UPDATE) + map_text
    if args.update:
        write_update(hookmap.RECORDED, produced)
    else:
        recorded = hookmap.RECORDED.read_text()
        if recorded != produced:
            diff = list(difflib.unified_diff(recorded.splitlines(), produced.splitlines(),
                                             "recorded/primary.txt", "the agent now", lineterm="", n=1))
            shown = "\n".join(diff[:MAX_DIFF_LINES]) + (f"\n... {len(diff) - MAX_DIFF_LINES} more diff lines" if len(diff) > MAX_DIFF_LINES else "")
            raise SystemExit(f"The hooks the agent applies to the library versions changed:\n{shown}\n\n"
                             f"If the change is intended, record it with `{UPDATE}` and review the diff of "
                             "java-agent/probes/hook-targets/recorded/primary.txt."
                             + "".join(f"\n\nAlso, {failure}" for failure in rejected))

    hook_map = hookmap.parse(produced)
    problems = hookmap.check_units(hook_map, hookmap.load_allowlist())
    problems += hookmap.check_library_versions(libraries, hook_map)
    if args.update:
        print("hook-miss report not checked while recording: run `python3 java-agent/scripts/gen-hook-targets.py`, "
              "rebuild, and run the probe again without --update")
    else:
        problems += hook_miss_problems(agent, args.libs, hook_map, miss_text)
    problems += rejected
    if problems:
        raise SystemExit("hook coverage guards failed:\n  " + "\n  ".join(problems))
    print(f"{len(hook_map.rows)} hook rows; {hook_map.stats}")


if __name__ == "__main__":
    main()
