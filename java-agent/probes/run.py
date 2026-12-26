#!/usr/bin/env python3
"""Run the packaged-agent probes on a Java version.

A probe is a directory here with a check.py that takes the agent JAR and exits
non-zero when the packaged agent decides differently from what the probe
expects. probe.toml, when present, says what else the probe needs and on which
Java versions it does not apply. lines.toml lists the Java versions, one line
each: `--line java8` runs the agent JAR on JDK 8.

  run.py list                         probes and the Java versions each one runs on
  run.py plan  --line java21 [probe..] the exact commands `run` would execute
  run.py run   --line java8 [probe..] run them with the java/javac on PATH
  run.py stage [probe..]              download fixtures that probes fetch themselves
  run.py gradle-tasks --line java8,java21 [probe..]
                                      Gradle tasks that build the JAR and stage fixtures
  run.py lines probe..                the lines every named probe applies to, comma-separated

With no probe named, every probe that applies to the line runs. `run --isolated` with a
named probe that is not isolated is an error. Arguments after `--` go to the probe (one
probe only). CI and java-agent/scripts/check-agent.sh both call this file, so a probe
added here needs no other registration.
"""
from __future__ import annotations

import argparse
import ast
import os
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
JAVA_AGENT = HERE.parent
ROOT_PROJECT = "ohmyrasp"  # rootProject.name in settings.gradle.kts; names the root build dir under --build-root
NOT_PROBES = {"common", "__pycache__"}
sys.path.insert(0, str(HERE / "common"))
from agent_jvm import java_major  # noqa: E402


@dataclass(frozen=True)
class Line:
    """The agent JAR on one Java version."""
    id: str
    jdk: str
    jar: str
    tests: str
    build: tuple[str, ...]
    upatch: str | None = None


@dataclass(frozen=True)
class Fixture:
    flag: str
    path: str
    gradle: str | None = None       # Gradle task that stages it
    stage: tuple[str, ...] = ()     # or: check.py arguments that download it ({path} is substituted)


@dataclass(frozen=True)
class Probe:
    id: str
    summary: str
    fixtures: tuple[Fixture, ...] = ()
    lines: tuple[str, ...] = ()     # run only on these lines
    min_jdk: int = 0                # or only on this Java and later
    why: str = ""                   # reason for the restriction
    manual: str = ""                # never selected automatically; the text says what it needs
    isolated: bool = False          # must run without network, hostname localhost
    windows: bool = False           # also runs natively on Windows in CI
    script: Path = field(default=Path(), compare=False)

    def skip_reason(self, line: Line) -> str | None:
        if self.manual:
            return f"manual: {self.manual}"
        if self.lines and line.id not in self.lines:
            return f"{', '.join(self.lines)} only: {self.why}"
        if int(line.jdk) < self.min_jdk:
            return f"Java {self.min_jdk} and later only: {self.why}"
        return None


def load_lines() -> dict[str, Line]:
    rows = tomllib.loads((HERE / "lines.toml").read_text())["line"]
    return {row["id"]: Line(**{**row, "build": tuple(row["build"])}) for row in rows}


def load_probes() -> dict[str, Probe]:
    probes = {}
    for directory in sorted(p for p in HERE.iterdir() if p.is_dir() and p.name not in NOT_PROBES):
        script = directory / "check.py"
        if not script.is_file():
            sys.exit(f"{directory.relative_to(JAVA_AGENT)} has no check.py; every directory here is a probe")
        summary = (ast.get_docstring(ast.parse(script.read_text())) or "").splitlines()[0]
        manifest = directory / "probe.toml"
        data = tomllib.loads(manifest.read_text()) if manifest.is_file() else {}
        applies = data.pop("applies", {})
        fixtures = tuple(Fixture(**{**f, "stage": tuple(f.get("stage", ()))}) for f in data.pop("fixture", ()))
        probes[directory.name] = Probe(
            id=directory.name, summary=summary, fixtures=fixtures, script=script,
            lines=tuple(applies.get("lines", ())), min_jdk=applies.get("min_jdk", 0), why=applies.get("why", ""),
            **data)
    return probes


def locate(path: str, build_root: Path | None) -> Path:
    """Resolve a java-agent-relative build path, optionally under a redirected Gradle build root."""
    if build_root is not None:
        project, separator, rest = path.partition("build/")
        if separator:
            return build_root / (project.rstrip("/") or ROOT_PROJECT) / rest
    return JAVA_AGENT / path


def command(probe: Probe, line: Line, args) -> list[str]:
    jar = args.jar or locate(line.jar, args.build_root)
    fixtures = [part for f in probe.fixtures for part in (f.flag, str(locate(f.path, args.build_root)))]
    return [sys.executable, str(probe.script), str(jar), *fixtures, *args.probe_args]


def select(probes: dict[str, Probe], line: Line, args) -> tuple[list[Probe], list[tuple[Probe, str]]]:
    named = [probes[name] for name in args.probes] if args.probes else list(probes.values())
    chosen, skipped = [], []
    for probe in named:
        reason = probe.skip_reason(line)
        if args.isolated and not probe.isolated and args.probes:
            # Naming a probe that does not run isolated and asking for the isolated run is a mistake to say, not an empty run.
            skipped.append((probe, "not an isolated probe: its probe.toml does not set isolated = true, so --isolated has nothing to run"))
            continue
        if (args.windows and not probe.windows) or (args.isolated and not probe.isolated):
            continue
        if args.probes and probe.manual:
            reason = None  # naming a manual probe is the opt-in
        if reason is None and probe.isolated and not args.isolated and not args.plan_only:
            reason = "needs --isolated: run it with no network and hostname localhost"
        if reason is None:
            chosen.append(probe)
        else:
            skipped.append((probe, reason))
    return chosen, skipped


def require_runnable(probes, line, args, skipped):
    """Naming a probe that cannot run on this line is a mistake, not a pass."""
    if not args.probes:
        return
    if args.isolated:
        # An isolated probe that does not apply to this line stays a skip; a named probe that is not isolated cannot run.
        misnamed = [f"{probe.id}: {reason}" for probe, reason in skipped if not probe.isolated]
        if misnamed and not args.plan_only:
            sys.exit(f"cannot run --isolated on {line.id}: " + "; ".join(misnamed))
        return
    unrunnable = [f"{probe.id}: {reason}" for probe, reason in skipped if not probe.isolated]
    unrunnable += [f"{name}: not one of the probes that run on Windows" for name in args.probes
                   if args.windows and not probes[name].windows]
    if unrunnable:
        sys.exit(f"cannot run on {line.id}: " + "; ".join(unrunnable))


def cmd_list(probes, lines, args):
    width = max(map(len, probes))
    for probe in probes.values():
        on = [line.id for line in lines.values() if probe.skip_reason(line) is None]
        scope = "all" if len(on) == len(lines) else (", ".join(on) or "manual")
        tags = "".join(f" [{t}]" for t in ("isolated", "windows") if getattr(probe, t))
        print(f"{probe.id:{width}}  {scope:32}  {probe.summary}{tags}")
        restriction = probe.manual or probe.why
        if restriction:
            print(f"{'':{width}}  {'':32}  why: {restriction}")


def cmd_plan(probes, lines, args):
    line = lines[args.line]
    args.plan_only = True
    chosen, skipped = select(probes, line, args)
    require_runnable(probes, line, args, skipped)
    for probe in chosen:
        print(" ".join(["python3", *(os.path.relpath(part, JAVA_AGENT) if part.startswith("/") else part
                                    for part in command(probe, line, args)[1:])]))
    for probe, reason in skipped:
        print(f"# skip {probe.id}: {reason}")


def cmd_run(probes, lines, args):
    line = lines[args.line]
    if not args.any_jdk and java_major() != int(line.jdk):
        sys.exit(f"{line.id} runs on JDK {line.jdk}, but `java` on PATH is JDK {java_major()}. "
                 f"A pass on another Java version says nothing about {line.id}. Use --any-jdk to run anyway.")
    chosen, skipped = select(probes, line, args)
    require_runnable(probes, line, args, skipped)
    in_actions = os.environ.get("GITHUB_ACTIONS") == "true"
    failed, status = [], {probe.id: "not-run" for probe in chosen}
    for probe in chosen:
        status[probe.id] = "fail"
        missing = [f.path for f in probe.fixtures if not locate(f.path, args.build_root).exists()]
        if missing:
            print(f"FAIL {line.id} {probe.id}: fixture not staged: {', '.join(missing)} "
                  f"(see `run.py gradle-tasks` and `run.py stage`)", flush=True)
            failed.append(probe.id)
            continue
        if in_actions:
            print(f"::group::{probe.id}: {probe.summary}", flush=True)
        start = time.monotonic()
        code = subprocess.run(command(probe, line, args)).returncode
        if in_actions:
            print("::endgroup::", flush=True)
        print(f"{'ok  ' if code == 0 else 'FAIL'} {line.id} {probe.id} {time.monotonic() - start:.1f}s", flush=True)
        if code:
            failed.append(probe.id)
            if not args.keep_going:
                break
        else:
            status[probe.id] = "pass"
    for probe, reason in skipped:
        print(f"skip {line.id} {probe.id}: {reason}")
    if args.report:
        status.update({probe.id: "skipped" for probe, _ in skipped})
        args.report.write_text("".join(f"{line.id}\t{name}\t{status[name]}\n" for name in probes if name in status))
    if failed:
        sys.exit(f"{len(failed)} probe(s) failed on {line.id}: {', '.join(failed)}")
    if chosen or not args.isolated:
        print(f"{len(chosen)} probe(s) passed on {line.id}")


def cmd_stage(probes, lines, args):
    for probe in (probes[name] for name in args.probes) if args.probes else probes.values():
        for fixture in probe.fixtures:
            target = locate(fixture.path, args.build_root)
            # A directory may exist yet hold only another probe's files, so directories are always restaged.
            if fixture.stage and not (target.is_file() and target.stat().st_size):
                subprocess.run([sys.executable, str(probe.script),
                                *(part.replace("{path}", str(target)) for part in fixture.stage)], check=True)
                print(f"staged {fixture.path} ({probe.id})")


def cmd_lines(probes, lines, args):
    print(",".join(line.id for line in lines.values() if all(probes[name].skip_reason(line) is None for name in args.probes)))


def cmd_gradle_tasks(probes, lines, args):
    tasks = []
    for line_id in args.line.split(","):
        line = lines[line_id]
        tasks += [*line.build, *(f.gradle for p in select(probes, line, args)[0] for f in p.fixtures if f.gradle)]
    print(" ".join(dict.fromkeys(tasks)))


def main():
    argv = sys.argv[1:]
    probe_args = []
    if "--" in argv:
        probe_args = argv[argv.index("--") + 1:]
        argv = argv[:argv.index("--")]
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="action", required=True)
    commands = {"list": cmd_list, "plan": cmd_plan, "run": cmd_run, "stage": cmd_stage,
                "gradle-tasks": cmd_gradle_tasks, "lines": cmd_lines}
    for name in commands:
        p = sub.add_parser(name)
        p.add_argument("--build-root", type=Path, help="Gradle build root when build directories are redirected "
                       "(<root>/<project>/..., as java-agent/scripts/check-agent.sh does)")
        if name != "list":
            p.add_argument("probes", nargs="*")
        if name in ("plan", "run", "gradle-tasks"):
            p.add_argument("--line", required=True)
            p.add_argument("--isolated", action="store_true", help="select the probes that need a network-less run")
            p.add_argument("--windows", action="store_true", help="select only the probes that also run on Windows")
        if name in ("plan", "run"):
            p.add_argument("--jar", type=Path, help="agent JAR to probe instead of the built one")
        if name == "run":
            p.add_argument("--keep-going", action="store_true", help="run the remaining probes after a failure")
            p.add_argument("--any-jdk", action="store_true", help="do not require the line's Java version on PATH")
            p.add_argument("--report", type=Path, help="write line, probe, status as TSV")
    args = parser.parse_args(argv)
    args.probe_args = probe_args
    args.plan_only = args.action == "gradle-tasks"
    lines, probes = load_lines(), load_probes()
    for name in getattr(args, "probes", []):
        if name not in probes:
            parser.error(f"unknown probe {name}; `run.py list` shows them")
    if probe_args and len(getattr(args, "probes", [])) != 1:
        parser.error("arguments after -- need exactly one probe")
    if hasattr(args, "line"):
        for line_id in args.line.split(","):
            if line_id not in lines:
                parser.error(f"unknown line {line_id}; lines.toml has {', '.join(lines)}")
    commands[args.action](probes, lines, args)


if __name__ == "__main__":
    main()
