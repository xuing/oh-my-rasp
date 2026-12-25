#!/usr/bin/env python3
"""One share of the live check, on the one agent JAR in block mode, and the table that says what it showed.

The live check is the part of the regression that needs running programs: every attack scenario of
acceptance/vulhub, and the chosen test classes (corpus/classes/<app>.txt) of every application of
corpus/apps.toml. What the judgement says of the operations these programs do is tested without them, by
CorpusTest in core; here the question is whether the agent still captures them in a real JVM, stops the attack,
and leaves the application's tests as they are. docs/development/regression.md has the whole picture.

  python3 java-agent/acceptance/live.py --applications 3/16 --agent ohmyrasp-agent-all.jar
  python3 java-agent/acceptance/live.py --applications 1/1 --app flink --app nacos     # these two, here
                                                         # (--skip-prepare when they are prepared already)
                                                         # (--fetch: with what an earlier run on GitHub prepared)
  python3 java-agent/acceptance/live.py --attacks 2/8
  python3 java-agent/acceptance/live.py --plan 16        # which application runs in which share, and the seconds
                                                         # (with --complete 1/1: the shares of the weekly run)
  python3 java-agent/acceptance/live.py --complete 5/16  # the weekly run: complete suites with the recorder

An application fails its share when the agent blocked or recorded something in it, when a test fails with the
agent that passes without it (the failed classes run once more without the agent, and those that pass then once
more with it), or when it did not run. The tests of some applications attack them. What the agent has to say
there is in corpus/expected.toml, and an application fails as well when the agent does not say it.
An attack fails when its script does: the exploit got through, or the application broke.

--complete runs the whole suite of each application with the recording JAR instead (nothing is blocked), and
chooses the test classes again from what it recorded (`gradle :core:choose`). Its table says how many kinds of
operation the list of chosen classes lacked, and it fails when one of them had a request, content or a choice in
it. The lists it changed and the recordings are what to commit and to make the corpus from.

The shares are cut from corpus/seconds.tsv: what preparing an application and running its chosen classes, or its
complete suite, took the last time somebody measured. An application that is not in the file counts as ten minutes.
An application whose chosen classes take longer than twenty minutes is cut into parts that run in different shares.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import tomllib
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESULTS = HERE.parent / "logs" / "corpus"
SECONDS = HERE / "corpus" / "seconds.tsv"
CHOSEN = HERE / "corpus" / "classes"
EXPECTED = HERE / "corpus" / "expected.toml"
UNMEASURED = 600
# An application whose chosen classes take longer than this is cut into parts, which run in different shares.
# Each part gets the application ready again, which is what READY stands for.
LONGEST = 1200
READY = 200

sys.path.insert(0, str(HERE / "corpus"))
import prepared  # noqa: E402  (what earlier runs got ready)
import run  # noqa: E402  (the runner of one application, beside this file's corpus directory)


def measured(complete: bool) -> dict[str, float]:
    """The seconds of each application in seconds.tsv: its chosen classes, or its complete suite."""
    rows = [line.split("\t") for line in SECONDS.read_text().splitlines() if line and not line.startswith("#")]
    return {row[0]: float(row[2 if complete else 1]) for row in rows}


def units(names: list[str], complete: bool) -> dict[str, float]:
    """What the shares are cut from, with its seconds: an application, or `name I/K` for one part of a long one."""
    seconds = measured(complete)
    units: dict[str, float] = {}
    for name in names:
        whole = seconds.get(name, UNMEASURED)
        parts = 1 if complete or not (CHOSEN / f"{name}.txt").is_file() else -(-int(whole - READY) // (LONGEST - READY))
        if parts <= 1:
            units[name] = whole
        else:
            units.update({f"{name} {index}/{parts}": READY + (whole - READY) / parts for index in range(1, parts + 1)})
    return units


def shares(names: list[str], total: int, complete: bool = False) -> list[list[str]]:
    """The applications in `total` shares of about the same length: the longest first, each into the shortest share."""
    seconds = units(names, complete)
    cut: list[list[str]] = [[] for _ in range(total)]
    length = [0.0] * total
    for unit in sorted(seconds, key=lambda unit: (-seconds[unit], unit)):
        shortest = length.index(min(length))
        cut[shortest].append(unit)
        length[shortest] += seconds[unit]
    return cut


def share_of(spec: str, names: list[str], complete: bool = False) -> list[str]:
    index, total = (int(part) for part in spec.split("/"))
    return shares(names, total, complete)[index - 1]


def runner(name: str, options: argparse.Namespace, *more: str) -> list[str]:
    """The command that runs one application. What an earlier run got ready is unpacked here."""
    ready = options.skip_prepare or (options.fetch and prepared.fetch(run.load_apps()[name]))
    return [sys.executable, str(HERE / "corpus" / "run.py"), "--no-archive", "--app", name, "--agent", str(options.agent.resolve()),
            *more, *(["--skip-prepare"] if ready else []), *(["--purge"] if options.purge else [])]


def complete_suite(name: str, options: argparse.Namespace) -> dict:
    """Records the complete suite of one application and chooses its test classes again."""
    started = time.time()
    command = runner(name, options, "--arm", "record")
    record = RESULTS / name / "record"
    (record / "summary.json").unlink(missing_ok=True)
    exit_code = subprocess.run(command, cwd=ROOT, check=False).returncode
    row = {"name": name, "problems": []}
    if exit_code != 0 or not (record / "summary.json").is_file():
        row["problems"].append(f"did not run (run.py exit {exit_code})")
    else:
        summary = json.loads((record / "summary.json").read_text())
        row["classes"] = len((record / "classes.tsv").read_text().splitlines())
        row["tests"] = summary["tests"]["total"]
        for group in summary["detections"]:
            row["problems"].append(f"would be: {group.get('action', 'detected')} {group.get('rule', '?')} x{group['count']}")
        chosen = subprocess.run(
            ["bash", "-c", "source acceptance/lib/agent-build.sh && ohmyrasp_build -q :core:choose "
                           f"-Precording=logs/corpus/{name}/record -Pchosen=acceptance/corpus/classes/{name}.txt"],
            cwd=HERE.parent, capture_output=True, text=True, check=False)
        said = [line.split(": ", 1)[1] for line in chosen.stdout.splitlines() if line.startswith(name + ": ")]
        row["choice"] = "; ".join(said) or f"the classes could not be chosen: {chosen.stderr.strip()[-300:]}"
        # A kind in which only the caller differs comes and goes with the order in which classes load.
        lacked = re.search(r"lacked \d+ kinds that the complete suite shows, (\d+) of them", row["choice"])
        if not said:
            row["problems"].append("the classes could not be chosen")
        elif lacked and int(lacked.group(1)):
            row["problems"].append(f"the choice lacked {lacked.group(1)} kinds with somebody but the program in them")
    row["seconds"] = round(time.time() - started)
    return row


def complete_table(rows: list[dict]) -> list[str]:
    lines = ["| application | classes | tests | what the choice of classes says | to look at | seconds |", "|---|---:|---:|---|---|---:|"]
    for row in rows:
        lines.append(f"| {row['name']} | {row.get('classes', '')} | {row.get('tests', '')} | {row.get('choice', '')} | "
                     f"{'; '.join(row['problems']) or 'nothing'} | {row['seconds']} |")
    return lines


def is_event(line: str) -> bool:
    return line.startswith("{") and '"kind":"detection"' in line


def said(name: str, block: Path, ran: set[str]) -> tuple[list[str], set[str]]:
    """What the agent said that it should not have, or did not say although it should. And the classes that it may break."""
    expected = [each for each in tomllib.loads(EXPECTED.read_text())["expected"] if each["app"] == name]
    events = [json.loads(line) for line in (block / "events.jsonl").read_text(errors="replace").splitlines() if is_event(line)] \
        if (block / "events.jsonl").is_file() else []
    heard: set[int] = set()
    others: Counter = Counter()
    samples: dict[tuple[str, str], str] = {}
    for event in events:
        details = json.dumps(event.get("details", {}))
        known = [at for at, each in enumerate(expected) if each.get("rule") == event["algorithm"] and re.search(each["details"], details)]
        if known:
            heard.update(known)
            continue
        others[event["action"], event["algorithm"]] += 1
        samples.setdefault((event["action"], event["algorithm"]), details[:200])
    problems = [f"{action} {rule} x{count}: {samples[action, rule]}" for (action, rule), count in others.items()]
    for at, each in enumerate(expected):
        if "rule" in each and at not in heard and ran & set(each.get("tests", [])):
            problems.append(f"the agent no longer says {each['rule']} here: {each['why']}")
    return problems, {test for each in expected for test in each.get("tests", [])}


def application(unit: str, options: argparse.Namespace) -> dict:
    """Runs the chosen classes of one application, or one part of them, in block mode and says what happened."""
    started = time.time()
    name, _, part = unit.partition(" ")
    command = runner(name, options, "--arm", "block", "--chosen", "--part", part or "1/1", "--recheck")
    for stale in ("block", "baseline", "again"):
        for file in ("summary.json", "tests.json"):
            (RESULTS / name / stale / file).unlink(missing_ok=True)
    exit_code = subprocess.run(command, cwd=ROOT, check=False).returncode
    row = {"name": unit, "seconds": round(time.time() - started), "problems": []}
    block = RESULTS / name / "block"
    if exit_code != 0 or not (block / "summary.json").is_file():
        row["problems"].append(f"did not run (run.py exit {exit_code})")
        return row
    summary = json.loads((block / "summary.json").read_text())
    ran = {line.split("\t")[0] for line in (block / "classes.tsv").read_text().splitlines()}
    row["classes"] = len(ran)
    row["tests"] = summary["tests"]["total"]
    wanted = set(run.chosen_classes({"name": name}, part or "1/1") or [])
    # A class that Hibernate has changed calls itself "Enhanced:" and its name without the package.
    absent = {each for each in wanted - ran if not any(other.endswith(":" + each.split(".")[-1]) for other in ran)}
    if absent:
        # What such a class shows is missing from this run. The build cannot choose it by this name, or it is gone.
        row["problems"].append(f"{len(absent)} chosen classes did not run: " + ", ".join(sorted(absent)[:3]))
    if summary["timed_out"]:
        row["problems"].append("timed out")
    if not summary["agent"]["starts"]:
        row["problems"].append("no JVM started the agent")
    if summary["tests"]["total"] == 0:
        row["problems"].append("no test ran")
    problems, attacked = said(name, block, ran)
    row["problems"] += problems
    results = {arm: json.loads(file.read_text()) if (file := RESULTS / name / arm / "tests.json").is_file() else {} for arm in ("block", "baseline", "again")}
    failed = {test for test, status in results["block"].items() if status == "failed"}
    # What passes without the agent has to fail with it twice: some tests fetch something from the Internet.
    only_with_agent = sorted(test for test in failed if results["baseline"].get(test) != "failed"
                             and results["again"].get(test, "failed") == "failed" and test.split("#")[0].split("$")[0] not in attacked)
    row["failed_anyway"] = len(failed) - len(only_with_agent)
    if only_with_agent:
        row["problems"].append(f"{len(only_with_agent)} tests fail only with the agent: " + ", ".join(only_with_agent[:3]))
    return row


def applications_table(rows: list[dict]) -> list[str]:
    lines = ["| application | chosen classes | tests | wrongly blocked, recorded or broken by the agent | seconds |", "|---|---:|---:|---|---:|"]
    for row in rows:
        problems = "; ".join(row["problems"]) or ("none" + (f" ({row['failed_anyway']} tests fail for another reason)" if row.get("failed_anyway") else ""))
        lines.append(f"| {row['name']} | {row.get('classes', '')} | {row.get('tests', '')} | {problems} | {row['seconds']} |")
    return lines


def attacks(spec: str, cache: Path, more: list[str]) -> tuple[list[str], bool]:
    """Runs one shard of the attack scenarios with scripts/vulhub_runner.py and reads its report."""
    started = time.time()
    subprocess.run([sys.executable, str(ROOT / "scripts" / "vulhub_runner.py"), "--shard", spec, "--skip-build", "--cache-dir", str(cache), *more],
                   cwd=ROOT, check=False)
    reports = sorted((cache / "runs").glob("*/summary.json"))
    if not reports:
        return ["The attack runner left no report."], False
    results = json.loads(reports[-1].read_text())["results"]
    through = [result for result in results if result["status"] not in ("passed", "skipped")]
    lines = ["| attack scenarios | stopped | not stopped, or the application broke | seconds |", "|---:|---:|---|---:|",
             f"| {len(results)} | {sum(result['status'] == 'passed' for result in results)} | "
             f"{', '.join(result['script'] + ' (' + result['status'] + ')' for result in through) or 'none'} | {round(time.time() - started)} |"]
    return lines, not through and bool(results)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--applications", metavar="INDEX/TOTAL", help="run this share of the applications")
    parser.add_argument("--attacks", metavar="INDEX/TOTAL", help="run this shard of the attack scenarios")
    parser.add_argument("--complete", metavar="INDEX/TOTAL", help="record the complete suites of this share and choose their classes again")
    parser.add_argument("--plan", type=int, metavar="TOTAL", help="print the shares of the applications and stop")
    parser.add_argument("--app", action="append", default=[], help="with --applications: only these (default: all of apps.toml)")
    parser.add_argument("--agent", type=Path, default=HERE.parent / "agents" / "all" / "build" / "libs" / "ohmyrasp-agent-all.jar")
    parser.add_argument("--purge", action="store_true", help="remove each application's checkout and home after it (a runner's disk is small)")
    preparation = parser.add_mutually_exclusive_group()
    preparation.add_argument("--skip-prepare", action="store_true", help="use the checkouts that an earlier run prepared here")
    preparation.add_argument("--fetch", action="store_true", help="use what an earlier run on GitHub prepared (corpus/prepared.py), where it is kept")
    parser.add_argument("--cache-dir", type=Path, default=Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "ohmyrasp-vulhub")
    options, more = parser.parse_known_args()
    names = options.app or list(run.load_apps())
    if options.plan:
        seconds = units(names, bool(options.complete))
        for index, share in enumerate(shares(names, options.plan, bool(options.complete)), 1):
            print(f"{index:2}/{options.plan}  {sum(seconds[unit] for unit in share):5.0f} s  {', '.join(share)}")
        return
    if options.attacks:
        lines, good = attacks(options.attacks, options.cache_dir, more)
    elif options.complete:
        rows = [complete_suite(name, options) for name in share_of(options.complete, names, True)]
        lines, good = complete_table(rows), not any(row["problems"] for row in rows)
    elif options.applications:
        rows = [application(name, options) for name in share_of(options.applications, names)]
        lines, good = applications_table(rows), not any(row["problems"] for row in rows)
    else:
        parser.error("one of --applications, --attacks, --complete or --plan")
    print("\n".join(lines))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write("\n".join(lines) + "\n")
    raise SystemExit(0 if good else 1)


if __name__ == "__main__":
    main()
